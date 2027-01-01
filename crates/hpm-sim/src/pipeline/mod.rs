//! 7-Step Local `evm2` Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).
#![deny(clippy::arithmetic_side_effects)]

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::collections::VecDeque;
use std::ops::Range;
use std::sync::{Arc, OnceLock};

use parking_lot::{Condvar, Mutex};

mod certificate;
mod execute;
mod fc10_guard;
mod observe;
mod prefetch;
mod prestate;
mod report;
mod request;

pub(crate) use prefetch::collect_bundle_prefetch_plan;

pub use certificate::{
    CertifiedWaveSpendAttestation, SimulationOutcomeEvidence, compute_simulation_report_digest,
    verify_certificate_against_bundle, verify_report_matches_certificate,
};
pub(crate) use fc10_guard::ASSERT_POST_CONDITIONS_SELECTOR;
pub use fc10_guard::CANONICAL_HPM_POST_CONDITION_GUARD_CODEHASH;
pub use prestate::runtime_codehash;
pub use report::SimulationOutput;
pub use request::{
    AssetBasePrice, ContractVerificationSpec, DecodeEventsMode, MAINNET_USDT_ADDRESS,
    PostConditionEnforcement, ProtocolHealthProbe, RegistryEnforcement, SimulationRequest,
    TrackedAllowanceQuery, TrackedBalanceQuery, default_void_return_erc20_allowlist,
};

use alloy_primitives::B256;
use alloy_sol_types::sol;
use base_common_l1_fees::L1FeeParams;
use hpm_execution_ir::LoweredBundle;
use hpm_registry::ContractRegistry;
use hpm_rpc::{PinnedGasQuote, RollupDaModel};

use crate::access_list::AccessListMode;
use crate::chain_rules::{
    BaseL1FeeConfig, BaseUpgradeId, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES,
};
use crate::db::{ShardedMap, SimBackendDb};
use crate::decode::extract_erc20_transfers;
use crate::error::SimError;
use crate::guards::WitnessPinningStatus;
use crate::op_base_evm::load_l1_fee_params_from_state;
use crate::replay::{
    Evm2ReplaySession, ReplayCallFramesMode, ReplayCommitMode, ReplayLogsMode, ReplayOptions,
};

use execute::{execute_calls_on_overlay, materialize_exact_lowered_calls};
use observe::{
    L0ObservationCache, LazyPreViewSession, ObservedStates, collect_managed_custody_accounts,
    collect_tracked_accounts, discover_custody_erc20_balances, observe_pre_state_snapshot,
    observe_state_snapshot,
};
use prestate::{PreStateVerificationCache, validate_bundle_context, verify_pre_state_contracts};
use report::{AssembleContext, assemble_simulation_output};

sol! {
    function balanceOf(address account) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);

    function getUserAccountData(address user)
        external
        view
        returns (
            uint256 totalCollateralBase,
            uint256 totalDebtBase,
            uint256 availableBorrowsBase,
            uint256 currentLiquidationThreshold,
            uint256 ltv,
            uint256 healthFactor
        );

    function getAccountLiquidity(address account)
        external
        view
        returns (uint256 error, uint256 liquidity, uint256 shortfall);

    struct Call3 {
        address target;
        bool allowFailure;
        bytes callData;
    }

    struct Call3Value {
        address target;
        bool allowFailure;
        uint256 value;
        bytes callData;
    }

    struct Multicall3Result {
        bool success;
        bytes returnData;
    }

    function aggregate3(Call3[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function aggregate3Value(Call3Value[] calldata calls)
        external
        payable
        returns (Multicall3Result[] memory returnData);

    function execute(bytes32[] calldata commands, bytes[] memory state)
        external
        payable
        returns (bytes[] memory);

    function executeAndReturnData11818653(
        bytes32[] calldata commands,
        bytes[] memory state,
        uint128 bitmap,
        bytes32[] calldata proof
    ) external payable returns (bool, bytes memory);
}

struct BatchSimCaches {
    prestate: PreStateVerificationCache,
    l0_obs: L0ObservationCache,
    l1_params: ShardedMap<(B256, BaseUpgradeId), L1FeeParams>,
}

impl BatchSimCaches {
    fn new() -> Self {
        Self {
            prestate: PreStateVerificationCache::new(),
            l0_obs: L0ObservationCache::new(),
            l1_params: ShardedMap::new(),
        }
    }
}

/// Bounded per-thread LRU warm session pool capacity.
///
/// Retaining the `Arc<SimBackendDb>` handle inside each resident slot guarantees `Arc::ptr_eq`
/// matching is 100% immune to allocator ABA address recycling while strictly bounding retained
/// backing memory to at most two distinct databases per thread.
const WARM_WORKER_POOL_SLOTS: usize = 2;

/// Keep a pair of idle workers from pinning large snapshots and their read indexes
/// on every caller and persistent worker thread. The limit counts map entries,
/// not bytes. A worker still reuses its session across an entire candidate batch.
const MAX_POOLED_WITNESS_ENTRIES: usize = 16_384;

struct WorkerSessions {
    backend: Arc<SimBackendDb>,
    replay: Option<Evm2ReplaySession<'static, SimBackendDb>>,
    pre_views: LazyPreViewSession<'static>,
}

impl WorkerSessions {
    fn new_owned(backend: &SimBackendDb) -> Self {
        let shared = Arc::new(backend.share());
        Self {
            pre_views: LazyPreViewSession::new_owned(Arc::clone(&shared)),
            backend: shared,
            replay: None,
        }
    }

    fn reset_overlay_for_reuse(&mut self) {
        if let Some(sess) = &mut self.replay {
            sess.reset_candidate_overlay();
        }
    }

    fn invalidate_cached_reads(&mut self) {
        if let Some(sess) = &mut self.replay {
            sess.invalidate_cached_reads();
        }
        self.pre_views.invalidate_cached_reads();
    }
}

/// Bounded 2-slot per-thread LRU cache of warm [`WorkerSessions`].
struct WarmWorkerPool {
    slots: Vec<WorkerSessions>,
}

impl WarmWorkerPool {
    const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn take_matching(&mut self, backend: &SimBackendDb) -> Option<WorkerSessions> {
        let pos = self
            .slots
            .iter()
            .position(|entry| entry.backend.same_backing(backend))?;
        Some(self.slots.remove(pos))
    }

    fn insert_mru(&mut self, mut worker: WorkerSessions) {
        worker.reset_overlay_for_reuse();
        if let Some(pos) = self
            .slots
            .iter()
            .position(|entry| entry.backend.same_backing(&worker.backend))
        {
            self.slots.remove(pos);
        }
        while self.slots.len() >= WARM_WORKER_POOL_SLOTS {
            let _ = self.slots.pop();
        }
        self.slots.insert(0, worker);
    }
}

thread_local! {
    static WARM_WORKER_POOL: RefCell<WarmWorkerPool> = const { RefCell::new(WarmWorkerPool::new()) };
}

/// RAII lease borrowing a warm [`WorkerSessions`] from the calling thread's bounded 2-slot LRU
/// pool and returning it with a guaranteed clean overlay on drop (or discarding it fail-closed on
/// unwind). Never holds a `RefCell` borrow across simulation execution, so re-entrant calls are
/// safe.
struct PooledWorkerLease {
    worker: Option<WorkerSessions>,
    return_to_pool: bool,
}

impl PooledWorkerLease {
    fn acquire_pooled(backend: &SimBackendDb) -> Self {
        if let SimBackendDb::OfflineWitness(db) = backend {
            let snapshot = db.snapshot();
            let entries = snapshot
                .accounts
                .len()
                .saturating_add(snapshot.storage.len())
                .saturating_add(snapshot.code_by_hash.len())
                .saturating_add(snapshot.block_hashes.len());
            if entries > MAX_POOLED_WITNESS_ENTRIES {
                return Self::acquire_ephemeral(backend);
            }
        }
        let cached = WARM_WORKER_POOL.with(|pool| pool.borrow_mut().take_matching(backend));
        let worker = cached.map_or_else(
            || WorkerSessions::new_owned(backend),
            |mut w| {
                w.reset_overlay_for_reuse();
                if matches!(backend, SimBackendDb::ErpcFork(_)) {
                    // TMPO19-24: live fork DB caches can be cleared externally between calls;
                    // flush mutable account/storage/blockhash reads while preserving immutable
                    // `cache.contracts` (bytecode + SIMD jump tables) and warm EVM pools.
                    w.invalidate_cached_reads();
                }
                w
            },
        );
        Self {
            worker: Some(worker),
            return_to_pool: true,
        }
    }

    fn acquire_ephemeral(backend: &SimBackendDb) -> Self {
        Self {
            worker: Some(WorkerSessions::new_owned(backend)),
            return_to_pool: false,
        }
    }

    const fn worker_mut(&mut self) -> Option<&mut WorkerSessions> {
        self.worker.as_mut()
    }
}

impl Drop for PooledWorkerLease {
    fn drop(&mut self) {
        if !self.return_to_pool || std::thread::panicking() {
            return;
        }
        if let Some(worker) = self.worker.take() {
            let _ = WARM_WORKER_POOL.try_with(|pool| {
                if let Ok(mut guard) = pool.try_borrow_mut() {
                    guard.insert_mru(worker);
                }
            });
        }
    }
}

static CACHED_AVAILABLE_PARALLELISM: OnceLock<usize> = OnceLock::new();

/// Returns cached hardware parallelism once per process, avoiding repeated Linux
/// `/proc/self/mountinfo` + `/sys/fs/cgroup` VFS syscalls on every `simulate_candidates` batch.
#[inline]
fn available_sim_parallelism() -> usize {
    *CACHED_AVAILABLE_PARALLELISM
        .get_or_init(|| std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get))
}

/// Process-wide cap on concurrently spawned simulation CPU worker threads across overlapping
/// `Simulator` batch requests so concurrent route validation and mempool evaluation never
/// oversubscribe host cores.
pub(crate) const DEFAULT_SIM_CPU_WORKERS: usize = 8;

const PERSISTENT_SIM_WORKERS: usize = DEFAULT_SIM_CPU_WORKERS.saturating_sub(1);

struct OwnedBatchItem {
    bundle: LoweredBundle,
    req_idx: usize,
    balance_range: Option<Range<usize>>,
}

struct OwnedBatchRequest {
    req: SimulationRequest<'static>,
    registry: Option<ContractRegistry>,
}

enum BatchRequests {
    Single(Box<OwnedBatchRequest>),
    Multi(Vec<OwnedBatchRequest>),
}

#[repr(align(64))]
struct CachePaddedAtomicUsize(AtomicUsize);

struct BatchSharedJob {
    simulator: Simulator,
    caches: BatchSimCaches,
    reqs: BatchRequests,
    access_list_mode: AccessListMode,
    remote_items: Vec<OwnedBatchItem>,
    panicked: AtomicBool,
    results: Vec<Mutex<Option<Result<SimulationOutput, SimError>>>>,
    next_idx: CachePaddedAtomicUsize,
    remaining_items: CachePaddedAtomicUsize,
    done_mu: Mutex<bool>,
    done_cvar: Condvar,
    worker_panic: Mutex<Option<std::thread::Result<()>>>,
}

impl BatchSharedJob {
    fn new(
        simulator: Simulator,
        caches: BatchSimCaches,
        reqs: BatchRequests,
        access_list_mode: AccessListMode,
        remote_items: Vec<OwnedBatchItem>,
    ) -> Self {
        let item_count = remote_items.len();
        let mut results = Vec::with_capacity(item_count);
        for _ in 0..item_count {
            results.push(Mutex::new(None));
        }
        Self {
            simulator,
            caches,
            reqs,
            access_list_mode,
            remote_items,
            panicked: AtomicBool::new(false),
            results,
            next_idx: CachePaddedAtomicUsize(AtomicUsize::new(0)),
            remaining_items: CachePaddedAtomicUsize(AtomicUsize::new(item_count)),
            done_mu: Mutex::new(false),
            done_cvar: Condvar::new(),
            worker_panic: Mutex::new(None),
        }
    }

    fn signal_done(&self) {
        let mut done = self.done_mu.lock();
        *done = true;
        self.done_cvar.notify_one();
    }

    fn run_stealing_loop(&self, lease: &mut Option<PooledWorkerLease>) {
        // Materialize a stack-borrowed `SimulationRequest<'_>` pointing to the shared
        // `Arc<ContractRegistry>` at most ONCE per worker in the common `Single` case (zero
        // per-item cloning and zero extra clones when `registry` is `None`).
        let single_borrowed = match &self.reqs {
            BatchRequests::Single(owned) => owned
                .registry
                .as_ref()
                .map(|reg| owned.req.clone_with_registry(Some(reg))),
            BatchRequests::Multi(_) => None,
        };
        let mut multi_borrowed: Option<(usize, SimulationRequest<'_>)> = None;

        loop {
            if self.panicked.load(Ordering::Acquire) {
                break;
            }
            let idx = self.next_idx.0.fetch_add(1, Ordering::AcqRel);
            let Some(item) = self.remote_items.get(idx) else {
                break;
            };
            let active_lease = lease
                .get_or_insert_with(|| PooledWorkerLease::acquire_pooled(&self.simulator.backend));
            let req_opt: Option<&SimulationRequest<'_>> = match &self.reqs {
                BatchRequests::Single(owned) => {
                    Some(single_borrowed.as_ref().unwrap_or(&owned.req))
                }
                BatchRequests::Multi(reqs) => reqs.get(item.req_idx).and_then(|owned| {
                    owned.registry.as_ref().map_or(Some(&owned.req), |reg| {
                        let needs_rebuild = multi_borrowed
                            .as_ref()
                            .is_none_or(|(cached_idx, _)| *cached_idx != item.req_idx);
                        if needs_rebuild {
                            multi_borrowed =
                                Some((item.req_idx, owned.req.clone_with_registry(Some(reg))));
                        }
                        multi_borrowed.as_ref().map(|(_, r)| r)
                    })
                }),
            };
            let res = req_opt.map_or_else(
                || {
                    Err(SimError::EvmExecutionError(
                        "missing deduplicated simulation request".to_owned(),
                    ))
                },
                |req| {
                    self.simulator.simulate_with_lease(
                        active_lease,
                        &item.bundle,
                        req,
                        item.balance_range.as_ref(),
                        self.access_list_mode,
                        Some(&self.caches),
                    )
                },
            );
            if let Some(slot) = self.results.get(idx) {
                *slot.lock() = Some(res);
            }
            if self.remaining_items.0.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.signal_done();
            }
        }
    }

    fn record_worker_panic(&self, outcome: std::thread::Result<()>) {
        if outcome.is_err() {
            let mut guard = self.worker_panic.lock();
            if guard.is_none() {
                *guard = Some(outcome);
            }
            drop(guard);
            self.panicked.store(true, Ordering::Release);
            self.signal_done();
        }
    }

    #[inline]
    fn is_done(&self) -> bool {
        self.remaining_items.0.load(Ordering::Acquire) == 0 || self.panicked.load(Ordering::Acquire)
    }

    fn wait_items(&self) {
        for _ in 0..256u32 {
            if self.is_done() {
                return;
            }
            core::hint::spin_loop();
        }
        if self.is_done() {
            return;
        }
        let mut done = self.done_mu.lock();
        while !*done {
            self.done_cvar.wait(&mut done);
        }
    }
}

#[repr(align(64))]
struct WorkerMailbox {
    busy: AtomicBool,
    pending: Mutex<(VecDeque<Arc<BatchSharedJob>>, bool)>,
    wake: Condvar,
}

impl WorkerMailbox {
    const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            pending: Mutex::new((VecDeque::new(), false)),
            wake: Condvar::new(),
        }
    }

    fn push_and_wake(&self, job: Arc<BatchSharedJob>) {
        let should_wake = {
            let mut state = self.pending.lock();
            // Prune any already-finished jobs left from prior bursts before pushing.
            while let Some(front) = state.0.front() {
                if front.is_done() {
                    let _ = state.0.pop_front();
                } else {
                    break;
                }
            }
            state.0.push_back(job);
            state.1
        };
        if should_wake {
            self.wake.notify_one();
        }
    }
}

fn run_persistent_worker_loop(mailbox: &WorkerMailbox) {
    loop {
        let job = {
            let mut state = mailbox.pending.lock();
            loop {
                if let Some(job) = state.0.pop_front() {
                    if job.is_done() {
                        continue;
                    }
                    state.1 = false;
                    break job;
                }
                mailbox.busy.store(false, Ordering::Release);
                state.1 = true;
                mailbox.wake.wait(&mut state);
                state.1 = false;
            }
        };
        mailbox.busy.store(true, Ordering::Release);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut lease: Option<PooledWorkerLease> = None;
            job.run_stealing_loop(&mut lease);
        }));
        if outcome.is_err() {
            job.record_worker_panic(outcome);
        }
        mailbox.busy.store(false, Ordering::Release);
    }
}

struct PersistentSimWorkerPool {
    mailboxes: Vec<Arc<WorkerMailbox>>,
}

impl PersistentSimWorkerPool {
    fn init() -> Self {
        let target_workers = available_sim_parallelism()
            .saturating_sub(1)
            .min(PERSISTENT_SIM_WORKERS);
        let mut mailboxes = Vec::with_capacity(target_workers);
        for idx in 0..target_workers {
            let mailbox = Arc::new(WorkerMailbox::new());
            let worker_mailbox = Arc::clone(&mailbox);
            if std::thread::Builder::new()
                .name(format!("hpm-sim-worker-{idx}"))
                .spawn(move || run_persistent_worker_loop(&worker_mailbox))
                .is_ok()
            {
                mailboxes.push(mailbox);
            }
        }
        Self { mailboxes }
    }

    #[inline]
    const fn worker_count(&self) -> usize {
        self.mailboxes.len()
    }

    fn submit(&self, job: &Arc<BatchSharedJob>, requested_workers: usize) {
        let wake_n = requested_workers.min(self.mailboxes.len());
        if wake_n == 0 {
            return;
        }
        let mut dispatched = 0usize;
        let mut picked = [false; PERSISTENT_SIM_WORKERS];
        // Pass 1: prefer workers that are currently idle.
        for (idx, mailbox) in self.mailboxes.iter().enumerate() {
            if dispatched >= wake_n {
                break;
            }
            if !mailbox.busy.load(Ordering::Acquire) {
                mailbox.push_and_wake(Arc::clone(job));
                if let Some(flag) = picked.get_mut(idx) {
                    *flag = true;
                }
                dispatched = dispatched.saturating_add(1);
            }
        }
        // Pass 2: if a worker just completed the prior batch and hasn't cleared `busy` yet,
        // queue directly into its independent mailbox so it picks up this batch without sleeping.
        if dispatched < wake_n {
            for (idx, mailbox) in self.mailboxes.iter().enumerate() {
                if dispatched >= wake_n {
                    break;
                }
                if !picked.get(idx).copied().unwrap_or(true) {
                    mailbox.push_and_wake(Arc::clone(job));
                    dispatched = dispatched.saturating_add(1);
                }
            }
        }
    }
}

static PERSISTENT_SIM_WORKER_POOL: OnceLock<PersistentSimWorkerPool> = OnceLock::new();

fn persistent_sim_worker_pool() -> &'static PersistentSimWorkerPool {
    PERSISTENT_SIM_WORKER_POOL.get_or_init(PersistentSimWorkerPool::init)
}

fn build_remote_owned_batch(
    remote_slice: &[(
        &LoweredBundle,
        &SimulationRequest<'_>,
        Option<&Range<usize>>,
    )],
) -> Option<(BatchRequests, Vec<OwnedBatchItem>)> {
    let (_, first_req, _) = *remote_slice.first()?;
    let all_same_req = remote_slice
        .iter()
        .all(|&(_, req, _)| core::ptr::eq(req, first_req));

    let mut ptrs: Vec<usize> = Vec::new();
    let mut owned_multi: Vec<OwnedBatchRequest> = Vec::new();
    let single_req = if all_same_req {
        Some(Box::new(OwnedBatchRequest {
            req: first_req.clone_with_registry(None),
            registry: first_req.registry.map(ContractRegistry::share),
        }))
    } else {
        None
    };

    let mut items = Vec::with_capacity(remote_slice.len());
    for &(bundle, req, range) in remote_slice {
        let req_idx = if all_same_req {
            0
        } else {
            let ptr_addr = core::ptr::from_ref(req).addr();
            ptrs.iter().position(|&p| p == ptr_addr).unwrap_or_else(|| {
                let cloned = OwnedBatchRequest {
                    req: req.clone_with_registry(None),
                    registry: req.registry.map(ContractRegistry::share),
                };
                let idx = owned_multi.len();
                ptrs.push(ptr_addr);
                owned_multi.push(cloned);
                idx
            })
        };
        items.push(OwnedBatchItem {
            bundle: bundle.clone(),
            req_idx,
            balance_range: range.map(|r| r.start..r.end),
        });
    }

    let reqs = single_req.map_or_else(|| BatchRequests::Multi(owned_multi), BatchRequests::Single);
    Some((reqs, items))
}

static ACTIVE_EXTRA_SIM_WORKERS: AtomicUsize = AtomicUsize::new(0);

/// RAII lease releasing process-wide simulation worker slots on drop.
struct SimWorkerBudgetLease {
    leased_extra: usize,
}

impl SimWorkerBudgetLease {
    fn acquire_extra(requested_extra: usize, max_total_workers: usize) -> Self {
        let cap_extra = max_total_workers.saturating_sub(1);
        if requested_extra == 0 || cap_extra == 0 {
            return Self { leased_extra: 0 };
        }
        let mut current = ACTIVE_EXTRA_SIM_WORKERS.load(Ordering::Acquire);
        loop {
            let available = cap_extra.saturating_sub(current);
            let grant = requested_extra.min(available);
            if grant == 0 {
                return Self { leased_extra: 0 };
            }
            let next = current.saturating_add(grant);
            match ACTIVE_EXTRA_SIM_WORKERS.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Self {
                        leased_extra: grant,
                    };
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for SimWorkerBudgetLease {
    fn drop(&mut self) {
        if self.leased_extra > 0 {
            ACTIVE_EXTRA_SIM_WORKERS.fetch_sub(self.leased_extra, Ordering::Release);
        }
    }
}

/// 100% local `evm2` simulation engine executing concrete [`LoweredBundle`] bytes over a static-
/// dispatch [`SimBackendDb`].
#[derive(Clone, Debug)]
pub struct Simulator {
    backend: SimBackendDb,
    gas_quote: Option<PinnedGasQuote>,
    memory_limit_bytes: u64,
    access_list_mode: Option<AccessListMode>,
    decode_events_mode: DecodeEventsMode,
}

impl Simulator {
    /// Creates a new [`Simulator`] backed by `backend` (`OfflineWitness` or `ErpcFork`) with the
    /// default per-frame EVM memory cap ([`DEFAULT_SIM_MEMORY_LIMIT_BYTES`]).
    #[must_use]
    pub const fn new(backend: SimBackendDb) -> Self {
        Self {
            backend,
            gas_quote: None,
            memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            access_list_mode: None,
            decode_events_mode: DecodeEventsMode::Eager,
        }
    }

    /// Supplies a gas quote for an offline Nitro simulation or reuses a live batch's quote.
    /// The quote must bind the same chain, height and hash as every candidate's state.
    #[must_use]
    pub const fn with_pinned_gas_quote(mut self, gas_quote: PinnedGasQuote) -> Self {
        self.gas_quote = Some(gas_quote);
        self
    }

    /// Overrides the per-frame `evm2` memory limit in bytes enforced during simulation.
    ///
    /// Exceeding this bound terminates execution fail-closed with
    /// [`SimError::ResourceBudgetExceeded`].
    #[must_use]
    pub const fn with_memory_limit_bytes(mut self, memory_limit_bytes: u64) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    /// Overrides whether EIP-2930 access lists are recorded during transaction execution.
    ///
    /// By default, [`Self::simulate_bundle`] collects access lists ([`AccessListMode::Enabled`]),
    /// while [`Self::simulate_candidates`] and [`Self::simulate_candidates_with_tx_balance_ranges`]
    /// skip access-list stepping ([`AccessListMode::Disabled`]) for faster top-N screening.
    #[must_use]
    pub const fn with_access_list_mode(mut self, mode: AccessListMode) -> Self {
        self.access_list_mode = Some(mode);
        self
    }

    /// Configures whether committed EVM logs are ABI-decoded eagerly during simulation
    /// ([`DecodeEventsMode::Eager`], default) or deferred until
    /// [`SimulationOutput::decode_deferred_events`] is called on the selected winner
    /// ([`DecodeEventsMode::Deferred`]).
    #[must_use]
    pub const fn with_decode_events_mode(mut self, mode: DecodeEventsMode) -> Self {
        self.decode_events_mode = mode;
        self
    }

    /// Returns a lightweight `Arc`-shared handle to this [`Simulator`] without deep copying.
    #[inline]
    fn share(&self) -> Self {
        Self {
            backend: self.backend.share(),
            gas_quote: self.gas_quote,
            memory_limit_bytes: self.memory_limit_bytes,
            access_list_mode: self.access_list_mode,
            decode_events_mode: self.decode_events_mode,
        }
    }

    /// Borrows the underlying [`SimBackendDb`].
    #[must_use]
    pub const fn backend(&self) -> &SimBackendDb {
        &self.backend
    }

    /// Returns the configured per-frame EVM memory limit in bytes.
    #[must_use]
    pub const fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    /// Runs the full 7-step local `evm2` simulation pipeline against `bundle` and `req`.
    ///
    /// Executes the exact lowered bytes inside an isolated zero-clone [`Evm2ReplaySession`] write
    /// overlay without mutating the base witness/fork snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SimError`] on `ExecutionId` mismatch (`FC-01`), block/reorg mismatch, unsupported
    /// chain or hardfork (`FC-08`), pre-state contract/proxy verification failure (`FC-02`,
    /// `E3031`..`E3034`), missing witness / RPC unavailability, or resource budget exhaustion.
    pub fn simulate_bundle(
        &self,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
    ) -> Result<SimulationOutput, SimError> {
        let access_list_mode = self.access_list_mode.unwrap_or(AccessListMode::Enabled);
        let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
        let output =
            self.simulate_with_lease(&mut lease, bundle, req, None, access_list_mode, None)?;
        if output.report.certificate.is_some() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(output)
    }

    /// Runs each candidate in its own zero-clone write overlay over the simulator's shared read
    /// cache.
    ///
    /// Results retain exact deterministic input order, including individual simulation errors.
    /// Live canonicality is checked once at the end, before any result can be used.
    ///
    /// # Errors
    ///
    /// Returns a batch-level error if the shared pinned block fails canonicality verification.
    pub fn simulate_candidates(
        &self,
        candidates: &[(&LoweredBundle, &SimulationRequest<'_>)],
    ) -> Result<Vec<Result<SimulationOutput, SimError>>, SimError> {
        self.simulate_candidates_with_tx_balance_ranges(
            candidates.iter().map(|&(bundle, req)| (bundle, req, None)),
        )
    }

    /// Simulates candidates over ONE shared [`SimBackendDb`] read cache with isolated zero-clone
    /// overlays and optionally measures tracked ERC-20 balances across a contiguous range of
    /// sealed transactions, excluding any surrounding statements.
    ///
    /// When `candidates.len() >= 2` and multiple hardware threads are available, partitions
    /// candidates deterministically across `std::thread::scope` workers, reusing one warm
    /// [`Evm2ReplaySession`] per worker plus shared batch-scoped pre-state verification and L0
    /// observation caches while collecting outputs in exact input order. Single-candidate calls
    /// execute inline on the calling thread with zero thread-spawn overhead.
    ///
    /// Uses [`AccessListMode::Disabled`] by default for maximum top-N throughput unless overridden
    /// via [`Self::with_access_list_mode`].
    fn batch_worker_count(
        &self,
        items: &[(
            &LoweredBundle,
            &SimulationRequest<'_>,
            Option<&Range<usize>>,
        )],
    ) -> usize {
        let max_workers = available_sim_parallelism().min(DEFAULT_SIM_CPU_WORKERS);
        // Remote `ErpcFork` batches overlap network RTTs across candidates up to the process-wide
        // worker budget, whereas small in-memory `OfflineWitness` batches run faster on a single
        // warm `WorkerSessions` without paying OS thread creation + cold per-worker `Evm2`
        // jump-table rebuilds.
        match &self.backend {
            SimBackendDb::ErpcFork(_) => items.len().min(max_workers),
            SimBackendDb::OfflineWitness(_) => {
                let total_txs: usize = items
                    .iter()
                    .map(|(bundle, _, _)| bundle.transactions.len().max(1))
                    .sum();
                if items.len() >= 4 && total_txs >= 8 {
                    (total_txs / 2).clamp(1, items.len().min(max_workers))
                } else {
                    1
                }
            }
        }
    }

    fn prefetch_batch_if_fork_db(
        &self,
        items: &[(
            &LoweredBundle,
            &SimulationRequest<'_>,
            Option<&Range<usize>>,
        )],
    ) -> Result<(), SimError> {
        let SimBackendDb::ErpcFork(db) = &self.backend else {
            return Ok(());
        };
        let valid_pairs: Vec<(&LoweredBundle, &SimulationRequest<'_>)> = items
            .iter()
            .filter_map(|&(bundle, req, _)| {
                validate_bundle_context(bundle, req, &self.backend)
                    .is_ok()
                    .then_some((bundle, req))
            })
            .collect();
        if let Err(err @ SimError::ReorgDetected { .. }) = db.prefetch_for_bundles(&valid_pairs) {
            return Err(err);
        }
        Ok(())
    }

    /// Simulates a batch of candidate bundles, returning outputs in exact input order while
    /// executing multi-candidate batches deterministically across the bounded persistent warm
    /// worker pool (falling back to `std::thread::scope` when a borrowed `ContractRegistry` is
    /// supplied).
    ///
    /// # Errors
    ///
    /// Returns a batch-level error if the shared pinned block fails canonicality verification.
    pub fn simulate_candidates_with_tx_balance_ranges<'a>(
        &self,
        candidates: impl IntoIterator<
            Item = (
                &'a LoweredBundle,
                &'a SimulationRequest<'a>,
                Option<&'a Range<usize>>,
            ),
        >,
    ) -> Result<Vec<Result<SimulationOutput, SimError>>, SimError> {
        let access_list_mode = self.access_list_mode.unwrap_or(AccessListMode::Disabled);
        let items: Vec<_> = candidates.into_iter().collect();
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let outputs: Vec<Result<SimulationOutput, SimError>> = if items.len() == 1 {
            let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
            items
                .into_iter()
                .map(|(bundle, req, range)| {
                    self.simulate_with_lease(&mut lease, bundle, req, range, access_list_mode, None)
                })
                .collect()
        } else {
            self.prefetch_batch_if_fork_db(&items)?;
            let desired_workers = self.batch_worker_count(&items);
            let worker_lease = SimWorkerBudgetLease::acquire_extra(
                desired_workers.saturating_sub(1),
                DEFAULT_SIM_CPU_WORKERS,
            );
            let worker_count = worker_lease.leased_extra.saturating_add(1);
            if worker_count <= 1 {
                let caches = BatchSimCaches::new();
                let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
                items
                    .into_iter()
                    .map(|(bundle, req, range)| {
                        self.simulate_with_lease(
                            &mut lease,
                            bundle,
                            req,
                            range,
                            access_list_mode,
                            Some(&caches),
                        )
                    })
                    .collect()
            } else if let Some(out) =
                self.try_execute_batch_on_persistent_pool(&items, worker_count, access_list_mode)
            {
                out
            } else {
                let caches = BatchSimCaches::new();
                self.execute_batch_scoped(&items, worker_count, access_list_mode, &caches)
            }
        };

        if !outputs.is_empty() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(outputs)
    }

    fn execute_batch_scoped(
        &self,
        items: &[(
            &LoweredBundle,
            &SimulationRequest<'_>,
            Option<&Range<usize>>,
        )],
        worker_count: usize,
        access_list_mode: AccessListMode,
        caches: &BatchSimCaches,
    ) -> Vec<Result<SimulationOutput, SimError>> {
        let chunk_size = items.len().div_ceil(worker_count);
        let mut slots: Vec<Option<Result<SimulationOutput, SimError>>> =
            (0..items.len()).map(|_| None).collect();
        std::thread::scope(|scope| {
            let mut item_chunks = items.chunks(chunk_size);
            let mut slot_chunks = slots.chunks_mut(chunk_size);
            let first_pair = item_chunks.next().zip(slot_chunks.next());
            for (item_chunk, slot_chunk) in item_chunks.zip(slot_chunks) {
                scope.spawn(move || {
                    let mut lease = PooledWorkerLease::acquire_ephemeral(&self.backend);
                    for (&(bundle, req, range), out_slot) in
                        item_chunk.iter().zip(slot_chunk.iter_mut())
                    {
                        *out_slot = Some(self.simulate_with_lease(
                            &mut lease,
                            bundle,
                            req,
                            range,
                            access_list_mode,
                            Some(caches),
                        ));
                    }
                });
            }
            if let Some((item_chunk, slot_chunk)) = first_pair {
                let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
                for (&(bundle, req, range), out_slot) in
                    item_chunk.iter().zip(slot_chunk.iter_mut())
                {
                    *out_slot = Some(self.simulate_with_lease(
                        &mut lease,
                        bundle,
                        req,
                        range,
                        access_list_mode,
                        Some(caches),
                    ));
                }
            }
        });
        slots.into_iter().flatten().collect()
    }

    fn try_execute_batch_on_persistent_pool(
        &self,
        items: &[(
            &LoweredBundle,
            &SimulationRequest<'_>,
            Option<&Range<usize>>,
        )],
        worker_count: usize,
        access_list_mode: AccessListMode,
    ) -> Option<Vec<Result<SimulationOutput, SimError>>> {
        let (&(first_bundle, first_req, first_range), remote_slice) = items.split_first()?;
        if remote_slice.is_empty() {
            let caches = BatchSimCaches::new();
            let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
            return Some(vec![self.simulate_with_lease(
                &mut lease,
                first_bundle,
                first_req,
                first_range,
                access_list_mode,
                Some(&caches),
            )]);
        }
        let pool = persistent_sim_worker_pool();
        if pool.worker_count() == 0 {
            return None;
        }
        let chunk_size = items.len().div_ceil(worker_count);
        let needed_remote = items.chunks(chunk_size).len().saturating_sub(1);
        if needed_remote == 0 {
            let caches = BatchSimCaches::new();
            let mut lease = PooledWorkerLease::acquire_pooled(&self.backend);
            return Some(
                items
                    .iter()
                    .map(|&(bundle, req, range)| {
                        self.simulate_with_lease(
                            &mut lease,
                            bundle,
                            req,
                            range,
                            access_list_mode,
                            Some(&caches),
                        )
                    })
                    .collect(),
            );
        }

        let (reqs, remote_items) = build_remote_owned_batch(remote_slice)?;
        let job = Arc::new(BatchSharedJob::new(
            self.share(),
            BatchSimCaches::new(),
            reqs,
            access_list_mode,
            remote_items,
        ));
        pool.submit(&job, needed_remote);

        // Calling thread executes item 0 in-place (zero clone of item 0), then dynamically steals
        // any remaining items from `job.next_idx` so slow worker wakeups never create tail latency.
        let mut lease = Some(PooledWorkerLease::acquire_pooled(&self.backend));
        let first_output = lease.as_mut().map_or_else(
            || {
                Err(SimError::EvmExecutionError(
                    "missing simulation worker".to_owned(),
                ))
            },
            |active_lease| {
                self.simulate_with_lease(
                    active_lease,
                    first_bundle,
                    first_req,
                    first_range,
                    access_list_mode,
                    Some(&job.caches),
                )
            },
        );
        job.run_stealing_loop(&mut lease);
        drop(lease);

        job.wait_items();
        let panic_outcome = job.worker_panic.lock().take();
        if let Some(Err(panic_payload)) = panic_outcome {
            std::panic::resume_unwind(panic_payload);
        }

        let mut outputs = Vec::with_capacity(items.len());
        outputs.push(first_output);
        for slot in &job.results {
            outputs.push(slot.lock().take().unwrap_or_else(|| {
                Err(SimError::EvmExecutionError(
                    "missing parallel simulation worker output".to_owned(),
                ))
            }));
        }
        Some(outputs)
    }

    fn simulate_with_lease(
        &self,
        lease: &mut PooledWorkerLease,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        balance_range: Option<&Range<usize>>,
        access_list_mode: AccessListMode,
        caches: Option<&BatchSimCaches>,
    ) -> Result<SimulationOutput, SimError> {
        let Some(worker) = lease.worker_mut() else {
            return Err(SimError::EvmExecutionError(
                "missing simulation worker".to_owned(),
            ));
        };
        self.simulate_with_worker(worker, bundle, req, balance_range, access_list_mode, caches)
    }

    fn seed_shared_op_base_l1_params(
        &self,
        session: &mut Evm2ReplaySession<'_, SimBackendDb>,
        block_hash: B256,
        caches: &BatchSimCaches,
    ) {
        let (upgrade, spec_id) = match session.chain_sim() {
            ChainSimulator::BaseMainnet(ctx) | ChainSimulator::Optimism(ctx)
                if matches!(ctx.l1_fee_config, BaseL1FeeConfig::LoadFromPredeploy) =>
            {
                (ctx.upgrade, ctx.op_base_spec_id())
            }
            _ => return,
        };
        let key = (block_hash, upgrade);
        if let Some(params) = caches.l1_params.get_with(&key, |p| *p) {
            session.seed_op_base_l1_params(&params);
            return;
        }
        if let Ok(params) = load_l1_fee_params_from_state(&self.backend, spec_id) {
            caches.l1_params.insert(key, params);
            session.seed_op_base_l1_params(&params);
        }
    }

    fn build_candidate_chain_sim(
        &self,
        req: &SimulationRequest<'_>,
    ) -> Result<ChainSimulator, SimError> {
        let mut chain_sim = ChainSimulator::for_header(
            req.header,
            req.block_mode,
            req.beneficiary,
            req.base_l1_fee_config.share(),
        )?
        .with_prevrandao(req.prevrandao)
        .with_memory_limit_bytes(self.memory_limit_bytes);

        if let ChainSimulator::ArbitrumOne(ctx) = &mut chain_sim {
            let quote = match (&self.gas_quote, &self.backend) {
                (Some(quote), _) => *quote,
                (None, SimBackendDb::ErpcFork(db)) => db.pinned_gas_quote()?,
                (None, SimBackendDb::OfflineWitness(_)) => {
                    return Err(SimError::ContextMismatch(
                        "offline Arbitrum simulation requires a pinned Nitro gas quote".to_owned(),
                    ));
                }
            };
            if quote.chain != req.header.chain
                || quote.block_number != req.header.block_number
                || quote.block_hash != req.header.block_hash
                || !matches!(quote.da_model, RollupDaModel::ArbitrumNitro { .. })
            {
                return Err(SimError::ContextMismatch(
                    "Nitro gas quote does not match the pinned simulation block".to_owned(),
                ));
            }
            ctx.da_model = Some(quote.da_model);
        }
        Ok(chain_sim)
    }

    fn simulate_with_worker(
        &self,
        worker: &mut WorkerSessions,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        balance_range: Option<&Range<usize>>,
        access_list_mode: AccessListMode,
        caches: Option<&BatchSimCaches>,
    ) -> Result<SimulationOutput, SimError> {
        // Step 1: Context pinning (including DB header binding & rejecting caller nonce overrides),
        // ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        let execution_id = validate_bundle_context(bundle, req, &self.backend)?;
        if caches.is_none()
            && let SimBackendDb::ErpcFork(db) = &self.backend
            && let Err(err @ SimError::ReorgDetected { .. }) = db.prefetch_for_bundle(bundle, req)
        {
            return Err(err);
        }
        let witness_pinning = if self.backend.pinned_header().is_some() {
            WitnessPinningStatus::Pinned
        } else {
            WitnessPinningStatus::Unpinned
        };
        let chain_sim = self.build_candidate_chain_sim(req)?;

        // Reuse this worker's warm `Evm2ReplaySession` across candidates via selective dirty-key
        // eviction (`reset_for_chain_sim` -> `reset_candidate_overlay`), preserving `cache.contracts`
        // (bytecode + SIMD jump tables) and warm `InterpreterPool` / `StoragePool`.
        let session = match &mut worker.replay {
            Some(sess) => {
                sess.reset_for_chain_sim(chain_sim);
                sess
            }
            slot @ None => slot.insert(Evm2ReplaySession::new_owned(
                chain_sim,
                Arc::clone(&worker.backend),
            )),
        };
        if let Some(batch_caches) = caches {
            self.seed_shared_op_base_l1_params(session, req.header.block_hash, batch_caches);
        }

        let managed_custody = collect_managed_custody_accounts(bundle, req);
        let prestate = verify_pre_state_contracts(
            session,
            bundle,
            req,
            &managed_custody,
            caches.map(|c| &c.prestate),
        )?;

        // Step 2: Pre-state observation (native ETH, ERC-20 balanceOf & allowance via warm
        // `Evm::call_tx`, backed by optional batch-scoped `L0ObservationCache`).
        let tracked_accounts = collect_tracked_accounts(&managed_custody, bundle, req);
        let l0_cache = caches.map(|c| &c.l0_obs);
        let mut pre = observe_pre_state_snapshot(session, &tracked_accounts, req, l0_cache)?;

        // Step 3: Execute exact immutable sealed transactions verbatim with reusable
        // `(HpmInspector, HpmAccessListInspector)`.
        let concrete_calls = materialize_exact_lowered_calls(bundle)?;
        let replay_opts = ReplayOptions {
            max_call_frames: req.max_call_frames,
            memory_limit_bytes: self.memory_limit_bytes,
            call_frames: ReplayCallFramesMode::Collect,
            access_list: access_list_mode,
            logs: ReplayLogsMode::Collect,
            commit_mode: ReplayCommitMode::Commit,
        };
        let executed = execute_calls_on_overlay(
            session,
            bundle,
            &concrete_calls,
            replay_opts,
            balance_range.map(|range| (range, req.tracked_balances.as_slice())),
            &pre.erc20,
        )?;

        // Step 4-7: Post-state diffing (including auto-discovery of EVERY custody ERC-20 token
        // touched by committed Transfer logs — M14!), revert/event decoding, scam/drain guards, &
        // cryptographic certificate.
        let post_range_matches_final_state = executed.top_level_success
            && balance_range.is_some_and(|range| range.end == concrete_calls.len());
        let precomputed_post_erc20 = if post_range_matches_final_state {
            executed.tx_range_balances.as_ref().map(|(_, after)| after)
        } else {
            None
        };
        let mut post =
            observe_state_snapshot(session, &tracked_accounts, req, precomputed_post_erc20)?;
        let committed_transfers = extract_erc20_transfers(&executed.committed_logs);
        let balance_of_failures = discover_custody_erc20_balances(
            &mut worker.pre_views,
            session,
            req.header.block_hash,
            l0_cache,
            &managed_custody,
            &committed_transfers,
            &mut pre.erc20,
            &mut post.erc20,
        );
        assemble_simulation_output(
            AssembleContext {
                bundle,
                execution_id,
                req,
                concrete_calls: &concrete_calls,
                observed: &ObservedStates { pre, post },
                managed_custody: &managed_custody,
                committed_transfers: &committed_transfers,
                balance_of_failures: &balance_of_failures,
                witness_pinning,
                l0_cache,
                decode_events_mode: self.decode_events_mode,
            },
            &mut worker.pre_views,
            session,
            executed,
            prestate,
        )
    }
}

#[cfg(test)]
mod base_differential_parity_tests {
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address};
    use hpm_domain::Chain;
    use hpm_rpc::SnapshotHeader;

    use crate::base_b20_fallback::{B20FallbackTxRequest, execute_base_b20_fallback_tx};
    use crate::chain_rules::{
        BASE_DENIM_TIMESTAMP, BASE_FEE_VAULT, BASE_JOVIAN_TIMESTAMP, BASE_L1_BLOCK_PREDEPLOY,
        BASE_L1_FEE_VAULT, BASE_OPERATOR_FEE_VAULT, BaseL1BlockInfo, BaseL1FeeConfig,
        BaseSimContext, ChainSimulator, DEFAULT_SIM_MEMORY_LIMIT_BYTES, EnvelopeFeeInput,
        SimulationBlockMode, encode_placeholder_eip1559_envelope,
    };
    use crate::db::{
        OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, SimStateRead, WitnessMissPolicy,
    };
    use crate::replay::{Evm2ReplaySession, ReplayOptions, ReplayTxRequest};

    const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
    const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
    const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
    const VAULT: Address = address!("0x4000000000000000000000000000000000000004");

    /// `DeFi` vault runtime bytecode (non-B20):
    /// - Reads slot 0 (`old = SLOAD(0)`), adds `CALLDATALOAD(0)` -> writes `SSTORE(0, new)`
    /// - Writes `CALLVALUE` to slot 1 (`SSTORE(1, CALLVALUE)`)
    /// - Emits `LOG1` with topic `keccak/marker = 0xAA` and 32-byte data = `new`
    /// - Returns `new` (32 bytes)
    fn defi_vault_bytecode() -> Vec<u8> {
        vec![
            0x60, 0x00, // PUSH1 0
            0x35, // CALLDATALOAD (delta)
            0x60, 0x00, // PUSH1 0
            0x54, // SLOAD (old)
            0x01, // ADD (new = old + delta)
            0x80, // DUP1
            0x60, 0x00, // PUSH1 0
            0x55, // SSTORE(0, new)
            0x34, // CALLVALUE
            0x60, 0x01, // PUSH1 1
            0x55, // SSTORE(1, callvalue)
            0x80, // DUP1
            0x60, 0x00, // PUSH1 0
            0x52, // MSTORE(0, new)
            0x60, 0xaa, // PUSH1 0xaa (topic0)
            0x60, 0x20, // PUSH1 32 (size)
            0x60, 0x00, // PUSH1 0 (offset)
            0xa1, // LOG1
            0x60, 0x20, // PUSH1 32
            0x60, 0x00, // PUSH1 0
            0xf3, // RETURN
        ]
    }

    fn seed_l1_block_predeploy(snap: &mut OfflineWitnessSnapshot, info: &BaseL1BlockInfo) {
        snap.insert_empty_account(BASE_L1_BLOCK_PREDEPLOY);
        snap.insert_storage(
            BASE_L1_BLOCK_PREDEPLOY,
            BaseL1BlockInfo::L1_BASE_FEE_SLOT,
            info.l1_base_fee,
        );
        let mut ecotone_scalars = [0u8; 32];
        let base_scalar = u32::try_from(info.l1_base_fee_scalar).unwrap_or(0);
        let blob_scalar =
            u32::try_from(info.l1_blob_base_fee_scalar.unwrap_or(U256::ZERO)).unwrap_or(0);
        if let Some(dst) = ecotone_scalars.get_mut(
            BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET..BaseL1BlockInfo::BASE_FEE_SCALAR_OFFSET + 4,
        ) {
            dst.copy_from_slice(&base_scalar.to_be_bytes());
        }
        if let Some(dst) = ecotone_scalars.get_mut(
            BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET
                ..BaseL1BlockInfo::BLOB_BASE_FEE_SCALAR_OFFSET + 4,
        ) {
            dst.copy_from_slice(&blob_scalar.to_be_bytes());
        }
        snap.insert_storage(
            BASE_L1_BLOCK_PREDEPLOY,
            BaseL1BlockInfo::ECOTONE_L1_FEE_SCALARS_SLOT,
            U256::from_be_bytes(ecotone_scalars),
        );
        snap.insert_storage(
            BASE_L1_BLOCK_PREDEPLOY,
            BaseL1BlockInfo::ECOTONE_L1_BLOB_BASE_FEE_SLOT,
            info.l1_blob_base_fee.unwrap_or(U256::ZERO),
        );
        let mut op_word = [0u8; 32];
        let da_scalar = info.da_footprint_gas_scalar.unwrap_or(0);
        let op_scalar = u32::try_from(info.operator_fee_scalar.unwrap_or(U256::ZERO)).unwrap_or(0);
        let op_const = u64::try_from(info.operator_fee_constant.unwrap_or(U256::ZERO)).unwrap_or(0);
        if let Some(dst) = op_word.get_mut(
            BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET
                ..BaseL1BlockInfo::DA_FOOTPRINT_GAS_SCALAR_OFFSET + 2,
        ) {
            dst.copy_from_slice(&da_scalar.to_be_bytes());
        }
        if let Some(dst) = op_word.get_mut(
            BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET
                ..BaseL1BlockInfo::OPERATOR_FEE_SCALAR_OFFSET + 4,
        ) {
            dst.copy_from_slice(&op_scalar.to_be_bytes());
        }
        if let Some(dst) = op_word.get_mut(
            BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET
                ..BaseL1BlockInfo::OPERATOR_FEE_CONSTANT_OFFSET + 8,
        ) {
            dst.copy_from_slice(&op_const.to_be_bytes());
        }
        snap.insert_storage(
            BASE_L1_BLOCK_PREDEPLOY,
            BaseL1BlockInfo::OPERATOR_FEE_SCALARS_SLOT,
            U256::from_be_bytes(op_word),
        );
    }

    #[derive(Clone, Copy)]
    enum L1ConfigSource {
        Explicit,
        Predeploy,
    }

    fn build_base_parity_fixture(
        timestamp: u64,
        block_number: u64,
        l1_source: L1ConfigSource,
    ) -> (BaseSimContext, SimBackendDb) {
        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number,
            block_hash: B256::repeat_byte(0xE1),
            parent_hash: B256::repeat_byte(0xE0),
            state_root: B256::repeat_byte(0xE2),
            timestamp,
            base_fee_per_gas: 5_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0xE3)),
        };
        let explicit_cfg = BaseL1FeeConfig::realistic_offline_post_jovian(block_number);
        let l1_info = match &explicit_cfg {
            BaseL1FeeConfig::Explicit(info) => info.as_ref().clone(),
            BaseL1FeeConfig::LoadFromPredeploy => BaseL1BlockInfo::zero(block_number),
        };
        let l1_cfg = match l1_source {
            L1ConfigSource::Predeploy => BaseL1FeeConfig::LoadFromPredeploy,
            L1ConfigSource::Explicit => explicit_cfg,
        };

        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(SENDER, U256::from(10u128.pow(19)), 0);
        snap.insert_eoa(RECEIVER, U256::from(1_234u64), 0);
        snap.insert_contract(VAULT, &defi_vault_bytecode(), U256::from(5_000u64), 1);
        snap.insert_storage(VAULT, U256::ZERO, U256::from(100u64));
        snap.insert_storage(VAULT, U256::from(1u64), U256::ZERO);
        for acct in [
            COINBASE,
            BASE_FEE_VAULT,
            BASE_L1_FEE_VAULT,
            BASE_OPERATOR_FEE_VAULT,
        ] {
            snap.insert_empty_account(acct);
        }
        if matches!(l1_source, L1ConfigSource::Predeploy) {
            seed_l1_block_predeploy(&mut snap, &l1_info);
        }
        let backend = SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            snap,
            WitnessMissPolicy::FailClosed,
        ));
        let base_ctx = BaseSimContext::from_header(
            header,
            SimulationBlockMode::HistoricalReplay,
            COINBASE,
            l1_cfg,
        )
        .expect("base ctx")
        .with_prevrandao(B256::repeat_byte(0xE3));
        (base_ctx, backend)
    }

    fn assert_base_tx_parity(
        timestamp: u64,
        block_number: u64,
        l1_source: L1ConfigSource,
        to: Address,
        value: U256,
        input: Bytes,
    ) {
        let (base_ctx, backend) = build_base_parity_fixture(timestamp, block_number, l1_source);
        let gas_limit: u64 = 250_000;
        let max_fee_per_gas: u128 = 10_000_000;
        let max_priority_fee_per_gas: u128 = 1_500_000;
        let enveloped_tx = encode_placeholder_eip1559_envelope(EnvelopeFeeInput {
            chain_id: Chain::Base.chain_id().0,
            nonce: 0,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            input: Bytes::clone(&input),
        });

        // 1. Native `evm2 1.0.0` (`OpBaseEvmTypes`) execution via `Evm2ReplaySession`.
        let mut session =
            Evm2ReplaySession::new(ChainSimulator::BaseMainnet(base_ctx.clone()), &backend);
        let native = session
            .execute_tx(
                &ReplayTxRequest::eip1559_call(
                    SENDER,
                    to,
                    value,
                    Bytes::clone(&input),
                    0,
                    gas_limit,
                    max_fee_per_gas,
                    max_priority_fee_per_gas,
                )
                .with_enveloped_tx(Bytes::clone(&enveloped_tx)),
                ReplayOptions::full_certification(64, DEFAULT_SIM_MEMORY_LIMIT_BYTES),
            )
            .expect("native evm2 OpBaseEvmTypes execution succeeds");

        // 2. Quarantined `base_b20_fallback` (`base-common-evm@990694f` / `revm 43.0.3`) reference.
        let fallback = execute_base_b20_fallback_tx(
            &base_ctx,
            &backend,
            B20FallbackTxRequest {
                tx_type: 2,
                chain_id: Some(Chain::Base.chain_id().0),
                caller: SENDER,
                kind: TxKind::Call(to),
                data: input,
                value,
                nonce: 0,
                gas_limit,
                gas_price: max_fee_per_gas,
                max_priority_fee_per_gas: Some(max_priority_fee_per_gas),
                access_list: AccessList::default(),
                authorization_list: Vec::new(),
                enveloped_tx,
                fastlz_size: None,
                access_list_mode: crate::access_list::AccessListMode::Enabled,
                max_call_frames: 64,
                memory_limit_bytes: DEFAULT_SIM_MEMORY_LIMIT_BYTES,
            },
        )
        .expect("base_b20_fallback reference execution succeeds");

        // 3. Assert 0-gas, 0-wei bit-for-bit parity across all execution & fee outputs!
        assert_eq!(native.status, fallback.status, "status parity");
        assert!(native.status, "tx must succeed");
        assert_eq!(native.output, fallback.output, "output bytes parity");
        assert_eq!(native.gas_used, fallback.gas_used, "exact gas_used parity");
        assert_eq!(
            native.l1_fee_wei, fallback.l1_fee_wei,
            "exact Fjord L1 DA fee parity"
        );
        assert_eq!(
            native.operator_fee_wei, fallback.operator_fee_wei,
            "exact Jovian operator fee parity"
        );
        assert_eq!(native.logs, fallback.logs, "emitted logs parity");

        // 4. Assert exact post-state account & vault balance deltas!
        assert_base_state_parity(
            &session.state_view(),
            &backend.overlay(&fallback.state_delta),
        );
    }

    fn assert_base_state_parity<A: SimStateRead, B: SimStateRead>(
        native_view: &A,
        fallback_view: &B,
    ) {
        for acct in [
            SENDER,
            RECEIVER,
            VAULT,
            COINBASE,
            BASE_FEE_VAULT,
            BASE_L1_FEE_VAULT,
            BASE_OPERATOR_FEE_VAULT,
        ] {
            let n_bal = native_view
                .basic_account(acct)
                .expect("native account")
                .map_or(U256::ZERO, |a| a.balance);
            let f_bal = fallback_view
                .basic_account(acct)
                .expect("fallback account")
                .map_or(U256::ZERO, |a| a.balance);
            assert_eq!(n_bal, f_bal, "post-tx balance parity mismatch on {acct}");
        }
        for slot in [U256::ZERO, U256::from(1u64)] {
            let n_slot = native_view.storage_at(VAULT, slot).expect("native slot");
            let f_slot = fallback_view
                .storage_at(VAULT, slot)
                .expect("fallback slot");
            assert_eq!(n_slot, f_slot, "vault storage slot {slot} parity mismatch");
        }
    }

    #[test]
    fn base_non_b20_defi_tx_has_exact_parity_between_native_evm2_and_base_b20_fallback() {
        let vault_input = Bytes::from(U256::from(777u64).to_be_bytes::<32>());
        // Jovian + Explicit L1 fee config (DeFi vault call with storage + value + LOG1)
        assert_base_tx_parity(
            BASE_JOVIAN_TIMESTAMP + 3_600,
            40_000_000,
            L1ConfigSource::Explicit,
            VAULT,
            U256::from(25_000u64),
            Bytes::clone(&vault_input),
        );
        // Denim + Explicit L1 fee config (DeFi vault call)
        assert_base_tx_parity(
            BASE_DENIM_TIMESTAMP + 3_600,
            64_100_000,
            L1ConfigSource::Explicit,
            VAULT,
            U256::from(42_000u64),
            Bytes::clone(&vault_input),
        );
        // Denim + LoadFromPredeploy (`L1Block` 0x4200..0015 storage slots) (DeFi vault call)
        assert_base_tx_parity(
            BASE_DENIM_TIMESTAMP + 3_600,
            64_100_000,
            L1ConfigSource::Predeploy,
            VAULT,
            U256::from(10_000u64),
            vault_input,
        );
        // Denim + LoadFromPredeploy (plain native ETH transfer)
        assert_base_tx_parity(
            BASE_DENIM_TIMESTAMP + 3_600,
            64_100_000,
            L1ConfigSource::Predeploy,
            RECEIVER,
            U256::from(1_000_000u64),
            Bytes::new(),
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs minimal OfflineWitness fixture and validates batch_worker_count across tiny and multi-hop finalist sizes"
    )]
    fn batch_worker_count_parallelizes_multi_hop_finalists_and_keeps_tiny_batches_serial() {
        use std::collections::{BTreeMap, BTreeSet};

        use hpm_domain::{
            AssetId, BorrowAuthority, Bps, ExecutionTarget, HealthBand, MandateMode,
            MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
        };
        use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};

        use super::{
            AssetBasePrice, PostConditionEnforcement, RegistryEnforcement, SimulationRequest,
            Simulator,
        };

        let header = SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_000_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xA9),
            state_root: B256::repeat_byte(0xAB),
            timestamp: 1_800_000_000,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x11)),
        };
        let sim = Simulator::new(SimBackendDb::OfflineWitness(OfflineWitnessDb::new(
            OfflineWitnessSnapshot::pinned_to(header),
            WitnessMissPolicy::AllowEmptyAccountLookup,
        )));

        let health = HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden).expect("hb");
        let mandate = RiskMandate {
            name: String::from("worker-count-test"),
            chains: BTreeSet::from([Chain::EthereumMainnet]),
            protocols: BTreeSet::from([ProtocolId::Weth]),
            max_slippage_bps: Bps::new(100).expect("bps"),
            max_drain_bps: Bps::new(1_000).expect("bps"),
            health,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Allowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        };
        let req = SimulationRequest {
            plan_id: PlanId(B256::repeat_byte(0x51)),
            header,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: COINBASE,
            prevrandao: B256::repeat_byte(0x11),
            base_l1_fee_config: BaseL1FeeConfig::zero(header.timestamp),
            mandate: mandate.clone(),
            base_currency: AssetId::native(Chain::EthereumMainnet),
            expected_execution_id: None,
            postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
            registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
            registry: None,
            contract_checks: Vec::new(),
            tracked_balances: Vec::new(),
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients: BTreeSet::new(),
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices: BTreeMap::from([(
                AssetId::native(Chain::EthereumMainnet),
                AssetBasePrice::one(),
            )]),
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: 256,
        };

        let make_bundle = |n_txs: usize| LoweredBundle {
            bundle_id: 1,
            program_id: ProgramId(B256::repeat_byte(0x01)),
            wave: 0,
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::RawCalldata,
            sender: SENDER,
            executor: SENDER,
            target_address: RECEIVER,
            native_value: U256::ZERO,
            nonce: 0,
            max_fee_per_gas: 2_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            gas_limit: 500_000,
            block_ref: header.to_block_ref(),
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash: mandate.canonical_hash(),
            expires_at_unix_secs: header.timestamp + 600,
            transactions: (0..n_txs)
                .map(|i| SealedTxEnvelope {
                    to: RECEIVER,
                    value: U256::ZERO,
                    nonce: u64::try_from(i).unwrap_or(0),
                    data: bytes::Bytes::new(),
                })
                .collect(),
            required_boundaries: Vec::new(),
            sealed_code_pins: Vec::new(),
            postcondition_commitment: None,
            payload: LoweredPayload::RawCalldata {
                txs: (0..n_txs)
                    .map(|_| RawCallTx {
                        to: RECEIVER,
                        value: U256::ZERO,
                        call_data: bytes::Bytes::new(),
                    })
                    .collect(),
            },
        };

        let single_tx_bundle = make_bundle(1);
        let two_tx_bundle = make_bundle(2);

        // Tiny batches (1..3 items or < 8 total txs) stay serial to avoid thread-spawn overhead.
        let tiny_3 = vec![(&two_tx_bundle, &req, None); 3];
        assert_eq!(sim.batch_worker_count(&tiny_3), 1);
        let four_1tx = vec![(&single_tx_bundle, &req, None); 4];
        assert_eq!(sim.batch_worker_count(&four_1tx), 1);

        // Multi-hop Top-5 / Top-10 / Top-15 finalists parallelize when > 1 core is available.
        let max_workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(super::DEFAULT_SIM_CPU_WORKERS);
        let batch_five = vec![(&two_tx_bundle, &req, None); 5];
        assert_eq!(sim.batch_worker_count(&batch_five), 5.min(max_workers));
        let batch_ten = vec![(&two_tx_bundle, &req, None); 10];
        assert_eq!(sim.batch_worker_count(&batch_ten), 10.min(max_workers));
        let batch_fifteen = vec![(&two_tx_bundle, &req, None); 15];
        assert_eq!(sim.batch_worker_count(&batch_fifteen), 15.min(max_workers));
    }
}

#[cfg(test)]
mod warm_worker_pool_isolation_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{Address, B256, U256, address};
    use bytes::Bytes;
    use hpm_domain::{
        AssetId, BorrowAuthority, Bps, Chain, ExecutionTarget, HealthBand, MandateMode,
        MetamorphicPolicy, PlanId, ProgramId, ProtocolId, RawCalldataPolicy, RiskMandate,
    };
    use hpm_execution_ir::{LoweredBundle, LoweredPayload, RawCallTx, SealedTxEnvelope};
    use hpm_rpc::SnapshotHeader;

    use super::{
        AssetBasePrice, BaseL1FeeConfig, PostConditionEnforcement, RegistryEnforcement,
        SimulationRequest, Simulator, available_sim_parallelism,
    };
    use crate::access_list::AccessListMode;
    use crate::chain_rules::{MAINNET_BPO2_TIMESTAMP, SimulationBlockMode};
    use crate::db::{OfflineWitnessDb, OfflineWitnessSnapshot, SimBackendDb, WitnessMissPolicy};

    const SENDER: Address = address!("0x1000000000000000000000000000000000000001");
    const RECEIVER: Address = address!("0x2000000000000000000000000000000000000002");
    const COINBASE: Address = address!("0x3000000000000000000000000000000000000003");
    const VAULT: Address = address!("0x4000000000000000000000000000000000000004");
    const REVERTER: Address = address!("0x5000000000000000000000000000000000000005");

    /// Mutating vault bytecode: `new = SLOAD(0) + CALLDATALOAD(0); SSTORE(0, new); SSTORE(1, CALLVALUE); LOG1(topic=0xAA, new); RETURN(new)`.
    fn vault_bytecode() -> Vec<u8> {
        vec![
            0x60, 0x00, 0x35, 0x60, 0x00, 0x54, 0x01, 0x80, 0x60, 0x00, 0x55, 0x34, 0x60, 0x01,
            0x55, 0x80, 0x60, 0x00, 0x52, 0x60, 0xaa, 0x60, 0x20, 0x60, 0x00, 0xa1, 0x60, 0x20,
            0x60, 0x00, 0xf3,
        ]
    }

    /// Always-reverting contract bytecode (`PUSH1 0; PUSH1 0; REVERT`).
    fn revert_bytecode() -> Vec<u8> {
        vec![0x60, 0x00, 0x60, 0x00, 0xfd]
    }

    fn mainnet_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 25_800_000,
            block_hash: B256::repeat_byte(0xAA),
            parent_hash: B256::repeat_byte(0xA9),
            state_root: B256::repeat_byte(0xAB),
            timestamp: MAINNET_BPO2_TIMESTAMP + 3_600,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: Some(50_000_000),
            prevrandao: Some(B256::repeat_byte(0x77)),
        }
    }

    fn build_db(initial_slot0: u64, receiver_bal: u64) -> OfflineWitnessDb {
        let header = mainnet_header();
        let mut snap = OfflineWitnessSnapshot::pinned_to(header);
        snap.insert_eoa(SENDER, U256::from(10_000_000_000_000_000_000u128), 0);
        snap.insert_eoa(RECEIVER, U256::from(receiver_bal), 0);
        snap.insert_contract(VAULT, &vault_bytecode(), U256::from(5_000u64), 1);
        snap.insert_storage(VAULT, U256::ZERO, U256::from(initial_slot0));
        snap.insert_storage(VAULT, U256::from(1u64), U256::ZERO);
        snap.insert_contract(REVERTER, &revert_bytecode(), U256::ZERO, 1);
        snap.insert_empty_account(COINBASE);
        OfflineWitnessDb::new(snap, WitnessMissPolicy::FailClosed)
    }

    fn sample_mandate() -> RiskMandate {
        let mut chains = BTreeSet::new();
        chains.insert(Chain::EthereumMainnet);
        let mut protocols = BTreeSet::new();
        protocols.insert(ProtocolId::Weth);
        let health =
            HealthBand::new(15_000, 500, 12_000, BorrowAuthority::Forbidden).expect("health");
        RiskMandate {
            name: "pool-test-mandate".to_owned(),
            chains,
            protocols,
            max_slippage_bps: Bps::new(50).expect("bps"),
            max_drain_bps: Bps::new(500).expect("bps"),
            health,
            mode: MandateMode::Passive,
            raw_calldata: RawCalldataPolicy::Allowed,
            metamorphic: MetamorphicPolicy::RejectSelfDestruct,
        }
    }

    fn build_req<'a>(header: SnapshotHeader) -> SimulationRequest<'a> {
        let mut prices = BTreeMap::new();
        prices.insert(
            AssetId::native(Chain::EthereumMainnet),
            AssetBasePrice::one(),
        );
        let mut recipients = BTreeSet::new();
        recipients.insert(RECEIVER);
        recipients.insert(VAULT);
        recipients.insert(REVERTER);
        SimulationRequest {
            plan_id: PlanId(B256::repeat_byte(0x22)),
            header,
            block_mode: SimulationBlockMode::HistoricalReplay,
            beneficiary: COINBASE,
            prevrandao: B256::repeat_byte(0x77),
            base_l1_fee_config: BaseL1FeeConfig::LoadFromPredeploy,
            mandate: sample_mandate(),
            base_currency: AssetId::native(Chain::EthereumMainnet),
            expected_execution_id: None,
            postcondition_enforcement: PostConditionEnforcement::AllowUnguardedDryRun,
            registry_enforcement: RegistryEnforcement::AllowUnregisteredDryRun,
            registry: None,
            contract_checks: Vec::new(),
            tracked_balances: Vec::new(),
            tracked_allowances: Vec::new(),
            allowed_spenders: BTreeSet::new(),
            allowed_recipients: recipients,
            managed_accounts: BTreeSet::new(),
            void_return_erc20_allowlist: BTreeSet::new(),
            expected_safe_module: None,
            asset_prices: prices,
            realizable_unwind_override_base: None,
            health_readings: Vec::new(),
            health_probes: Vec::new(),
            expected_outputs: Vec::new(),
            max_call_frames: 256,
        }
    }

    fn build_raw_bundle(
        bundle_id: u32,
        header: SnapshotHeader,
        txs: &[(Address, U256, Bytes)],
    ) -> LoweredBundle {
        let mandate_hash = sample_mandate().canonical_hash();
        let first_to = txs.first().map_or(RECEIVER, |(to, _, _)| *to);
        let total_val = txs
            .iter()
            .fold(U256::ZERO, |acc, (_, val, _)| acc.saturating_add(*val));
        let sealed_txs: Vec<SealedTxEnvelope> = txs
            .iter()
            .enumerate()
            .map(|(idx, (to, value, data))| SealedTxEnvelope {
                to: *to,
                value: *value,
                nonce: u64::try_from(idx).expect("u64"),
                data: Bytes::clone(data),
            })
            .collect();
        let raw_txs: Vec<RawCallTx> = txs
            .iter()
            .map(|(to, value, data)| RawCallTx {
                to: *to,
                value: *value,
                call_data: Bytes::clone(data),
            })
            .collect();
        LoweredBundle {
            bundle_id,
            program_id: ProgramId(B256::repeat_byte(0x11)),
            wave: 0,
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::RawCalldata,
            sender: SENDER,
            executor: SENDER,
            target_address: first_to,
            native_value: total_val,
            nonce: 0,
            max_fee_per_gas: 5_000_000_000,
            max_priority_fee_per_gas: 2_000_000_000,
            gas_limit: 250_000,
            block_ref: header.to_block_ref(),
            verified_codehashes: BTreeMap::new(),
            verified_impl_codehashes: BTreeMap::new(),
            mandate_hash,
            expires_at_unix_secs: header.timestamp.saturating_add(600),
            transactions: sealed_txs,
            required_boundaries: Vec::new(),
            sealed_code_pins: Vec::new(),
            postcondition_commitment: None,
            payload: LoweredPayload::RawCalldata { txs: raw_txs },
        }
    }

    fn vault_delta_calldata(delta: u64) -> Bytes {
        Bytes::copy_from_slice(&U256::from(delta).to_be_bytes::<32>())
    }

    fn first_vault_return_word(out: &super::SimulationOutput) -> U256 {
        let frame = out.call_frames.first().expect("vault call frame emitted");
        U256::from_be_slice(frame.output.as_ref())
    }

    #[test]
    fn pooled_worker_session_isolates_state_mutations_across_calls_on_same_db() {
        // Run on a dedicated thread so TLS state is completely isolated from parallel tests.
        std::thread::spawn(|| {
            let header = mainnet_header();
            let db = build_db(100, 1_234);
            let sim = Simulator::new(SimBackendDb::OfflineWitness(db));
            let req = build_req(header);

            // 1. Mutating bundle: SSTORE(0, 100 + 777 = 877), SSTORE(1, 25_000), nonce 0 -> 1.
            let b_mutate = build_raw_bundle(
                1,
                header,
                &[(VAULT, U256::from(25_000u64), vault_delta_calldata(777))],
            );
            let out_cold = sim
                .simulate_bundle(&b_mutate, &req)
                .expect("mutating bundle succeeds");
            assert!(out_cold.report.success);
            assert_eq!(first_vault_return_word(&out_cold), U256::from(877u64));
            assert!(out_cold.report.state_diff_summary.storage_writes >= 2);

            // 2. Clean bundle on the EXACT SAME pooled session at nonce 0: must see clean slot 0
            //    (100 + 1 = 101, NOT 878!) and untouched nonce 0 / sender balance!
            let b_clean = build_raw_bundle(
                2,
                header,
                &[(VAULT, U256::from(500u64), vault_delta_calldata(1))],
            );
            let out_clean = sim
                .simulate_bundle(&b_clean, &req)
                .expect("clean bundle succeeds at nonce 0 on reused session");
            assert!(out_clean.report.success);
            assert_eq!(
                first_vault_return_word(&out_clean),
                U256::from(101u64),
                "reused pooled session MUST NOT leak prior SSTORE mutations"
            );

            // 3. Reverting bundle on the same pooled session, followed by another clean bundle.
            let b_revert = build_raw_bundle(3, header, &[(REVERTER, U256::ZERO, Bytes::new())]);
            let out_revert = sim
                .simulate_bundle(&b_revert, &req)
                .expect("revert bundle returns SimulationOutput");
            assert!(!out_revert.report.success);

            let b_after_revert = build_raw_bundle(
                4,
                header,
                &[(VAULT, U256::from(10u64), vault_delta_calldata(5))],
            );
            let out_after_revert = sim
                .simulate_bundle(&b_after_revert, &req)
                .expect("clean bundle after revert succeeds at nonce 0");
            assert!(out_after_revert.report.success);
            assert_eq!(
                first_vault_return_word(&out_after_revert),
                U256::from(105u64)
            );

            // 4. Re-running Bundle 1 on warm pool must match cold execution bit-for-bit.
            let out_warm = sim
                .simulate_bundle(&b_mutate, &req)
                .expect("warm re-run succeeds");
            let cold_json = serde_json::to_vec(&out_cold.report).expect("serialize cold");
            let warm_json = serde_json::to_vec(&out_warm.report).expect("serialize warm");
            assert_eq!(
                blake3::hash(&cold_json),
                blake3::hash(&warm_json),
                "cold and warm pooled SimulationReport must match bit-for-bit"
            );
        })
        .join()
        .expect("isolation test thread panicked");
    }

    #[test]
    fn large_witness_is_released_without_evicting_a_warm_worker() {
        std::thread::spawn(|| {
            let header = mainnet_header();
            let req = build_req(header);
            let bundle = build_raw_bundle(
                10,
                header,
                &[(VAULT, U256::from(100u64), vault_delta_calldata(1))],
            );
            let small = build_db(100, 1_000);
            let warm = Simulator::new(SimBackendDb::OfflineWitness(small.share()));
            warm.simulate_bundle(&bundle, &req).expect("warm up");
            assert_eq!(small.snapshot_strong_count(), 3);

            for initial in [200_u64, 300] {
                let mut snapshot = build_db(initial, 1_000).snapshot().clone();
                for slot in 0..super::MAX_POOLED_WITNESS_ENTRIES {
                    snapshot.insert_storage(REVERTER, U256::from(slot), U256::ONE);
                }
                let db = OfflineWitnessDb::new(snapshot, WitnessMissPolicy::FailClosed);
                let sim = Simulator::new(SimBackendDb::OfflineWitness(db.share()));
                let out = sim.simulate_bundle(&bundle, &req).expect("large witness");
                assert_eq!(first_vault_return_word(&out), U256::from(initial + 1));
                let again = sim.simulate_bundle(&bundle, &req).expect("repeated run");
                assert_eq!(out.report, again.report);
                drop(sim);
                assert_eq!(db.snapshot_strong_count(), 1);
            }
            assert_eq!(small.snapshot_strong_count(), 3);
        })
        .join()
        .expect("witness release test thread panicked");
    }

    #[test]
    fn pooled_worker_lru_evicts_after_two_distinct_dbs_and_drops_arcs_cleanly() {
        std::thread::spawn(|| {
            let header = mainnet_header();
            let req = build_req(header);
            let bundle = build_raw_bundle(
                10,
                header,
                &[(VAULT, U256::from(100u64), vault_delta_calldata(1))],
            );

            let db0 = build_db(100, 1_000);
            let db1 = build_db(200, 2_000);
            let db2 = build_db(300, 3_000);
            let db3 = build_db(400, 4_000);

            // Verify `same_backing` distinguishes shared vs distinct backing Arcs.
            let b0 = SimBackendDb::OfflineWitness(db0.share());
            let b0_dup = b0.share();
            let b1 = SimBackendDb::OfflineWitness(db1.share());
            assert!(b0.same_backing(&b0_dup));
            assert!(!b0.same_backing(&b1));
            drop(b0);
            drop(b0_dup);
            drop(b1);

            let sim0 = Simulator::new(SimBackendDb::OfflineWitness(db0.share()));
            let sim1 = Simulator::new(SimBackendDb::OfflineWitness(db1.share()));
            let sim2 = Simulator::new(SimBackendDb::OfflineWitness(db2.share()));
            let sim3 = Simulator::new(SimBackendDb::OfflineWitness(db3.share()));

            // Baseline: caller `dbN` + `simN` = strong_count 2 before TLS caches anything.
            assert_eq!(db0.snapshot_strong_count(), 2);

            // Run db0 -> cached in TLS slot 0 (strong_count = 3).
            let o0 = sim0.simulate_bundle(&bundle, &req).expect("sim0");
            assert_eq!(first_vault_return_word(&o0), U256::from(101u64));
            assert_eq!(db0.snapshot_strong_count(), 3);

            // Run db1 -> cached in slot 0, db0 moves to slot 1 (both strong_count = 3).
            let o1 = sim1.simulate_bundle(&bundle, &req).expect("sim1");
            assert_eq!(first_vault_return_word(&o1), U256::from(201u64));
            assert_eq!(db0.snapshot_strong_count(), 3);
            assert_eq!(db1.snapshot_strong_count(), 3);

            // Run db2 -> evicts LRU db0 (db0 drops back to 2; db1 & db2 remain 3).
            let o2 = sim2.simulate_bundle(&bundle, &req).expect("sim2");
            assert_eq!(first_vault_return_word(&o2), U256::from(301u64));
            assert_eq!(
                db0.snapshot_strong_count(),
                2,
                "evicted db0 Arc must be dropped immediately from TLS slot"
            );
            assert_eq!(db1.snapshot_strong_count(), 3);
            assert_eq!(db2.snapshot_strong_count(), 3);

            // Re-run db1 -> cache hit promotes db1 to MRU slot 0; db2 moves to LRU slot 1.
            let o1_hit = sim1.simulate_bundle(&bundle, &req).expect("sim1 hit");
            assert_eq!(first_vault_return_word(&o1_hit), U256::from(201u64));
            assert_eq!(db1.snapshot_strong_count(), 3);
            assert_eq!(db2.snapshot_strong_count(), 3);

            // Run db3 -> evicts LRU db2 (NOT MRU db1!).
            let o3 = sim3.simulate_bundle(&bundle, &req).expect("sim3");
            assert_eq!(first_vault_return_word(&o3), U256::from(401u64));
            assert_eq!(
                db2.snapshot_strong_count(),
                2,
                "LRU db2 must be evicted when db3 enters the 2-slot pool"
            );
            assert_eq!(db1.snapshot_strong_count(), 3);
            assert_eq!(db3.snapshot_strong_count(), 3);

            // Dropping simulators and cycling away leaves caller-held db0 at strong_count == 1.
            drop(sim0);
            assert_eq!(db0.snapshot_strong_count(), 1);
        })
        .join()
        .expect("LRU eviction test thread panicked");
    }

    #[test]
    fn simulate_candidates_multithreaded_and_batched_parity_matches_unpooled_baseline() {
        assert!(available_sim_parallelism() >= 1);
        let header = mainnet_header();
        let db = build_db(100, 1_234);
        let sim = Simulator::new(SimBackendDb::OfflineWitness(db.share()))
            .with_access_list_mode(AccessListMode::Disabled);
        let req = build_req(header);

        // 20 candidates x 2 txs = 40 total txs -> triggers multi-threaded `std::thread::scope`
        // execution in `batch_worker_count` for `OfflineWitness` (>= 16 items && >= 32 txs).
        let bundles: Vec<LoweredBundle> = (0u64..20)
            .map(|i| {
                build_raw_bundle(
                    u32::try_from(i.saturating_add(1)).expect("u32"),
                    header,
                    &[
                        (
                            VAULT,
                            U256::from(100u64.saturating_add(i)),
                            vault_delta_calldata(i.saturating_add(1)),
                        ),
                        (
                            RECEIVER,
                            U256::from(1_000u64.saturating_add(i.saturating_mul(10))),
                            Bytes::new(),
                        ),
                    ],
                )
            })
            .collect();
        let pairs: Vec<(&LoweredBundle, &SimulationRequest<'_>)> =
            bundles.iter().map(|b| (b, &req)).collect();

        let cold_batch = sim
            .simulate_candidates(&pairs)
            .expect("cold multithreaded batch succeeds");
        let warm_batch = sim
            .simulate_candidates(&pairs)
            .expect("warm multithreaded batch succeeds");

        assert_eq!(cold_batch.len(), bundles.len());
        assert_eq!(warm_batch.len(), bundles.len());

        // Compare every candidate against an unpooled fresh-thread single-bundle execution.
        for (idx, ((cold_res, warm_res), bundle)) in cold_batch
            .iter()
            .zip(warm_batch.iter())
            .zip(bundles.iter())
            .enumerate()
        {
            let cold_out = cold_res.as_ref().expect("cold candidate ok");
            let warm_out = warm_res.as_ref().expect("warm candidate ok");
            let expected_slot0 =
                U256::from(101u64.saturating_add(u64::try_from(idx).expect("u64")));
            assert_eq!(first_vault_return_word(cold_out), expected_slot0);
            assert_eq!(first_vault_return_word(warm_out), expected_slot0);

            let cold_hash =
                blake3::hash(&serde_json::to_vec(&cold_out.report).expect("serialize cold"));
            let warm_hash =
                blake3::hash(&serde_json::to_vec(&warm_out.report).expect("serialize warm"));
            assert_eq!(
                cold_hash, warm_hash,
                "candidate {idx} cold vs warm report hash mismatch"
            );

            // Spot-check unpooled fresh-thread baseline parity for representative candidates.
            if idx == 0 || idx == 9 || idx == 19 {
                let db_isolated = db.share();
                let bundle_clone = bundle.clone();
                let isolated_hash = std::thread::spawn(move || {
                    let iso_sim = Simulator::new(SimBackendDb::OfflineWitness(db_isolated))
                        .with_access_list_mode(AccessListMode::Disabled);
                    let iso_req = build_req(header);
                    let iso_out = iso_sim
                        .simulate_bundle(&bundle_clone, &iso_req)
                        .expect("isolated single bundle ok");
                    blake3::hash(&serde_json::to_vec(&iso_out.report).expect("serialize iso"))
                })
                .join()
                .expect("isolated thread");
                assert_eq!(
                    cold_hash, isolated_hash,
                    "candidate {idx} batched multi-threaded output must match unpooled baseline"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises mixed success/revert/error ordering, BatchRequests::Multi, and persistent vs scoped parity"
    )]
    fn persistent_worker_pool_preserves_mixed_outcomes_distinct_requests_and_registry_fallback() {
        let header = mainnet_header();
        let db = build_db(500, 2_000);
        let sim = Simulator::new(SimBackendDb::OfflineWitness(db.share()))
            .with_access_list_mode(AccessListMode::Disabled);

        let req_a = build_req(header);
        let mut req_b = build_req(header);
        req_b.plan_id = PlanId(B256::repeat_byte(0x99));

        let mut bundles = Vec::with_capacity(10);
        for idx in 0u64..10 {
            let bid = u32::try_from(idx.saturating_add(1)).expect("u32");
            let b = match idx % 3 {
                0 => build_raw_bundle(
                    bid,
                    header,
                    &[
                        (
                            VAULT,
                            U256::from(10u64.saturating_add(idx)),
                            vault_delta_calldata(idx.saturating_add(7)),
                        ),
                        (RECEIVER, U256::from(5u64), Bytes::new()),
                    ],
                ),
                1 => build_raw_bundle(
                    bid,
                    header,
                    &[
                        (REVERTER, U256::ZERO, Bytes::new()),
                        (RECEIVER, U256::from(5u64), Bytes::new()),
                    ],
                ),
                _ => {
                    // Context-mismatch error bundle (tampered mandate hash) mixed into batch.
                    let mut bad = build_raw_bundle(
                        bid,
                        header,
                        &[
                            (VAULT, U256::ZERO, vault_delta_calldata(1)),
                            (RECEIVER, U256::ZERO, Bytes::new()),
                        ],
                    );
                    bad.mandate_hash = B256::repeat_byte(0xFF);
                    bad
                }
            };
            bundles.push(b);
        }

        // Mix two distinct SimulationRequest instances (exercises `BatchRequests::Multi`) and
        // distinct `Option<&Range<usize>>` slices across 10 candidates.
        let range0 = 0..2;
        let range1 = 0..1;
        let persistent_results = sim
            .simulate_candidates_with_tx_balance_ranges(bundles.iter().enumerate().map(|(i, b)| {
                let req = if i % 2 == 0 { &req_a } else { &req_b };
                let range = if i % 2 == 0 {
                    Some(&range0)
                } else {
                    Some(&range1)
                };
                (b, req, range)
            }))
            .expect("mixed persistent batch returns outer Ok");

        assert_eq!(persistent_results.len(), bundles.len());

        // Compare every single slot bit-for-bit against serial `simulate_bundle` AND against
        // `execute_batch_scoped` (exercised directly with the exact same inputs).
        let caches = super::BatchSimCaches::new();
        let scoped_items: Vec<_> = bundles
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let req = if i % 2 == 0 { &req_a } else { &req_b };
                let range = if i % 2 == 0 {
                    Some(&range0)
                } else {
                    Some(&range1)
                };
                (b, req, range)
            })
            .collect();
        let scoped_results =
            sim.execute_batch_scoped(&scoped_items, 5, AccessListMode::Disabled, &caches);
        assert_eq!(scoped_results.len(), persistent_results.len());

        for (idx, (pers, scoped)) in persistent_results
            .iter()
            .zip(scoped_results.iter())
            .enumerate()
        {
            match idx % 3 {
                0 => {
                    let p_out = pers.as_ref().expect("succeeding candidate");
                    let s_out = scoped.as_ref().expect("scoped succeeding candidate");
                    assert!(p_out.report.success);
                    assert_eq!(
                        first_vault_return_word(p_out),
                        U256::from(
                            500u64
                                .saturating_add(u64::try_from(idx).expect("u64"))
                                .saturating_add(7)
                        )
                    );
                    assert_eq!(
                        blake3::hash(&serde_json::to_vec(&p_out.report).expect("json p")),
                        blake3::hash(&serde_json::to_vec(&s_out.report).expect("json s")),
                        "candidate {idx} persistent vs scoped report hash mismatch"
                    );
                    assert_eq!(p_out.outcome_evidence, s_out.outcome_evidence);
                    assert_eq!(p_out.tx_range_token_deltas, s_out.tx_range_token_deltas);
                }
                1 => {
                    let p_out = pers.as_ref().expect("reverting candidate");
                    let s_out = scoped.as_ref().expect("scoped reverting candidate");
                    assert!(!p_out.report.success);
                    assert_eq!(
                        blake3::hash(&serde_json::to_vec(&p_out.report).expect("json p")),
                        blake3::hash(&serde_json::to_vec(&s_out.report).expect("json s")),
                    );
                }
                _ => {
                    assert!(pers.is_err(), "candidate {idx} must return ContextMismatch");
                    assert!(scoped.is_err(), "scoped candidate {idx} must also err");
                }
            }
        }
    }

    #[test]
    fn persistent_worker_pool_concurrent_callers_have_zero_deadlock_and_zero_db_bleed() {
        let header = mainnet_header();
        // Launch 8 simultaneous caller threads (> PERSISTENT_SIM_WORKERS) against 8 distinct DBs
        // to saturate both the worker pool and inline fallback with zero bleed or deadlock.
        std::thread::scope(|scope| {
            for caller_id in 0u64..8 {
                scope.spawn(move || {
                    let base_slot0 = 1_000u64.saturating_add(caller_id.saturating_mul(100));
                    let db = build_db(base_slot0, 5_000);
                    let sim = Simulator::new(SimBackendDb::OfflineWitness(db))
                        .with_access_list_mode(AccessListMode::Disabled);
                    let req = build_req(header);
                    let bundles: Vec<LoweredBundle> = (0u64..8)
                        .map(|i| {
                            build_raw_bundle(
                                u32::try_from(i.saturating_add(1)).expect("u32"),
                                header,
                                &[
                                    (VAULT, U256::ZERO, vault_delta_calldata(i.saturating_add(1))),
                                    (RECEIVER, U256::from(1u64), Bytes::new()),
                                ],
                            )
                        })
                        .collect();
                    let pairs: Vec<_> = bundles.iter().map(|b| (b, &req)).collect();
                    for _round in 0..6 {
                        let out = sim
                            .simulate_candidates(&pairs)
                            .expect("concurrent batch succeeds");
                        assert_eq!(out.len(), bundles.len());
                        for (idx, res) in out.iter().enumerate() {
                            let sim_out = res.as_ref().expect("candidate ok");
                            assert!(sim_out.report.success);
                            let expected = U256::from(
                                base_slot0
                                    .saturating_add(u64::try_from(idx).expect("u64"))
                                    .saturating_add(1),
                            );
                            assert_eq!(
                                first_vault_return_word(sim_out),
                                expected,
                                "caller {caller_id} candidate {idx} saw cross-DB bleed"
                            );
                        }
                    }
                });
            }
        });
    }

    #[test]
    fn persistent_worker_pool_certified_registry_batches_match_scoped_bit_for_bit() {
        let contracts_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("contracts");
        let registry = hpm_registry::ContractRegistry::load_from_dir(&contracts_dir)
            .expect("load canonical registry");

        let header = mainnet_header();
        let db = build_db(500, 10_000);
        let sim = Simulator::new(SimBackendDb::OfflineWitness(db))
            .with_access_list_mode(AccessListMode::Disabled);

        let mut req_single = build_req(header);
        req_single.registry = Some(&registry);
        req_single.registry_enforcement = RegistryEnforcement::RequireManifestForCertification;

        let mut req_alt = build_req(header);
        req_alt.registry = Some(&registry);
        req_alt.registry_enforcement = RegistryEnforcement::RequireManifestForCertification;
        req_alt.max_call_frames = 128;

        let bundles: Vec<LoweredBundle> = (0u64..16)
            .map(|i| {
                build_raw_bundle(
                    u32::try_from(i.saturating_add(1)).expect("u32"),
                    header,
                    &[
                        (VAULT, U256::ZERO, vault_delta_calldata(i.saturating_add(3))),
                        (RECEIVER, U256::from(1u64), Bytes::new()),
                    ],
                )
            })
            .collect();

        // 1. Single shared certified request across all 16 candidates.
        let single_items: Vec<_> = bundles.iter().map(|b| (b, &req_single, None)).collect();
        let pers_single = sim
            .try_execute_batch_on_persistent_pool(&single_items, 4, AccessListMode::Disabled)
            .expect("certified single-request batch MUST execute on persistent pool");
        let scoped_caches = super::BatchSimCaches::new();
        let scoped_single =
            sim.execute_batch_scoped(&single_items, 4, AccessListMode::Disabled, &scoped_caches);

        assert_eq!(pers_single.len(), scoped_single.len());
        for (idx, (p, s)) in pers_single.iter().zip(scoped_single.iter()).enumerate() {
            let p_out = p.as_ref().expect("persistent certified candidate ok");
            let s_out = s.as_ref().expect("scoped certified candidate ok");
            assert!(p_out.report.success, "candidate {idx} must succeed");
            assert_eq!(
                p_out.report.certificate, s_out.report.certificate,
                "certified single-request candidate {idx} certificate mismatch"
            );
            assert_eq!(
                blake3::hash(&serde_json::to_vec(&p_out.report).expect("json p")),
                blake3::hash(&serde_json::to_vec(&s_out.report).expect("json s")),
                "certified single-request candidate {idx} report mismatch"
            );
            assert_eq!(p_out.outcome_evidence, s_out.outcome_evidence);
        }

        // 2. Multi-request certified batch sharing the same `&ContractRegistry` across distinct reqs.
        let multi_items: Vec<_> = bundles
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let req = if i % 2 == 0 { &req_single } else { &req_alt };
                (b, req, None)
            })
            .collect();
        let pers_multi = sim
            .try_execute_batch_on_persistent_pool(&multi_items, 4, AccessListMode::Disabled)
            .expect("certified multi-request batch MUST execute on persistent pool");
        let scoped_multi =
            sim.execute_batch_scoped(&multi_items, 4, AccessListMode::Disabled, &scoped_caches);

        assert_eq!(pers_multi.len(), scoped_multi.len());
        for (idx, (p, s)) in pers_multi.iter().zip(scoped_multi.iter()).enumerate() {
            let p_out = p.as_ref().expect("persistent multi certified ok");
            let s_out = s.as_ref().expect("scoped multi certified ok");
            assert!(p_out.report.success);
            assert_eq!(
                p_out.report.certificate, s_out.report.certificate,
                "certified multi-request candidate {idx} certificate mismatch"
            );
            assert_eq!(
                blake3::hash(&serde_json::to_vec(&p_out.report).expect("json p")),
                blake3::hash(&serde_json::to_vec(&s_out.report).expect("json s")),
                "certified multi-request candidate {idx} report mismatch"
            );
            assert_eq!(p_out.outcome_evidence, s_out.outcome_evidence);
        }
    }
}

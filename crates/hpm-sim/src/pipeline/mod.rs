//! 7-Step Local `evm2` Simulation Pipeline executing exact concrete [`LoweredBundle`] artifacts
//! without re-lowering (`SPEC-03 §3.1`, `FC-01`/`FC-02`/`FC-08`/`FC-10`).
#![deny(clippy::arithmetic_side_effects)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::ops::Range;

mod certificate;
mod execute;
mod fc10_guard;
mod observe;
mod prestate;
mod report;
mod request;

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

struct WorkerSessions<'a> {
    replay: Option<Evm2ReplaySession<'a, SimBackendDb>>,
    pre_views: LazyPreViewSession<'a>,
}

impl<'a> WorkerSessions<'a> {
    const fn new(backend: &'a SimBackendDb) -> Self {
        Self {
            replay: None,
            pre_views: LazyPreViewSession::new(backend),
        }
    }
}

/// Process-wide cap on concurrently spawned simulation CPU worker threads across overlapping
/// `Simulator` batch requests so concurrent route validation and mempool evaluation never
/// oversubscribe host cores.
pub(crate) const DEFAULT_SIM_CPU_WORKERS: usize = 8;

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
        let mut worker = WorkerSessions::new(&self.backend);
        let output =
            self.simulate_with_worker(&mut worker, bundle, req, None, access_list_mode, None)?;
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
        let max_workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(DEFAULT_SIM_CPU_WORKERS);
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

    /// Simulates a batch of candidate bundles, returning outputs in exact input order while
    /// executing multi-candidate batches deterministically across `std::thread::scope` workers.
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
            let mut worker = WorkerSessions::new(&self.backend);
            items
                .into_iter()
                .map(|(bundle, req, range)| {
                    self.simulate_with_worker(
                        &mut worker,
                        bundle,
                        req,
                        range,
                        access_list_mode,
                        None,
                    )
                })
                .collect()
        } else {
            let caches = BatchSimCaches::new();
            let desired_workers = self.batch_worker_count(&items);
            let worker_lease = SimWorkerBudgetLease::acquire_extra(
                desired_workers.saturating_sub(1),
                DEFAULT_SIM_CPU_WORKERS,
            );
            let worker_count = worker_lease.leased_extra.saturating_add(1);
            if worker_count <= 1 {
                let mut worker = WorkerSessions::new(&self.backend);
                items
                    .into_iter()
                    .map(|(bundle, req, range)| {
                        self.simulate_with_worker(
                            &mut worker,
                            bundle,
                            req,
                            range,
                            access_list_mode,
                            Some(&caches),
                        )
                    })
                    .collect()
            } else {
                let chunk_size = items.len().div_ceil(worker_count);
                let mut slots: Vec<Option<Result<SimulationOutput, SimError>>> =
                    (0..items.len()).map(|_| None).collect();
                let caches_ref = &caches;
                std::thread::scope(|scope| {
                    let mut item_chunks = items.chunks(chunk_size);
                    let mut slot_chunks = slots.chunks_mut(chunk_size);
                    let first_pair = item_chunks.next().zip(slot_chunks.next());
                    for (item_chunk, slot_chunk) in item_chunks.zip(slot_chunks) {
                        scope.spawn(move || {
                            let mut worker = WorkerSessions::new(&self.backend);
                            for (&(bundle, req, range), out_slot) in
                                item_chunk.iter().zip(slot_chunk.iter_mut())
                            {
                                *out_slot = Some(self.simulate_with_worker(
                                    &mut worker,
                                    bundle,
                                    req,
                                    range,
                                    access_list_mode,
                                    Some(caches_ref),
                                ));
                            }
                        });
                    }
                    if let Some((item_chunk, slot_chunk)) = first_pair {
                        let mut worker = WorkerSessions::new(&self.backend);
                        for (&(bundle, req, range), out_slot) in
                            item_chunk.iter().zip(slot_chunk.iter_mut())
                        {
                            *out_slot = Some(self.simulate_with_worker(
                                &mut worker,
                                bundle,
                                req,
                                range,
                                access_list_mode,
                                Some(caches_ref),
                            ));
                        }
                    }
                });
                slots.into_iter().flatten().collect()
            }
        };

        if !outputs.is_empty() {
            self.backend.verify_canonical_before_certification()?;
        }
        Ok(outputs)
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

    fn simulate_with_worker<'a>(
        &'a self,
        worker: &mut WorkerSessions<'a>,
        bundle: &LoweredBundle,
        req: &SimulationRequest<'_>,
        balance_range: Option<&Range<usize>>,
        access_list_mode: AccessListMode,
        caches: Option<&BatchSimCaches>,
    ) -> Result<SimulationOutput, SimError> {
        // Step 1: Context pinning (including DB header binding & rejecting caller nonce overrides),
        // ExecutionId check (FC-01), Chain rules (FC-08), & Codehash/Proxy verification (FC-02).
        let execution_id = validate_bundle_context(bundle, req, &self.backend)?;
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
            slot @ None => slot.insert(Evm2ReplaySession::new(chain_sim, &self.backend)),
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

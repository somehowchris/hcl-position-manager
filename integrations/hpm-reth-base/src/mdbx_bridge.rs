//! Concrete zero-`dyn` MDBX state bridge confining Reth's `Box<dyn StateProvider + Send>`
//! strictly inside `integrations/hpm-reth-base` (`SPEC-14 §2.1–§2.2`, `SPEC-15 §1.2`, `ADR-030`).
//!
//! Root workspace crates (`hpm-exex-core`, `hpm-exex-indexer`, `hpm-exex-sentinel`, `hpm-sim`)
//! interact exclusively with concrete [`MdbxSnapshotHandle`] / [`CanonicalStateReader::MdbxLocal`],
//! keeping `xtask no-dyn` 100% satisfied across `crates/`.
//!
//! Enforces every `hpm-sim` witness invariant:
//! - **`TMPO19-13` / `TMPO19-19`:** Absent and EIP-161-empty accounts normalize to `Ok(None)`
//!   (never `Some(empty)`).
//! - **`TMPO19-24`:** Block-scoped mutable caches (`accounts`, `storage`, `block_hashes`) are
//!   dropped and older handles invalidated immediately on head switch, while cryptographically
//!   immutable `B256 -> SimBytecode` entries persist in [`SharedCodeCache`].
//! - **`TMPO19-29`:** `BasicAccount` strips inline bytecode to `None`; runtime bytecode is always
//!   loaded via `CodeByHash` and verified once via [`SimBytecode::from_stored_verified`].
//! - **Fail-closed missing witnesses:** Missing non-empty `CodeByHash` and missing `BlockHash`
//!   return `Err(SimError::MissingWitness { .. })` instead of silently fabricating empty code or
//!   zero hashes.

use std::fmt;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, DEFAULT_STATE_CHANNEL_CAPACITY, MdbxSnapshotHandle,
    PersistentBridgeMessage, PersistentHeadPin, SharedCodeCache, StateReadRequest,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use parking_lot::{Condvar, Mutex};
use reth_storage_api::{StateProvider, StateProviderBox, StateProviderFactory};

/// Errors produced when constructing or switching a Base MDBX state bridge.
#[derive(Debug, thiserror::Error)]
pub enum MdbxBridgeError {
    /// Failed to obtain a block-hash-pinned [`StateProviderBox`] from Reth's provider factory.
    #[error("failed to open MDBX state provider for block {block_hash}: {detail}")]
    ProviderLookup {
        /// Canonical block hash requested from Reth.
        block_hash: B256,
        /// Underlying Reth storage/provider diagnostic message.
        detail: String,
    },
    /// Failed to spawn the dedicated synchronous MDBX worker thread.
    #[error("failed to spawn MDBX state bridge worker thread: {0}")]
    ThreadSpawn(#[from] std::io::Error),
    /// Persistent MDBX bridge worker exited before acknowledging a head switch.
    #[error("Base MDBX persistent bridge worker disconnected at block {block_number}")]
    WorkerDisconnected {
        /// Canonical block number requested.
        block_number: u64,
    },
}

enum BridgeWorker {
    Pooled {
        slot: &'static WorkerSlot,
        job_epoch: u64,
    },
    Ephemeral(JoinHandle<()>),
}

/// Concrete owner of a block-hash-pinned Reth [`StateProviderBox`] serving synchronous
/// [`StateReadRequest`] messages for [`MdbxSnapshotHandle`].
///
/// Dropping all cloned [`MdbxSnapshotHandle`] handles closes the bounded request channel, causing
/// the background worker to release its MDBX read-only transaction immediately and return to the
/// reusable worker pool without OS thread teardown overhead.
pub struct BaseMdbxStateBridge {
    handle: MdbxSnapshotHandle,
    worker: BridgeWorker,
}

impl fmt::Debug for BaseMdbxStateBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BaseMdbxStateBridge")
            .field("chain", &self.handle.chain())
            .field("pinned_block_number", &self.handle.pinned_block_number())
            .field("pinned_block_hash", &self.handle.pinned_block_hash())
            .finish_non_exhaustive()
    }
}

impl BaseMdbxStateBridge {
    /// Dispatches `provider` (`Box<dyn StateProvider + Send + 'static>`) pinned to `(chain,
    /// block_number, block_hash)` onto a reusable lock-free MDBX worker thread (falling back to a
    /// dedicated thread if all pool slots are concurrently busy).
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to create a worker thread.
    pub fn spawn(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError> {
        let effective_capacity = capacity.clamp(1, EPHEMERAL_CHANNEL_MAX_CAPACITY);
        let (handle, rx) = MdbxSnapshotHandle::channel_pair_with_code_cache(
            chain,
            block_number,
            block_hash,
            effective_capacity,
            SharedCodeCache::new(EPHEMERAL_CODE_CACHE_CAPACITY),
        );
        let worker = dispatch_pooled_base_bridge(chain, block_number, block_hash, provider, rx)?;
        Ok(Self { handle, worker })
    }

    /// Convenience constructor pinning `provider` on [`Chain::Base`] with
    /// [`DEFAULT_STATE_CHANNEL_CAPACITY`].
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if worker thread creation fails.
    pub fn spawn_base(
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
    ) -> Result<Self, MdbxBridgeError> {
        Self::spawn(
            Chain::Base,
            block_number,
            block_hash,
            provider,
            DEFAULT_STATE_CHANNEL_CAPACITY,
        )
    }

    /// Opens a block-hash-pinned [`StateProviderBox`] from Reth's [`StateProviderFactory`]
    /// (`state_by_block_hash`, falling back strictly to `history_by_block_hash` for the **same**
    /// `block_hash`) and spawns a [`BaseMdbxStateBridge`] worker serving it.
    ///
    /// **Fail-closed (`W2-03`):** NEVER falls back to `factory.latest()` and NEVER relabels a
    /// different block's state provider with `(block_number, block_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderLookup`] if Reth has neither live nor historical state
    /// for the exact `block_hash`, or [`MdbxBridgeError::ThreadSpawn`] if the worker thread
    /// cannot be spawned.
    pub fn from_factory<F>(
        factory: &F,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError>
    where
        F: StateProviderFactory,
    {
        let provider = open_pinned_provider(factory, block_number, block_hash)?;
        Self::spawn(chain, block_number, block_hash, provider, capacity)
    }

    /// Returns a cheap `O(1)` shared [`MdbxSnapshotHandle`] (`Arc::clone`).
    pub fn handle(&self) -> MdbxSnapshotHandle {
        self.handle.share()
    }

    /// Returns a zero-`dyn` [`CanonicalStateReader::MdbxLocal`] view sharing this bridge.
    pub fn canonical_reader(&self) -> CanonicalStateReader {
        CanonicalStateReader::MdbxLocal(self.handle.share())
    }

    /// Consumes this bridge wrapper and yields its [`CanonicalStateReader::MdbxLocal`].
    ///
    /// The underlying worker thread remains alive until the returned reader (and any shared
    /// clones of its [`MdbxSnapshotHandle`]) are dropped, at which point it exits automatically
    /// and releases its MDBX read-only transaction.
    pub fn into_reader(self) -> CanonicalStateReader {
        CanonicalStateReader::MdbxLocal(self.handle)
    }

    /// Drops this bridge's handle and blocks until the worker finishes releasing its
    /// [`StateProviderBox`].
    ///
    /// Callers must ensure no external [`MdbxSnapshotHandle`] clones remain alive before calling
    /// `shutdown`, otherwise the channel will stay open until those clones are dropped.
    pub fn shutdown(self) {
        let Self { handle, worker } = self;
        drop(handle);
        match worker {
            BridgeWorker::Pooled { slot, job_epoch } => {
                wait_for_slot_epoch(slot, job_epoch);
            }
            BridgeWorker::Ephemeral(join_handle) => {
                let _ = join_handle.join();
            }
        }
    }

    /// Returns the pinned [`Chain`].
    pub fn chain(&self) -> Chain {
        self.handle.chain()
    }

    /// Returns the pinned canonical block height.
    pub fn pinned_block_number(&self) -> u64 {
        self.handle.pinned_block_number()
    }

    /// Returns the pinned canonical block hash.
    pub fn pinned_block_hash(&self) -> B256 {
        self.handle.pinned_block_hash()
    }
}

const WORKER_POOL_SIZE: usize = 16;
const EPHEMERAL_CHANNEL_MAX_CAPACITY: usize = 16;
const EPHEMERAL_CODE_CACHE_CAPACITY: usize = 255;
const ADAPTIVE_SPIN_BATCH: u32 = 64;
const ADAPTIVE_SPIN_BUDGET: Duration = Duration::from_micros(150);
const OVERFLOW_RETRY_SPINS: u32 = 32;

const SLOT_UNINIT: u8 = 0;
const SLOT_IDLE: u8 = 1;
const SLOT_BUSY: u8 = 2;
const SLOT_DEAD: u8 = 3;

const WORKER_POOL_NAMES: [&str; WORKER_POOL_SIZE] = [
    "hpm-mdbx-base-0",
    "hpm-mdbx-base-1",
    "hpm-mdbx-base-2",
    "hpm-mdbx-base-3",
    "hpm-mdbx-base-4",
    "hpm-mdbx-base-5",
    "hpm-mdbx-base-6",
    "hpm-mdbx-base-7",
    "hpm-mdbx-base-8",
    "hpm-mdbx-base-9",
    "hpm-mdbx-base-10",
    "hpm-mdbx-base-11",
    "hpm-mdbx-base-12",
    "hpm-mdbx-base-13",
    "hpm-mdbx-base-14",
    "hpm-mdbx-base-15",
];

struct PooledBaseJob {
    chain: Chain,
    block_hash: B256,
    provider: StateProviderBox,
    rx: mpsc::Receiver<StateReadRequest>,
    job_epoch: u64,
}

#[repr(align(64))]
struct WorkerSlot {
    state: AtomicU8,
    next_epoch: AtomicU64,
    done_epoch: AtomicU64,
    waiters: AtomicUsize,
    done_lock: Mutex<()>,
    done_cv: Condvar,
    job_tx: OnceLock<mpsc::SyncSender<PooledBaseJob>>,
}

impl WorkerSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_UNINIT),
            next_epoch: AtomicU64::new(0),
            done_epoch: AtomicU64::new(0),
            waiters: AtomicUsize::new(0),
            done_lock: Mutex::new(()),
            done_cv: Condvar::new(),
            job_tx: OnceLock::new(),
        }
    }

    fn notify_waiters(&self) {
        if self.waiters.load(Ordering::SeqCst) != 0 {
            let _guard = self.done_lock.lock();
            self.done_cv.notify_all();
        }
    }
}

struct BaseMdbxWorkerPool {
    slots: [WorkerSlot; WORKER_POOL_SIZE],
}

static BASE_MDBX_WORKER_POOL: BaseMdbxWorkerPool = BaseMdbxWorkerPool {
    slots: [
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
        WorkerSlot::new(),
    ],
};

struct SlotPanicGuard {
    slot: &'static WorkerSlot,
    armed: bool,
}

impl Drop for SlotPanicGuard {
    fn drop(&mut self) {
        if self.armed {
            self.slot.state.store(SLOT_DEAD, Ordering::SeqCst);
            self.slot.notify_waiters();
        }
    }
}

struct WaiterGuard<'a>(&'a WorkerSlot);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, Ordering::SeqCst);
    }
}

#[inline]
fn recv_responsive<T>(rx: &mpsc::Receiver<T>) -> Result<T, mpsc::RecvError> {
    for _ in 0..ADAPTIVE_SPIN_BATCH {
        match rx.try_recv() {
            Ok(msg) => return Ok(msg),
            Err(mpsc::TryRecvError::Disconnected) => return Err(mpsc::RecvError),
            Err(mpsc::TryRecvError::Empty) => std::hint::spin_loop(),
        }
    }
    let start = Instant::now();
    while start.elapsed() < ADAPTIVE_SPIN_BUDGET {
        for _ in 0..ADAPTIVE_SPIN_BATCH {
            match rx.try_recv() {
                Ok(msg) => return Ok(msg),
                Err(mpsc::TryRecvError::Disconnected) => return Err(mpsc::RecvError),
                Err(mpsc::TryRecvError::Empty) => std::hint::spin_loop(),
            }
        }
    }
    rx.recv()
}

fn wait_for_slot_epoch(slot: &WorkerSlot, job_epoch: u64) {
    for _ in 0..ADAPTIVE_SPIN_BATCH {
        if slot.done_epoch.load(Ordering::Acquire) >= job_epoch
            || slot.state.load(Ordering::Acquire) == SLOT_DEAD
        {
            return;
        }
        std::hint::spin_loop();
    }
    let start = Instant::now();
    while start.elapsed() < ADAPTIVE_SPIN_BUDGET {
        for _ in 0..ADAPTIVE_SPIN_BATCH {
            if slot.done_epoch.load(Ordering::Acquire) >= job_epoch
                || slot.state.load(Ordering::Acquire) == SLOT_DEAD
            {
                return;
            }
            std::hint::spin_loop();
        }
    }
    slot.waiters.fetch_add(1, Ordering::SeqCst);
    let _guard = WaiterGuard(slot);
    let mut lock = slot.done_lock.lock();
    while slot.done_epoch.load(Ordering::SeqCst) < job_epoch
        && slot.state.load(Ordering::SeqCst) != SLOT_DEAD
    {
        slot.done_cv.wait(&mut lock);
    }
}

fn run_pooled_worker(slot: &'static WorkerSlot, job_rx: &mpsc::Receiver<PooledBaseJob>) {
    let mut panic_guard = SlotPanicGuard { slot, armed: true };
    while let Ok(job) = recv_responsive(job_rx) {
        let PooledBaseJob {
            chain,
            block_hash,
            provider,
            rx,
            job_epoch,
        } = job;
        run_provider_loop(provider.as_ref(), chain, block_hash, &rx);
        // Drop MDBX RO `StateProviderBox` strictly BEFORE signaling shutdown waiters or returning
        // the slot to `SLOT_IDLE`.
        drop(provider);
        drop(rx);
        slot.done_epoch.store(job_epoch, Ordering::SeqCst);
        slot.notify_waiters();
        slot.state.store(SLOT_IDLE, Ordering::Release);
    }
    panic_guard.armed = false;
    slot.state.store(SLOT_DEAD, Ordering::SeqCst);
    slot.notify_waiters();
}

struct PendingBaseJob {
    chain: Chain,
    block_hash: B256,
    provider: StateProviderBox,
    rx: mpsc::Receiver<StateReadRequest>,
}

fn try_claim_idle_slot(mut pending: PendingBaseJob) -> Result<BridgeWorker, PendingBaseJob> {
    for slot in &BASE_MDBX_WORKER_POOL.slots {
        if slot.state.load(Ordering::Relaxed) != SLOT_IDLE {
            continue;
        }
        if slot
            .state
            .compare_exchange(SLOT_IDLE, SLOT_BUSY, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            if let Some(tx) = slot.job_tx.get() {
                let job_epoch = slot
                    .next_epoch
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                let job = PooledBaseJob {
                    chain: pending.chain,
                    block_hash: pending.block_hash,
                    provider: pending.provider,
                    rx: pending.rx,
                    job_epoch,
                };
                match tx.send(job) {
                    Ok(()) => return Ok(BridgeWorker::Pooled { slot, job_epoch }),
                    Err(mpsc::SendError(returned)) => {
                        slot.state.store(SLOT_DEAD, Ordering::SeqCst);
                        slot.notify_waiters();
                        pending = PendingBaseJob {
                            chain: returned.chain,
                            block_hash: returned.block_hash,
                            provider: returned.provider,
                            rx: returned.rx,
                        };
                    }
                }
            } else {
                slot.state.store(SLOT_DEAD, Ordering::SeqCst);
                slot.notify_waiters();
            }
        }
    }
    Err(pending)
}

fn dispatch_pooled_base_bridge(
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    provider: StateProviderBox,
    rx: mpsc::Receiver<StateReadRequest>,
) -> Result<BridgeWorker, MdbxBridgeError> {
    let mut pending = match try_claim_idle_slot(PendingBaseJob {
        chain,
        block_hash,
        provider,
        rx,
    }) {
        Ok(worker) => return Ok(worker),
        Err(returned) => returned,
    };

    for (idx, slot) in BASE_MDBX_WORKER_POOL.slots.iter().enumerate() {
        if slot.state.load(Ordering::Relaxed) != SLOT_UNINIT {
            continue;
        }
        if slot
            .state
            .compare_exchange(SLOT_UNINIT, SLOT_BUSY, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let (job_tx, job_rx) = mpsc::sync_channel::<PooledBaseJob>(1);
            let name = WORKER_POOL_NAMES
                .get(idx)
                .copied()
                .unwrap_or("hpm-mdbx-base-pool");
            if let Err(source) = thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || run_pooled_worker(slot, &job_rx))
            {
                slot.state.store(SLOT_UNINIT, Ordering::Release);
                return Err(MdbxBridgeError::ThreadSpawn(source));
            }
            let _ = slot.job_tx.set(job_tx);
            if let Some(tx) = slot.job_tx.get() {
                let job_epoch = slot
                    .next_epoch
                    .fetch_add(1, Ordering::Relaxed)
                    .wrapping_add(1);
                let job = PooledBaseJob {
                    chain: pending.chain,
                    block_hash: pending.block_hash,
                    provider: pending.provider,
                    rx: pending.rx,
                    job_epoch,
                };
                match tx.send(job) {
                    Ok(()) => return Ok(BridgeWorker::Pooled { slot, job_epoch }),
                    Err(mpsc::SendError(returned)) => {
                        slot.state.store(SLOT_DEAD, Ordering::SeqCst);
                        slot.notify_waiters();
                        pending = PendingBaseJob {
                            chain: returned.chain,
                            block_hash: returned.block_hash,
                            provider: returned.provider,
                            rx: returned.rx,
                        };
                    }
                }
            } else {
                slot.state.store(SLOT_DEAD, Ordering::SeqCst);
                slot.notify_waiters();
            }
        }
    }

    for _ in 0..OVERFLOW_RETRY_SPINS {
        std::hint::spin_loop();
    }
    match try_claim_idle_slot(pending) {
        Ok(worker) => Ok(worker),
        Err(PendingBaseJob {
            chain,
            block_hash,
            provider,
            rx,
        }) => {
            let worker_name = format!("hpm-mdbx-base-{block_number}");
            let join_handle = thread::Builder::new().name(worker_name).spawn(move || {
                run_provider_loop(provider.as_ref(), chain, block_hash, &rx);
            })?;
            Ok(BridgeWorker::Ephemeral(join_handle))
        }
    }
}

enum PendingHeadUpdate {
    Switch {
        head_generation: u64,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
    },
    Release {
        head_generation: u64,
    },
    Shutdown {
        head_generation: u64,
    },
}

struct PersistentWorkerState {
    chain: Chain,
    head_generation: u64,
    block_number: u64,
    block_hash: B256,
    provider: Option<StateProviderBox>,
}

/// Long-lived single-thread Base Reth MDBX state bridge reusing ONE OS worker thread and a
/// bounded cross-block immutable [`SharedCodeCache`] (`B256 -> SimBytecode`) across 200 ms Base
/// Denim canonical blocks and reorgs.
///
/// [`Self::switch_head`] / [`Self::switch_head_from_factory`] swap the pinned
/// [`StateProviderBox`] in-place, immediately drop the prior MDBX read transaction, invalidate
/// older [`MdbxSnapshotHandle`]s via [`PersistentHeadPin`], and return a fresh handle with empty
/// block-scoped account/storage/block-hash caches sharing the warm immutable [`SharedCodeCache`].
pub struct PersistentBaseMdbxBridge {
    chain: Chain,
    tx: mpsc::SyncSender<PersistentBridgeMessage>,
    control_tx: mpsc::SyncSender<PendingHeadUpdate>,
    ack_tx: mpsc::SyncSender<()>,
    ack_rx: mpsc::Receiver<()>,
    head_pin: PersistentHeadPin,
    code_cache: SharedCodeCache,
    current_handle: Option<MdbxSnapshotHandle>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for PersistentBaseMdbxBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistentBaseMdbxBridge")
            .field("chain", &self.chain)
            .field("generation", &self.head_pin.generation())
            .field("block_hash", &self.head_pin.block_hash())
            .field("cached_bytecodes", &self.code_cache.len())
            .finish_non_exhaustive()
    }
}

impl PersistentBaseMdbxBridge {
    /// Spawns one persistent Base MDBX worker thread initially idle with a default
    /// [`SharedCodeCache`].
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if worker thread creation fails.
    pub fn spawn_idle(chain: Chain, capacity: usize) -> Result<Self, MdbxBridgeError> {
        Self::spawn_idle_with_code_cache(chain, capacity, SharedCodeCache::default())
    }

    /// Spawns one persistent Base MDBX worker thread initially idle, sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if worker thread creation fails.
    pub fn spawn_idle_with_code_cache(
        chain: Chain,
        capacity: usize,
        code_cache: SharedCodeCache,
    ) -> Result<Self, MdbxBridgeError> {
        let (tx, rx) = mpsc::sync_channel::<PersistentBridgeMessage>(capacity.max(1));
        let (control_tx, control_rx) = mpsc::sync_channel::<PendingHeadUpdate>(1);
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        let head_pin = PersistentHeadPin::new(0, B256::ZERO);

        let worker = thread::Builder::new()
            .name("hpm-mdbx-base".to_owned())
            .spawn(move || {
                run_persistent_worker_loop(
                    PersistentWorkerState {
                        chain,
                        head_generation: 0,
                        block_number: 0,
                        block_hash: B256::ZERO,
                        provider: None,
                    },
                    &rx,
                    &control_rx,
                );
            })?;

        Ok(Self {
            chain,
            tx,
            control_tx,
            ack_tx,
            ack_rx,
            head_pin,
            code_cache,
            current_handle: None,
            worker: Some(worker),
        })
    }

    /// Spawns one persistent Base MDBX worker thread initially pinned to `(chain, block_number,
    /// block_hash, provider)`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if worker thread creation fails.
    pub fn spawn(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError> {
        Self::spawn_with_code_cache(
            chain,
            block_number,
            block_hash,
            provider,
            capacity,
            SharedCodeCache::default(),
        )
    }

    /// Spawns one persistent Base MDBX worker thread initially pinned to `(chain, block_number,
    /// block_hash, provider)` while sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if worker thread creation fails.
    pub fn spawn_with_code_cache(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
        capacity: usize,
        code_cache: SharedCodeCache,
    ) -> Result<Self, MdbxBridgeError> {
        let mut bridge = Self::spawn_idle_with_code_cache(chain, capacity, code_cache)?;
        let _ = bridge.switch_head(block_number, block_hash, provider)?;
        Ok(bridge)
    }

    /// Opens a fail-closed block-hash-pinned [`StateProviderBox`] from `factory` (`W2-03`) and
    /// spawns one persistent Base MDBX worker thread serving it.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderLookup`] if state at `block_hash` is absent, or
    /// [`MdbxBridgeError::ThreadSpawn`] if worker creation fails.
    pub fn from_factory<F>(
        factory: &F,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError>
    where
        F: StateProviderFactory,
    {
        Self::from_factory_with_code_cache(
            factory,
            chain,
            block_number,
            block_hash,
            capacity,
            SharedCodeCache::default(),
        )
    }

    /// Opens a fail-closed block-hash-pinned [`StateProviderBox`] from `factory` (`W2-03`) and
    /// spawns one persistent Base MDBX worker thread sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderLookup`] if state at `block_hash` is absent, or
    /// [`MdbxBridgeError::ThreadSpawn`] if worker creation fails.
    pub fn from_factory_with_code_cache<F>(
        factory: &F,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
        code_cache: SharedCodeCache,
    ) -> Result<Self, MdbxBridgeError>
    where
        F: StateProviderFactory,
    {
        let provider = open_pinned_provider(factory, block_number, block_hash)?;
        Self::spawn_with_code_cache(
            chain,
            block_number,
            block_hash,
            provider,
            capacity,
            code_cache,
        )
    }

    /// Swaps the pinned Reth [`StateProviderBox`] in-place on the persistent worker thread, drops
    /// the prior provider and invalidates older handles (`TMPO19-24`), and returns a fresh
    /// [`MdbxSnapshotHandle`] sharing [`SharedCodeCache`].
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::WorkerDisconnected`] if the persistent worker has exited.
    pub fn switch_head(
        &mut self,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
    ) -> Result<MdbxSnapshotHandle, MdbxBridgeError> {
        let next_gen = self.head_pin.advance(block_hash);
        self.control_tx
            .send(PendingHeadUpdate::Switch {
                head_generation: next_gen,
                block_number,
                block_hash,
                provider,
            })
            .map_err(|_| MdbxBridgeError::WorkerDisconnected { block_number })?;

        while self.ack_rx.try_recv().is_ok() {}
        self.tx
            .send(PersistentBridgeMessage::SwitchHead {
                ack: self.ack_tx.clone(),
            })
            .map_err(|_| MdbxBridgeError::WorkerDisconnected { block_number })?;
        recv_responsive(&self.ack_rx)
            .map_err(|_| MdbxBridgeError::WorkerDisconnected { block_number })?;

        let handle = MdbxSnapshotHandle::from_persistent(
            self.chain,
            block_number,
            block_hash,
            next_gen,
            self.head_pin.share(),
            self.tx.clone(),
            self.code_cache.share(),
        );
        self.current_handle = Some(handle.share());
        Ok(handle)
    }

    /// Opens a strict block-hash-pinned [`StateProviderBox`] from `factory` (`W2-03`, never
    /// falling back to `latest()`) and switches the persistent worker to it in-place.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderLookup`] if state at `block_hash` is unavailable, or
    /// [`MdbxBridgeError::WorkerDisconnected`] if the persistent worker has exited.
    pub fn switch_head_from_factory<F>(
        &mut self,
        factory: &F,
        block_number: u64,
        block_hash: B256,
    ) -> Result<CanonicalStateReader, MdbxBridgeError>
    where
        F: StateProviderFactory,
    {
        let provider = open_pinned_provider(factory, block_number, block_hash)?;
        let handle = self.switch_head(block_number, block_hash, provider)?;
        Ok(CanonicalStateReader::MdbxLocal(handle))
    }

    /// Releases the currently pinned MDBX [`StateProviderBox`] in-place without terminating the
    /// persistent worker thread or clearing [`SharedCodeCache`].
    pub fn release_head(&mut self) {
        self.current_handle = None;
        let next_gen = self.head_pin.advance(B256::ZERO);
        if self
            .control_tx
            .send(PendingHeadUpdate::Release {
                head_generation: next_gen,
            })
            .is_err()
        {
            return;
        }
        while self.ack_rx.try_recv().is_ok() {}
        if self
            .tx
            .send(PersistentBridgeMessage::SwitchHead {
                ack: self.ack_tx.clone(),
            })
            .is_ok()
        {
            let _ = recv_responsive(&self.ack_rx);
        }
    }

    /// Returns a shared [`MdbxSnapshotHandle`] for the currently pinned head, if any.
    pub fn handle(&self) -> Option<MdbxSnapshotHandle> {
        self.current_handle.as_ref().map(MdbxSnapshotHandle::share)
    }

    /// Returns a concrete [`CanonicalStateReader::MdbxLocal`] for the currently pinned head, if
    /// any.
    pub fn canonical_reader(&self) -> Option<CanonicalStateReader> {
        self.handle().map(CanonicalStateReader::MdbxLocal)
    }

    /// Returns a shared handle to the cross-block immutable [`SharedCodeCache`].
    pub fn code_cache(&self) -> SharedCodeCache {
        self.code_cache.share()
    }

    /// Returns the pinned [`Chain`].
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Cleanly shuts down the persistent worker thread and releases its [`StateProviderBox`].
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.current_handle = None;
        let Some(worker) = self.worker.take() else {
            return;
        };
        let next_gen = self.head_pin.advance(B256::ZERO);
        if self
            .control_tx
            .send(PendingHeadUpdate::Shutdown {
                head_generation: next_gen,
            })
            .is_ok()
        {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if self
                .tx
                .send(PersistentBridgeMessage::SwitchHead { ack: ack_tx })
                .is_ok()
            {
                let _ = ack_rx.recv();
            }
        }
        let _ = worker.join();
    }
}

impl Drop for PersistentBaseMdbxBridge {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn open_pinned_provider<F>(
    factory: &F,
    block_number: u64,
    block_hash: B256,
) -> Result<StateProviderBox, MdbxBridgeError>
where
    F: StateProviderFactory,
{
    match factory.state_by_block_hash(block_hash) {
        Ok(provider) => Ok(provider),
        Err(state_err) => {
            factory
                .history_by_block_hash(block_hash)
                .map_err(|history_err| MdbxBridgeError::ProviderLookup {
                    block_hash,
                    detail: format!(
                        "block {block_number} ({block_hash}): state_by_block_hash failed ({state_err}); history_by_block_hash failed ({history_err})"
                    ),
                })
        }
    }
}

fn run_persistent_worker_loop(
    mut state: PersistentWorkerState,
    rx: &mpsc::Receiver<PersistentBridgeMessage>,
    control_rx: &mpsc::Receiver<PendingHeadUpdate>,
) {
    while let Ok(msg) = recv_responsive(rx) {
        match msg {
            PersistentBridgeMessage::SwitchHead { ack } => {
                let update = control_rx.try_recv().ok();
                let should_exit = match update {
                    Some(PendingHeadUpdate::Switch {
                        head_generation,
                        block_number,
                        block_hash,
                        provider,
                    }) => {
                        state.head_generation = head_generation;
                        state.block_number = block_number;
                        state.block_hash = block_hash;
                        state.provider = None;
                        state.provider = Some(provider);
                        false
                    }
                    Some(PendingHeadUpdate::Release { head_generation }) => {
                        state.head_generation = head_generation;
                        state.block_number = 0;
                        state.block_hash = B256::ZERO;
                        state.provider = None;
                        false
                    }
                    Some(PendingHeadUpdate::Shutdown { head_generation }) => {
                        state.head_generation = head_generation;
                        state.provider = None;
                        true
                    }
                    None => false,
                };
                let _ = ack.send(());
                if should_exit {
                    break;
                }
            }
            PersistentBridgeMessage::Read {
                head_generation,
                expected_block_hash,
                request,
            } => {
                if head_generation != state.head_generation {
                    reply_stale_head(request, expected_block_hash, state.block_hash);
                    continue;
                }
                match state.provider.as_ref() {
                    Some(provider) => {
                        serve_state_read_request(
                            provider.as_ref(),
                            state.chain,
                            state.block_hash,
                            request,
                        );
                    }
                    None => {
                        reply_provider_released(
                            request,
                            state.chain,
                            expected_block_hash,
                            state.block_number,
                        );
                    }
                }
            }
        }
    }
}

fn reply_stale_head(request: StateReadRequest, expected: B256, observed: B256) {
    let err = SimError::ReorgDetected { expected, observed };
    match request {
        StateReadRequest::BasicAccount { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::CodeByHash { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::StorageAt { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::BlockHash { reply, .. } => {
            let _ = reply.send(Err(err));
        }
    }
}

fn reply_provider_released(
    request: StateReadRequest,
    chain: Chain,
    block_hash: B256,
    block_number: u64,
) {
    let err = SimError::RpcUnavailable {
        chain,
        block_hash,
        reason: format!("mdbx snapshot released at block {block_number} ({block_hash})"),
    };
    match request {
        StateReadRequest::BasicAccount { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::CodeByHash { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::StorageAt { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        StateReadRequest::BlockHash { reply, .. } => {
            let _ = reply.send(Err(err));
        }
    }
}

fn run_provider_loop(
    provider: &dyn StateProvider,
    chain: Chain,
    pinned_block_hash: B256,
    rx: &mpsc::Receiver<StateReadRequest>,
) {
    while let Ok(request) = recv_responsive(rx) {
        serve_state_read_request(provider, chain, pinned_block_hash, request);
    }
}

/// Serves a single synchronous [`StateReadRequest`] directly against a Reth [`StateProvider`].
///
/// Confines `dyn StateProvider` strictly inside `integrations/hpm-reth-base` while enforcing
/// `TMPO19-13`/`19` (EIP-161 empty-account normalization to `None`), `TMPO19-29` (stripped inline
/// account bytecode resolved exclusively through `CodeByHash` with single-pass cryptographic
/// verification), and fail-closed missing-witness errors.
pub fn serve_state_read_request(
    provider: &dyn StateProvider,
    chain: Chain,
    pinned_block_hash: B256,
    request: StateReadRequest,
) {
    match request {
        StateReadRequest::BasicAccount { address, reply } => {
            let response = match provider.basic_account(&address) {
                Ok(None) => Ok(None),
                Ok(Some(acct)) => {
                    let code_hash = acct
                        .bytecode_hash
                        .filter(|hash| !hash.is_zero())
                        .unwrap_or(KECCAK256_EMPTY);
                    if acct.nonce == 0 && acct.balance.is_zero() && code_hash == KECCAK256_EMPTY {
                        // TMPO19-13 / TMPO19-19: never expose EIP-161 empty accounts as Some(empty).
                        Ok(None)
                    } else {
                        // TMPO19-29: strip inline code to None; bytecode loads via CodeByHash.
                        Ok(Some(SimAccountInfo::new(
                            acct.balance,
                            acct.nonce,
                            code_hash,
                            None,
                        )))
                    }
                }
                Err(err) => Err(SimError::RpcUnavailable {
                    chain,
                    block_hash: pinned_block_hash,
                    reason: format!("mdbx basic_account({address}): {err}"),
                }),
            };
            let _ = reply.send(response);
        }
        StateReadRequest::CodeByHash { code_hash, reply } => {
            let response = if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
                Ok(SimBytecode::empty())
            } else {
                match provider.bytecode_by_hash(&code_hash) {
                    Ok(Some(bytecode)) => {
                        SimBytecode::from_stored_verified(bytecode.original_bytes(), code_hash)
                    }
                    Ok(None) => Err(SimError::MissingWitness {
                        key: format!("mdbx bytecode_by_hash({code_hash})"),
                    }),
                    Err(err) => Err(SimError::RpcUnavailable {
                        chain,
                        block_hash: pinned_block_hash,
                        reason: format!("mdbx bytecode_by_hash({code_hash}): {err}"),
                    }),
                }
            };
            let _ = reply.send(response);
        }
        StateReadRequest::StorageAt {
            address,
            slot,
            reply,
        } => {
            let storage_key = B256::from(slot.to_be_bytes::<32>());
            let response = match provider.storage(address, storage_key) {
                Ok(Some(value)) => Ok(value),
                Ok(None) => Ok(U256::ZERO),
                Err(err) => Err(SimError::RpcUnavailable {
                    chain,
                    block_hash: pinned_block_hash,
                    reason: format!("mdbx storage({address}, {slot}): {err}"),
                }),
            };
            let _ = reply.send(response);
        }
        StateReadRequest::BlockHash { number, reply } => {
            let response = match provider.block_hash(number) {
                Ok(Some(hash)) => Ok(hash),
                Ok(None) => Err(SimError::MissingWitness {
                    key: format!("mdbx block_hash({number})"),
                }),
                Err(err) => Err(SimError::RpcUnavailable {
                    chain,
                    block_hash: pinned_block_hash,
                    reason: format!("mdbx block_hash({number}): {err}"),
                }),
            };
            let _ = reply.send(response);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};

    use alloy_eips::{BlockId, BlockNumHash, BlockNumberOrTag};
    use alloy_primitives::{
        Address, B256, Bytes, KECCAK256_EMPTY, StorageKey, StorageValue, U256, keccak256,
    };
    use base_common_consensus::BasePrimitives;
    use base_execution_chainspec::{BaseChainSpec, BaseChainSpecBuilder};
    use hpm_sim::SimStateRead;
    use reth_chain_state::ExecutedBlock;
    use reth_chainspec::{Chain as RethChainId, ChainInfo};
    use reth_primitives_traits::{Account, Bytecode};
    use reth_storage_api::noop::NoopProvider;
    use reth_storage_api::{
        AccountReader, BlockHashReader, BlockIdReader, BlockNumReader, BytecodeReader,
        HashedPostStateProvider, StateProofProvider, StateProvider, StateProviderBox,
        StateProviderFactory, StateRootProvider, StorageRootProvider,
    };
    use reth_storage_errors::provider::{ProviderError, ProviderResult};
    use reth_trie::{
        AccountProof, DecodedMultiProofV2, ExecutionWitnessMode, HashedPostState, HashedStorage,
        MultiProof, MultiProofTargets, MultiProofTargetsV2, StorageMultiProof, StorageProof,
        TrieInput, updates::TrieUpdates,
    };
    use revm::database::BundleState;

    use super::*;

    struct TestMockData {
        accounts: HashMap<Address, Account>,
        bytecodes: HashMap<B256, Bytecode>,
        storage: HashMap<(Address, B256), U256>,
        block_hashes: HashMap<u64, B256>,
        known_hashes: HashMap<B256, u64>,
    }

    #[derive(Clone)]
    struct TestBaseProvider {
        noop: NoopProvider<BaseChainSpec, BasePrimitives>,
        data: Arc<TestMockData>,
    }

    #[expect(
        clippy::default_trait_access,
        reason = "Genesis is transitive through base-execution-chainspec; Default avoids adding a direct dep"
    )]
    fn test_base_spec() -> Arc<BaseChainSpec> {
        static SPEC: OnceLock<Arc<BaseChainSpec>> = OnceLock::new();
        Arc::clone(SPEC.get_or_init(|| {
            Arc::new(
                BaseChainSpecBuilder::default()
                    .chain(RethChainId::base_mainnet())
                    .genesis(Default::default())
                    .build(),
            )
        }))
    }

    impl AccountReader for TestBaseProvider {
        fn basic_account(&self, address: &Address) -> ProviderResult<Option<Account>> {
            Ok(self.data.accounts.get(address).copied())
        }
    }

    impl BytecodeReader for TestBaseProvider {
        fn bytecode_by_hash(&self, code_hash: &B256) -> ProviderResult<Option<Bytecode>> {
            Ok(self.data.bytecodes.get(code_hash).cloned())
        }
    }

    impl BlockHashReader for TestBaseProvider {
        fn block_hash(&self, number: u64) -> ProviderResult<Option<B256>> {
            Ok(self.data.block_hashes.get(&number).copied())
        }

        fn canonical_hashes_range(&self, start: u64, end: u64) -> ProviderResult<Vec<B256>> {
            let mut out = Vec::new();
            for num in start..end {
                if let Some(&h) = self.data.block_hashes.get(&num) {
                    out.push(h);
                }
            }
            Ok(out)
        }
    }

    impl StateRootProvider for TestBaseProvider {
        fn state_root(&self, state: HashedPostState) -> ProviderResult<B256> {
            self.noop.state_root(state)
        }
        fn state_root_from_nodes(&self, input: TrieInput) -> ProviderResult<B256> {
            self.noop.state_root_from_nodes(input)
        }
        fn state_root_with_updates(
            &self,
            state: HashedPostState,
        ) -> ProviderResult<(B256, TrieUpdates)> {
            self.noop.state_root_with_updates(state)
        }
        fn state_root_from_nodes_with_updates(
            &self,
            input: TrieInput,
        ) -> ProviderResult<(B256, TrieUpdates)> {
            self.noop.state_root_from_nodes_with_updates(input)
        }
    }

    impl StorageRootProvider for TestBaseProvider {
        fn storage_root(
            &self,
            address: Address,
            hashed_storage: HashedStorage,
        ) -> ProviderResult<B256> {
            self.noop.storage_root(address, hashed_storage)
        }
        fn storage_proof(
            &self,
            address: Address,
            slot: B256,
            hashed_storage: HashedStorage,
        ) -> ProviderResult<StorageProof> {
            self.noop.storage_proof(address, slot, hashed_storage)
        }
        fn storage_multiproof(
            &self,
            address: Address,
            slots: &[B256],
            hashed_storage: HashedStorage,
        ) -> ProviderResult<StorageMultiProof> {
            self.noop.storage_multiproof(address, slots, hashed_storage)
        }
    }

    impl StateProofProvider for TestBaseProvider {
        fn proof(
            &self,
            input: TrieInput,
            address: Address,
            slots: &[B256],
        ) -> ProviderResult<AccountProof> {
            self.noop.proof(input, address, slots)
        }
        fn multiproof(
            &self,
            input: TrieInput,
            targets: MultiProofTargets,
        ) -> ProviderResult<MultiProof> {
            self.noop.multiproof(input, targets)
        }
        fn multiproof_v2(
            &self,
            input: TrieInput,
            targets: MultiProofTargetsV2,
        ) -> ProviderResult<DecodedMultiProofV2> {
            self.noop.multiproof_v2(input, targets)
        }
        fn witness(
            &self,
            input: TrieInput,
            target: HashedPostState,
            mode: ExecutionWitnessMode,
        ) -> ProviderResult<Vec<Bytes>> {
            self.noop.witness(input, target, mode)
        }
    }

    impl HashedPostStateProvider for TestBaseProvider {
        fn hashed_post_state(&self, bundle_state: &BundleState) -> ProviderResult<HashedPostState> {
            self.noop.hashed_post_state(bundle_state)
        }
    }

    impl StateProvider for TestBaseProvider {
        fn storage(
            &self,
            account: Address,
            storage_key: StorageKey,
        ) -> ProviderResult<Option<StorageValue>> {
            Ok(self.data.storage.get(&(account, storage_key)).copied())
        }
    }

    impl BlockNumReader for TestBaseProvider {
        fn chain_info(&self) -> ProviderResult<ChainInfo> {
            self.noop.chain_info()
        }
        fn best_block_number(&self) -> ProviderResult<u64> {
            Ok(self.data.block_hashes.keys().copied().max().unwrap_or(0))
        }
        fn last_block_number(&self) -> ProviderResult<u64> {
            self.best_block_number()
        }
        fn block_number(&self, hash: B256) -> ProviderResult<Option<u64>> {
            Ok(self.data.known_hashes.get(&hash).copied())
        }
    }

    impl BlockIdReader for TestBaseProvider {
        fn pending_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.noop.pending_block_num_hash()
        }
        fn safe_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.noop.safe_block_num_hash()
        }
        fn finalized_block_num_hash(&self) -> ProviderResult<Option<BlockNumHash>> {
            self.noop.finalized_block_num_hash()
        }
    }

    impl StateProviderFactory for TestBaseProvider {
        type Primitives = BasePrimitives;

        fn latest(&self) -> ProviderResult<StateProviderBox> {
            Ok(Box::new(self.clone()))
        }
        fn state_with_block_appended(
            &self,
            _parent_hash: B256,
            _block: ExecutedBlock<Self::Primitives>,
        ) -> ProviderResult<StateProviderBox> {
            Ok(Box::new(self.clone()))
        }
        fn state_by_block_id(&self, block_id: BlockId) -> ProviderResult<StateProviderBox> {
            match block_id {
                BlockId::Number(tag) => self.state_by_block_number_or_tag(tag),
                BlockId::Hash(hash) => self.state_by_block_hash(hash.block_hash),
            }
        }
        fn state_by_block_number_or_tag(
            &self,
            number_or_tag: BlockNumberOrTag,
        ) -> ProviderResult<StateProviderBox> {
            match number_or_tag {
                BlockNumberOrTag::Number(n) => self.history_by_block_number(n),
                _ => self.latest(),
            }
        }
        fn history_by_block_number(&self, block: u64) -> ProviderResult<StateProviderBox> {
            if self.data.block_hashes.contains_key(&block) {
                Ok(Box::new(self.clone()))
            } else {
                Err(ProviderError::StateForNumberNotFound(block))
            }
        }
        fn history_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
            if self.data.known_hashes.contains_key(&block) {
                Ok(Box::new(self.clone()))
            } else {
                Err(ProviderError::StateForHashNotFound(block))
            }
        }
        fn state_by_block_hash(&self, block: B256) -> ProviderResult<StateProviderBox> {
            self.history_by_block_hash(block)
        }
        fn pending(&self) -> ProviderResult<StateProviderBox> {
            self.latest()
        }
        fn pending_state_by_hash(
            &self,
            _block_hash: B256,
        ) -> ProviderResult<Option<StateProviderBox>> {
            Ok(Some(Box::new(self.clone())))
        }
        fn maybe_pending(&self) -> ProviderResult<Option<StateProviderBox>> {
            Ok(Some(Box::new(self.clone())))
        }
    }

    enum CodeInclusion {
        WithCode(Bytes),
        WithoutCode,
    }

    fn make_test_provider(
        block_num: u64,
        block_hash: B256,
        contract: Address,
        empty: Address,
        slot: U256,
        slot_val: U256,
        code_mode: CodeInclusion,
    ) -> TestBaseProvider {
        let mut accounts = HashMap::new();
        let mut bytecodes = HashMap::new();
        let code_hash = match code_mode {
            CodeInclusion::WithCode(raw) => {
                let h = keccak256(&raw);
                bytecodes.insert(h, Bytecode::new_raw(raw));
                h
            }
            CodeInclusion::WithoutCode => KECCAK256_EMPTY,
        };
        accounts.insert(
            contract,
            Account {
                nonce: 4,
                balance: U256::from(555u64),
                bytecode_hash: Some(code_hash),
            },
        );
        accounts.insert(
            empty,
            Account {
                nonce: 0,
                balance: U256::ZERO,
                bytecode_hash: Some(KECCAK256_EMPTY),
            },
        );
        let mut storage = HashMap::new();
        storage.insert((contract, B256::from(slot.to_be_bytes::<32>())), slot_val);
        let mut block_hashes = HashMap::new();
        block_hashes.insert(block_num, block_hash);
        let mut known_hashes = HashMap::new();
        known_hashes.insert(block_hash, block_num);

        TestBaseProvider {
            noop: NoopProvider::new(test_base_spec()),
            data: Arc::new(TestMockData {
                accounts,
                bytecodes,
                storage,
                block_hashes,
                known_hashes,
            }),
        }
    }

    fn wait_until_provider_released(provider: &TestBaseProvider) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            if Arc::strong_count(&provider.data) == 1 {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        Arc::strong_count(&provider.data) == 1
    }

    #[test]
    fn pooled_base_bridge_shutdown_releases_provider_synchronously_and_isolates_caches()
    -> eyre::Result<()> {
        let contract = Address::repeat_byte(0x41);
        let empty = Address::repeat_byte(0x42);
        let slot = U256::from(5u64);
        let code = Bytes::from_static(&[0x60, 0x09, 0x60, 0x00, 0x52, 0x00]);
        let code_hash = keccak256(&code);
        let hash_a = B256::repeat_byte(0xA1);
        let provider_a = make_test_provider(
            100,
            hash_a,
            contract,
            empty,
            slot,
            U256::from(77u64),
            CodeInclusion::WithCode(Bytes::clone(&code)),
        );

        for seq in 0u64..32 {
            let bridge = BaseMdbxStateBridge::from_factory(
                &provider_a,
                Chain::Base,
                100u64.saturating_add(seq),
                hash_a,
                DEFAULT_STATE_CHANNEL_CAPACITY,
            )?;
            let h = bridge.handle();
            let acct = h
                .basic_account(contract)?
                .ok_or_else(|| eyre::eyre!("missing contract at seq {seq}"))?;
            assert_eq!(acct.nonce, 4);
            assert!(acct.code.is_none());
            assert_eq!(h.basic_account(empty)?, None);
            assert_eq!(h.storage_at(contract, slot)?, U256::from(77u64));
            assert_eq!(
                h.code_by_hash(code_hash)?.original_byte_slice(),
                code.as_ref()
            );
            assert_eq!(h.block_hash(100)?, hash_a);
            drop(h);
            // `shutdown()` MUST synchronously complete `drop(provider)` before returning.
            bridge.shutdown();
            assert_eq!(Arc::strong_count(&provider_a.data), 1);
        }

        // Verify a separate snapshot without `code_hash` fails closed (zero cache leakage).
        let hash_b = B256::repeat_byte(0xB2);
        let provider_b = make_test_provider(
            101,
            hash_b,
            contract,
            empty,
            slot,
            U256::from(88u64),
            CodeInclusion::WithoutCode,
        );
        let reader_b = BaseMdbxStateBridge::from_factory(
            &provider_b,
            Chain::Base,
            101,
            hash_b,
            DEFAULT_STATE_CHANNEL_CAPACITY,
        )?
        .into_reader();
        assert!(matches!(
            reader_b.code_by_hash(code_hash),
            Err(SimError::MissingWitness { .. })
        ));
        drop(reader_b);
        assert!(wait_until_provider_released(&provider_b));
        Ok(())
    }

    #[test]
    fn pooled_base_bridge_overflow_concurrency_and_multithreaded_stress() -> eyre::Result<()> {
        let contract = Address::repeat_byte(0x51);
        let empty = Address::repeat_byte(0x52);
        let slot = U256::from(9u64);
        let hash = B256::repeat_byte(0xC3);
        let provider = make_test_provider(
            500,
            hash,
            contract,
            empty,
            slot,
            U256::from(999u64),
            CodeInclusion::WithoutCode,
        );

        let overflow_count = WORKER_POOL_SIZE.saturating_add(6);
        let mut live = Vec::with_capacity(overflow_count);
        for i in 0..overflow_count {
            let bridge = BaseMdbxStateBridge::from_factory(
                &provider,
                Chain::Base,
                500u64.saturating_add(u64::try_from(i).unwrap_or(0)),
                hash,
                DEFAULT_STATE_CHANNEL_CAPACITY,
            )?;
            live.push(bridge);
        }
        for bridge in &live {
            assert_eq!(
                bridge.handle().storage_at(contract, slot)?,
                U256::from(999u64)
            );
        }
        for bridge in live {
            bridge.shutdown();
        }
        assert_eq!(Arc::strong_count(&provider.data), 1);

        let mut joins = Vec::with_capacity(8);
        for tid in 0u64..8 {
            let p_clone = provider.clone();
            joins.push(thread::spawn(move || -> eyre::Result<()> {
                for iter in 0u64..20 {
                    let reader = BaseMdbxStateBridge::from_factory(
                        &p_clone,
                        Chain::Base,
                        1_000u64
                            .saturating_add(tid.saturating_mul(100))
                            .saturating_add(iter),
                        hash,
                        DEFAULT_STATE_CHANNEL_CAPACITY,
                    )?
                    .into_reader();
                    assert_eq!(reader.storage_at(contract, slot)?, U256::from(999u64));
                }
                Ok(())
            }));
        }
        for j in joins {
            j.join()
                .map_err(|_| eyre::eyre!("stress thread panicked"))??;
        }
        assert!(wait_until_provider_released(&provider));
        Ok(())
    }

    #[test]
    fn persistent_base_bridge_reuses_ack_channel_and_drops_prior_providers_synchronously()
    -> eyre::Result<()> {
        let contract = Address::repeat_byte(0x61);
        let empty = Address::repeat_byte(0x62);
        let slot = U256::from(3u64);
        let code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        let code_hash = keccak256(&code);
        let h1_hash = B256::repeat_byte(0x10);
        let h2_hash = B256::repeat_byte(0x11);
        let p1 = make_test_provider(
            10,
            h1_hash,
            contract,
            empty,
            slot,
            U256::from(101u64),
            CodeInclusion::WithCode(Bytes::clone(&code)),
        );
        let p2 = make_test_provider(
            11,
            h2_hash,
            contract,
            empty,
            slot,
            U256::from(202u64),
            CodeInclusion::WithoutCode,
        );

        let mut bridge = PersistentBaseMdbxBridge::spawn_idle(Chain::Base, 16)?;
        let r1 = bridge.switch_head(10, h1_hash, p1.latest()?)?;
        assert_eq!(r1.storage_at(contract, slot)?, U256::from(101u64));
        assert_eq!(
            r1.code_by_hash(code_hash)?.original_byte_slice(),
            code.as_ref()
        );
        assert_eq!(Arc::strong_count(&p1.data), 2);

        let r2 = bridge.switch_head(11, h2_hash, p2.latest()?)?;
        assert_eq!(Arc::strong_count(&p1.data), 1);
        assert_eq!(Arc::strong_count(&p2.data), 2);
        assert!(matches!(
            r1.storage_at(contract, slot),
            Err(SimError::ReorgDetected { .. })
        ));
        assert_eq!(r2.storage_at(contract, slot)?, U256::from(202u64));
        assert_eq!(
            r2.code_by_hash(code_hash)?.original_byte_slice(),
            code.as_ref()
        );

        bridge.release_head();
        assert_eq!(Arc::strong_count(&p2.data), 1);
        assert!(matches!(
            r2.storage_at(contract, slot),
            Err(SimError::ReorgDetected { .. })
        ));

        let r3 = bridge.switch_head(12, h1_hash, p1.latest()?)?;
        assert_eq!(r3.storage_at(contract, slot)?, U256::from(101u64));
        bridge.shutdown();
        assert_eq!(Arc::strong_count(&p1.data), 1);
        Ok(())
    }
}

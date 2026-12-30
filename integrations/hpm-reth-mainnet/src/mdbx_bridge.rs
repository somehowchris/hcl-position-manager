//! Concrete Reth MDBX state bridge confining `Box<dyn StateProvider + Send>` strictly inside
//! `integrations/hpm-reth-mainnet` (`SPEC-14 §2.1`, `SPEC-15 §1.2`, `ADR-030`).
//!
//! Exposes a concrete zero-`dyn` [`MdbxSnapshotHandle`] (`CanonicalStateReader::MdbxLocal`)
//! honoring `TMPO19-13` / `TMPO19-19` (absent and EIP-161 empty accounts return `Ok(None)`),
//! `TMPO19-24` (block-scoped account/storage/block-hash caches dropped on block advance), and
//! `TMPO19-29` (`basic_account` strips inline `code` to `None`; runtime bytecode is resolved
//! strictly via `code_by_hash` with single-pass cryptographic verification and bounded cross-block
//! [`SharedCodeCache`] reuse).

use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, DEFAULT_STATE_CHANNEL_CAPACITY, MdbxSnapshotHandle,
    PersistentBridgeMessage, PersistentHeadPin, SharedCodeCache, StateReadRequest,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use reth_provider::{StateProvider, StateProviderBox, StateProviderFactory};
use reth_storage_errors::provider::ProviderError;
use thiserror::Error;

/// Errors emitted when pinning or serving a Reth local MDBX state snapshot.
#[derive(Debug, Error)]
pub enum MdbxBridgeError {
    /// Failed to obtain a block-hash-pinned [`StateProviderBox`] from Reth's provider factory.
    #[error(
        "failed to pin Reth MDBX state provider at block {block_number} ({block_hash}): {source}"
    )]
    ProviderPin {
        /// Canonical block number requested.
        block_number: u64,
        /// Canonical block hash requested.
        block_hash: B256,
        /// Underlying Reth storage provider error.
        #[source]
        source: ProviderError,
    },
    /// Failed to spawn the dedicated synchronous MDBX worker thread.
    #[error("failed to spawn Reth MDBX bridge thread for block {block_number}: {source}")]
    ThreadSpawn {
        /// Canonical block number requested.
        block_number: u64,
        /// Underlying OS thread spawn error.
        #[source]
        source: std::io::Error,
    },
    /// Persistent MDBX bridge worker exited before acknowledging a head switch.
    #[error("Reth MDBX persistent bridge worker disconnected at block {block_number}")]
    WorkerDisconnected {
        /// Canonical block number requested.
        block_number: u64,
    },
}

/// Concrete Reth MDBX state bridge owning a block-hash-pinned `Box<dyn StateProvider + Send>`.
///
/// This is the sole boundary in the `hpm-reth-mainnet` workspace that holds Reth's upstream
/// `dyn StateProvider` trait object. All HPM core crates (`hpm-exex-core`, `hpm-exex-indexer`,
/// `hpm-exex-sentinel`, `hpm-sim`) interact solely with the concrete [`MdbxSnapshotHandle`].
pub struct MdbxStateBridge {
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    provider: StateProviderBox,
}

impl fmt::Debug for MdbxStateBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MdbxStateBridge")
            .field("chain", &self.chain)
            .field("block_number", &self.block_number)
            .field("block_hash", &self.block_hash)
            .finish_non_exhaustive()
    }
}

impl MdbxStateBridge {
    /// Wraps an already-pinned Reth [`StateProviderBox`] at `(chain, block_number, block_hash)`.
    #[must_use]
    pub fn new(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
    ) -> Self {
        Self {
            chain,
            block_number,
            block_hash,
            provider,
        }
    }

    /// Returns the chain bound to this bridge.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// Returns the canonical block number bound to this bridge.
    #[must_use]
    pub const fn block_number(&self) -> u64 {
        self.block_number
    }

    /// Returns the canonical block hash bound to this bridge.
    #[must_use]
    pub const fn block_hash(&self) -> B256 {
        self.block_hash
    }

    /// Serves a single synchronous [`StateReadRequest`] against the pinned Reth MDBX snapshot.
    ///
    /// Missing witnesses and provider read failures fail closed with [`SimError::MissingWitness`]
    /// or [`SimError::RpcUnavailable`]; absent accounts return `Ok(None)` (`TMPO19-13`/`19`) and
    /// inline `code` is stripped to `None` (`TMPO19-29`).
    pub fn serve_request(&self, request: StateReadRequest) {
        serve_provider_request(
            self.provider.as_ref(),
            self.chain,
            self.block_number,
            self.block_hash,
            request,
        );
    }

    /// Runs the synchronous request loop until all [`MdbxSnapshotHandle`] clones drop, immediately
    /// releasing the underlying MDBX read-only transaction when the handle is replaced.
    pub fn run_until_closed(self, rx: &mpsc::Receiver<StateReadRequest>) {
        while let Ok(req) = recv_responsive(rx) {
            self.serve_request(req);
        }
    }

    /// Dispatches `provider` onto a reusable lock-free MDBX worker thread (falling back to a
    /// dedicated thread if all pool slots are concurrently busy) and returns a concrete zero-`dyn`
    /// [`MdbxSnapshotHandle`].
    ///
    /// Dropping the returned handle (and all its clones) closes the channel, drops the Reth MDBX
    /// read transaction immediately, and returns the pooled worker to idle without OS thread
    /// creation overhead.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to spawn a worker thread.
    pub fn spawn(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
        capacity: usize,
    ) -> Result<MdbxSnapshotHandle, MdbxBridgeError> {
        let effective_capacity = capacity.clamp(1, EPHEMERAL_CHANNEL_MAX_CAPACITY);
        let (handle, rx) = MdbxSnapshotHandle::channel_pair_with_code_cache(
            chain,
            block_number,
            block_hash,
            effective_capacity,
            SharedCodeCache::new(EPHEMERAL_CODE_CACHE_CAPACITY),
        );
        let bridge = Self::new(chain, block_number, block_hash, provider);
        dispatch_pooled_bridge(bridge, rx)?;
        Ok(handle)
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
    "hpm-mdbx-l1-0",
    "hpm-mdbx-l1-1",
    "hpm-mdbx-l1-2",
    "hpm-mdbx-l1-3",
    "hpm-mdbx-l1-4",
    "hpm-mdbx-l1-5",
    "hpm-mdbx-l1-6",
    "hpm-mdbx-l1-7",
    "hpm-mdbx-l1-8",
    "hpm-mdbx-l1-9",
    "hpm-mdbx-l1-10",
    "hpm-mdbx-l1-11",
    "hpm-mdbx-l1-12",
    "hpm-mdbx-l1-13",
    "hpm-mdbx-l1-14",
    "hpm-mdbx-l1-15",
];

struct PooledBridgeJob {
    bridge: MdbxStateBridge,
    rx: mpsc::Receiver<StateReadRequest>,
}

#[repr(align(64))]
struct WorkerSlot {
    state: AtomicU8,
    job_tx: OnceLock<mpsc::SyncSender<PooledBridgeJob>>,
}

impl WorkerSlot {
    const fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_UNINIT),
            job_tx: OnceLock::new(),
        }
    }
}

struct MdbxWorkerPool {
    slots: [WorkerSlot; WORKER_POOL_SIZE],
}

static L1_MDBX_WORKER_POOL: MdbxWorkerPool = MdbxWorkerPool {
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
            self.slot.state.store(SLOT_DEAD, Ordering::Release);
        }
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

fn run_pooled_worker(slot: &'static WorkerSlot, job_rx: &mpsc::Receiver<PooledBridgeJob>) {
    let mut panic_guard = SlotPanicGuard { slot, armed: true };
    while let Ok(job) = recv_responsive(job_rx) {
        let PooledBridgeJob { bridge, rx } = job;
        // `run_until_closed` takes `bridge` by value and drops its `StateProviderBox` (releasing
        // the MDBX RO transaction) strictly BEFORE the slot returns to `SLOT_IDLE`.
        bridge.run_until_closed(&rx);
        drop(rx);
        slot.state.store(SLOT_IDLE, Ordering::Release);
    }
    panic_guard.armed = false;
    slot.state.store(SLOT_DEAD, Ordering::Release);
}

fn spawn_ephemeral_bridge(
    bridge: MdbxStateBridge,
    rx: mpsc::Receiver<StateReadRequest>,
) -> Result<(), MdbxBridgeError> {
    let block_number = bridge.block_number;
    thread::Builder::new()
        .name(format!("hpm-mdbx-l1-{block_number}"))
        .spawn(move || bridge.run_until_closed(&rx))
        .map(|_| ())
        .map_err(|source| MdbxBridgeError::ThreadSpawn {
            block_number,
            source,
        })
}

fn try_claim_idle_slot(mut job: PooledBridgeJob) -> Result<(), PooledBridgeJob> {
    for slot in &L1_MDBX_WORKER_POOL.slots {
        if slot.state.load(Ordering::Relaxed) != SLOT_IDLE {
            continue;
        }
        if slot
            .state
            .compare_exchange(SLOT_IDLE, SLOT_BUSY, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            if let Some(tx) = slot.job_tx.get() {
                match tx.send(job) {
                    Ok(()) => return Ok(()),
                    Err(mpsc::SendError(returned)) => {
                        slot.state.store(SLOT_DEAD, Ordering::Release);
                        job = returned;
                    }
                }
            } else {
                slot.state.store(SLOT_DEAD, Ordering::Release);
            }
        }
    }
    Err(job)
}

fn dispatch_pooled_bridge(
    bridge: MdbxStateBridge,
    rx: mpsc::Receiver<StateReadRequest>,
) -> Result<(), MdbxBridgeError> {
    let mut job = match try_claim_idle_slot(PooledBridgeJob { bridge, rx }) {
        Ok(()) => return Ok(()),
        Err(returned) => returned,
    };

    for (idx, slot) in L1_MDBX_WORKER_POOL.slots.iter().enumerate() {
        if slot.state.load(Ordering::Relaxed) != SLOT_UNINIT {
            continue;
        }
        if slot
            .state
            .compare_exchange(SLOT_UNINIT, SLOT_BUSY, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let (job_tx, job_rx) = mpsc::sync_channel::<PooledBridgeJob>(1);
            let name = WORKER_POOL_NAMES
                .get(idx)
                .copied()
                .unwrap_or("hpm-mdbx-l1-pool");
            let block_number = job.bridge.block_number;
            if let Err(source) = thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || run_pooled_worker(slot, &job_rx))
            {
                slot.state.store(SLOT_UNINIT, Ordering::Release);
                return Err(MdbxBridgeError::ThreadSpawn {
                    block_number,
                    source,
                });
            }
            let _ = slot.job_tx.set(job_tx);
            if let Some(tx) = slot.job_tx.get() {
                match tx.send(job) {
                    Ok(()) => return Ok(()),
                    Err(mpsc::SendError(returned)) => {
                        slot.state.store(SLOT_DEAD, Ordering::Release);
                        job = returned;
                    }
                }
            } else {
                slot.state.store(SLOT_DEAD, Ordering::Release);
            }
        }
    }

    for _ in 0..OVERFLOW_RETRY_SPINS {
        std::hint::spin_loop();
    }
    match try_claim_idle_slot(job) {
        Ok(()) => Ok(()),
        Err(returned) => spawn_ephemeral_bridge(returned.bridge, returned.rx),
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

/// Long-lived single-thread Reth MDBX state bridge reusing ONE OS worker thread and a bounded
/// cross-block immutable [`SharedCodeCache`] (`B256 -> SimBytecode`) across all canonical blocks
/// and chain reorgs.
///
/// Switching heads via [`Self::switch_head`] or [`Self::switch_head_from_factory`] swaps the
/// pinned [`StateProviderBox`] in-place on the existing worker thread, drops the prior MDBX read
/// transaction immediately, invalidates any older [`MdbxSnapshotHandle`] via [`PersistentHeadPin`],
/// and returns a fresh handle with an empty block-scoped account/storage/block-hash cache while
/// retaining verified immutable contract bytecodes in [`SharedCodeCache`].
pub struct PersistentMdbxBridge {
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

impl fmt::Debug for PersistentMdbxBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistentMdbxBridge")
            .field("chain", &self.chain)
            .field("generation", &self.head_pin.generation())
            .field("block_hash", &self.head_pin.block_hash())
            .field("cached_bytecodes", &self.code_cache.len())
            .finish_non_exhaustive()
    }
}

impl PersistentMdbxBridge {
    /// Spawns one persistent MDBX worker thread initially idle (no open MDBX read transaction)
    /// backed by a default [`SharedCodeCache`].
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to spawn the worker thread.
    pub fn spawn_idle(chain: Chain, capacity: usize) -> Result<Self, MdbxBridgeError> {
        Self::spawn_idle_with_code_cache(chain, capacity, SharedCodeCache::default())
    }

    /// Spawns one persistent MDBX worker thread initially idle, sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to spawn the worker thread.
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
            .name("hpm-mdbx-l1".to_owned())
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
            })
            .map_err(|source| MdbxBridgeError::ThreadSpawn {
                block_number: 0,
                source,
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

    /// Spawns one persistent MDBX worker thread initially pinned to `(block_number, block_hash,
    /// provider)`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to spawn the worker thread.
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

    /// Spawns one persistent MDBX worker thread initially pinned to `(block_number, block_hash,
    /// provider)` while sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to spawn the worker thread.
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

    /// Pins a historical/canonical [`StateProviderBox`] from `provider_factory` fail-closed and
    /// spawns one persistent MDBX worker thread serving it.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderPin`] if state for `block_hash` is unavailable, or
    /// [`MdbxBridgeError::ThreadSpawn`] if worker creation fails.
    pub fn from_factory<P>(
        provider_factory: &P,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError>
    where
        P: StateProviderFactory,
    {
        Self::from_factory_with_code_cache(
            provider_factory,
            chain,
            block_number,
            block_hash,
            capacity,
            SharedCodeCache::default(),
        )
    }

    /// Pins a historical/canonical [`StateProviderBox`] from `provider_factory` fail-closed and
    /// spawns one persistent MDBX worker thread sharing `code_cache`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderPin`] if state for `block_hash` is unavailable, or
    /// [`MdbxBridgeError::ThreadSpawn`] if worker creation fails.
    pub fn from_factory_with_code_cache<P>(
        provider_factory: &P,
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        capacity: usize,
        code_cache: SharedCodeCache,
    ) -> Result<Self, MdbxBridgeError>
    where
        P: StateProviderFactory,
    {
        let provider = open_pinned_provider(provider_factory, block_number, block_hash)?;
        Self::spawn_with_code_cache(
            chain,
            block_number,
            block_hash,
            provider,
            capacity,
            code_cache,
        )
    }

    /// Swaps the pinned Reth [`StateProviderBox`] in-place on the persistent worker thread,
    /// immediately drops the prior block's provider and invalidates older handles (`TMPO19-24`),
    /// and returns a fresh [`MdbxSnapshotHandle`] sharing the immutable [`SharedCodeCache`].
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

    /// Opens a strict block-hash-pinned [`StateProviderBox`] from `provider_factory` (`W2-03`,
    /// never falling back to `latest()`) and switches the persistent worker to it in-place.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ProviderPin`] if Reth cannot open state at `block_hash`, or
    /// [`MdbxBridgeError::WorkerDisconnected`] if the worker thread exited.
    pub fn switch_head_from_factory<P>(
        &mut self,
        provider_factory: &P,
        block_number: u64,
        block_hash: B256,
    ) -> Result<CanonicalStateReader, MdbxBridgeError>
    where
        P: StateProviderFactory,
    {
        let provider = open_pinned_provider(provider_factory, block_number, block_hash)?;
        let handle = self.switch_head(block_number, block_hash, provider)?;
        Ok(CanonicalStateReader::MdbxLocal(handle))
    }

    /// Releases the currently pinned Reth MDBX [`StateProviderBox`] in-place (freeing the MDBX
    /// read-only transaction between notifications) without terminating the persistent worker
    /// thread or clearing [`SharedCodeCache`].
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
    #[must_use]
    pub fn handle(&self) -> Option<MdbxSnapshotHandle> {
        self.current_handle.as_ref().map(MdbxSnapshotHandle::share)
    }

    /// Returns a concrete [`CanonicalStateReader::MdbxLocal`] for the currently pinned head, if
    /// any.
    #[must_use]
    pub fn canonical_reader(&self) -> Option<CanonicalStateReader> {
        self.handle().map(CanonicalStateReader::MdbxLocal)
    }

    /// Returns a shared handle to the cross-block immutable [`SharedCodeCache`].
    #[must_use]
    pub fn code_cache(&self) -> SharedCodeCache {
        self.code_cache.share()
    }

    /// Cleanly shuts down the persistent worker thread and drops any active MDBX read transaction.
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

impl Drop for PersistentMdbxBridge {
    fn drop(&mut self) {
        self.shutdown_inner();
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
                        // Drop old MDBX read transaction before binding replacement provider.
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
                        serve_provider_request(
                            provider.as_ref(),
                            state.chain,
                            state.block_number,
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
        reason: format!("Reth MDBX snapshot released at block {block_number} ({block_hash})"),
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

fn provider_unavailable(
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    op: &'static str,
    err: &ProviderError,
) -> SimError {
    SimError::RpcUnavailable {
        chain,
        block_hash,
        reason: format!("Reth MDBX {op} failed at block {block_number} ({block_hash}): {err}"),
    }
}

fn serve_provider_request(
    provider: &dyn StateProvider,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    request: StateReadRequest,
) {
    match request {
        StateReadRequest::BasicAccount { address, reply } => {
            let res = read_basic_account(provider, chain, block_number, block_hash, address);
            let _ = reply.send(res);
        }
        StateReadRequest::CodeByHash { code_hash, reply } => {
            let res = read_code_by_hash(provider, chain, block_number, block_hash, code_hash);
            let _ = reply.send(res);
        }
        StateReadRequest::StorageAt {
            address,
            slot,
            reply,
        } => {
            let res = read_storage_at(provider, chain, block_number, block_hash, address, slot);
            let _ = reply.send(res);
        }
        StateReadRequest::BlockHash { number, reply } => {
            let res = read_block_hash(provider, chain, block_number, block_hash, number);
            let _ = reply.send(res);
        }
    }
}

fn read_basic_account(
    provider: &dyn StateProvider,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    address: Address,
) -> Result<Option<SimAccountInfo>, SimError> {
    let maybe_acct = provider.basic_account(&address).map_err(|err| {
        provider_unavailable(chain, block_number, block_hash, "basic_account", &err)
    })?;

    let Some(acct) = maybe_acct else {
        return Ok(None);
    };

    let code_hash = acct.get_bytecode_hash();
    if acct.balance.is_zero() && acct.nonce == 0 && code_hash == KECCAK256_EMPTY {
        // TMPO19-13 / TMPO19-19: EIP-161 empty account normalized to None.
        return Ok(None);
    }

    // TMPO19-29: never populate inline `code`; callers always load runtime bytecode via
    // `SimStateRead::code_by_hash`.
    Ok(Some(SimAccountInfo::new(
        acct.balance,
        acct.nonce,
        code_hash,
        None,
    )))
}

fn read_code_by_hash(
    provider: &dyn StateProvider,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    code_hash: B256,
) -> Result<SimBytecode, SimError> {
    if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
        return Ok(SimBytecode::empty());
    }

    let maybe_code = provider.bytecode_by_hash(&code_hash).map_err(|err| {
        provider_unavailable(chain, block_number, block_hash, "bytecode_by_hash", &err)
    })?;

    let Some(bytecode) = maybe_code else {
        return Err(SimError::MissingWitness {
            key: format!(
                "bytecode {code_hash} missing in Reth MDBX snapshot at block {block_number} ({block_hash})"
            ),
        });
    };

    // Single cryptographic keccak256 verification cached inside Evm2Bytecode's OnceLock<B256>.
    SimBytecode::from_stored_verified(bytecode.original_bytes(), code_hash)
}

fn read_storage_at(
    provider: &dyn StateProvider,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    address: Address,
    slot: U256,
) -> Result<U256, SimError> {
    let key = B256::from(slot);
    let value = provider
        .storage(address, key)
        .map_err(|err| provider_unavailable(chain, block_number, block_hash, "storage", &err))?;
    Ok(value.unwrap_or(U256::ZERO))
}

fn read_block_hash(
    provider: &dyn StateProvider,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
    number: u64,
) -> Result<B256, SimError> {
    let maybe_hash = provider
        .block_hash(number)
        .map_err(|err| provider_unavailable(chain, block_number, block_hash, "block_hash", &err))?;

    maybe_hash.ok_or_else(|| SimError::MissingWitness {
        key: format!(
            "canonical block hash for height {number} missing in Reth MDBX snapshot at block {block_number}"
        ),
    })
}

fn open_pinned_provider<P>(
    provider_factory: &P,
    block_number: u64,
    block_hash: B256,
) -> Result<StateProviderBox, MdbxBridgeError>
where
    P: StateProviderFactory,
{
    match provider_factory.state_by_block_hash(block_hash) {
        Ok(state) => Ok(state),
        Err(_state_err) => provider_factory
            .history_by_block_hash(block_hash)
            .map_err(|source| MdbxBridgeError::ProviderPin {
                block_number,
                block_hash,
                source,
            }),
    }
}

/// Pins a block-hash-locked Reth MDBX [`StateProviderBox`] from `provider_factory` and wraps it
/// into a zero-`dyn` [`CanonicalStateReader::MdbxLocal`].
///
/// Tries `state_by_block_hash(block_hash)` first (covering both in-memory canonical blocks and
/// historical MDBX state) and then `history_by_block_hash(block_hash)`. Strictly fails closed with
/// [`MdbxBridgeError::ProviderPin`] if state for `block_hash` is unavailable — NEVER substitutes
/// `provider_factory.latest()` or mislabels a newer state snapshot with an older
/// `(block_number, block_hash)` (`W2-03`).
///
/// # Errors
///
/// Returns [`MdbxBridgeError::ProviderPin`] if Reth cannot open state at `block_hash`, or
/// [`MdbxBridgeError::ThreadSpawn`] if the bridge worker thread cannot be spawned.
pub fn pin_canonical_mdbx_reader<P>(
    provider_factory: &P,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
) -> Result<CanonicalStateReader, MdbxBridgeError>
where
    P: StateProviderFactory,
{
    let provider = open_pinned_provider(provider_factory, block_number, block_hash)?;
    let handle = MdbxStateBridge::spawn(
        chain,
        block_number,
        block_hash,
        provider,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?;
    Ok(CanonicalStateReader::MdbxLocal(handle))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use alloy_consensus::Header;
    use alloy_primitives::{Address, B256, Bytes, U256, keccak256};
    use hpm_sim::SimStateRead;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};

    use super::*;

    fn wait_until_provider_released(provider: &MockEthProvider) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if Arc::strong_count(&provider.accounts) == 1 {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        Arc::strong_count(&provider.accounts) == 1
    }

    #[test]
    fn pooled_bridge_releases_provider_promptly_and_isolates_witness_caches() -> eyre::Result<()> {
        let contract = Address::repeat_byte(0x61);
        let empty = Address::repeat_byte(0x62);
        let code = Bytes::from_static(&[0x60, 0x07, 0x60, 0x00, 0x52, 0x00]);
        let code_hash = keccak256(&code);
        let slot = U256::from(5u64);

        let provider_with_code = MockEthProvider::default();
        let hash_a = B256::repeat_byte(0xA1);
        provider_with_code.add_header(
            hash_a,
            Header {
                number: 100,
                ..Default::default()
            },
        );
        provider_with_code.add_account(
            contract,
            ExtendedAccount::new(3, U256::from(999u64))
                .with_bytecode(Bytes::clone(&code))
                .extend_storage([(B256::from(slot), U256::from(42u64))]),
        );
        provider_with_code.add_account(empty, ExtendedAccount::new(0, U256::ZERO));

        for seq in 0u64..32 {
            let reader = pin_canonical_mdbx_reader(
                &provider_with_code,
                Chain::EthereumMainnet,
                100u64.saturating_add(seq),
                hash_a,
            )?;
            let acct = reader
                .basic_account(contract)?
                .ok_or_else(|| eyre::eyre!("contract missing at seq {seq}"))?;
            assert_eq!(acct.nonce, 3);
            assert!(acct.code.is_none());
            assert_eq!(reader.basic_account(empty)?, None);
            assert_eq!(reader.storage_at(contract, slot)?, U256::from(42u64));
            assert_eq!(
                reader.code_by_hash(code_hash)?.original_byte_slice(),
                code.as_ref()
            );
            assert_eq!(reader.block_hash(100)?, hash_a);
            drop(reader);
        }
        assert!(
            wait_until_provider_released(&provider_with_code),
            "pooled worker must drop StateProviderBox promptly after handle drop"
        );

        let provider_without_code = MockEthProvider::default();
        let hash_b = B256::repeat_byte(0xB2);
        provider_without_code.add_header(
            hash_b,
            Header {
                number: 101,
                ..Default::default()
            },
        );
        let reader_b =
            pin_canonical_mdbx_reader(&provider_without_code, Chain::EthereumMainnet, 101, hash_b)?;
        assert!(matches!(
            reader_b.code_by_hash(code_hash),
            Err(SimError::MissingWitness { .. })
        ));
        drop(reader_b);
        assert!(wait_until_provider_released(&provider_without_code));
        Ok(())
    }

    #[test]
    fn pooled_bridge_handles_overflow_concurrency_and_multithreaded_stress() -> eyre::Result<()> {
        let addr = Address::repeat_byte(0x77);
        let slot = U256::from(9u64);
        let provider = MockEthProvider::default();
        let block_hash = B256::repeat_byte(0xC3);
        provider.add_header(
            block_hash,
            Header {
                number: 500,
                ..Default::default()
            },
        );
        provider.add_account(
            addr,
            ExtendedAccount::new(8, U256::from(1234u64))
                .extend_storage([(B256::from(slot), U256::from(888u64))]),
        );

        let overflow_count = WORKER_POOL_SIZE.saturating_add(6);
        let mut live_handles = Vec::with_capacity(overflow_count);
        for i in 0..overflow_count {
            let state_box = provider.state_by_block_hash(block_hash)?;
            let handle = MdbxStateBridge::spawn(
                Chain::EthereumMainnet,
                500u64.saturating_add(u64::try_from(i).unwrap_or(0)),
                block_hash,
                state_box,
                DEFAULT_STATE_CHANNEL_CAPACITY,
            )?;
            live_handles.push(handle);
        }
        for handle in &live_handles {
            assert_eq!(handle.storage_at(addr, slot)?, U256::from(888u64));
        }
        drop(live_handles);
        assert!(wait_until_provider_released(&provider));

        let mut joins = Vec::with_capacity(8);
        for tid in 0u64..8 {
            let p_clone = provider.clone();
            joins.push(thread::spawn(move || -> eyre::Result<()> {
                for iter in 0u64..20 {
                    let reader = pin_canonical_mdbx_reader(
                        &p_clone,
                        Chain::EthereumMainnet,
                        1_000u64
                            .saturating_add(tid.saturating_mul(100))
                            .saturating_add(iter),
                        block_hash,
                    )?;
                    assert_eq!(reader.storage_at(addr, slot)?, U256::from(888u64));
                }
                Ok(())
            }));
        }
        for j in joins {
            j.join()
                .map_err(|_| eyre::eyre!("stress worker thread panicked"))??;
        }
        assert!(wait_until_provider_released(&provider));
        Ok(())
    }

    #[test]
    fn persistent_bridge_reuses_ack_channel_and_releases_old_providers_synchronously()
    -> eyre::Result<()> {
        let addr = Address::repeat_byte(0x88);
        let slot = U256::from(2u64);
        let code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xf3]);
        let code_hash = keccak256(&code);

        let p1 = MockEthProvider::default();
        p1.add_account(
            addr,
            ExtendedAccount::new(1, U256::from(10u64))
                .with_bytecode(Bytes::clone(&code))
                .extend_storage([(B256::from(slot), U256::from(101u64))]),
        );
        let p2 = MockEthProvider::default();
        p2.add_account(
            addr,
            ExtendedAccount::new(2, U256::from(20u64))
                .extend_storage([(B256::from(slot), U256::from(202u64))]),
        );

        let mut bridge = PersistentMdbxBridge::spawn_idle(Chain::EthereumMainnet, 16)?;
        let h1 = bridge.switch_head(10, B256::repeat_byte(0x10), p1.latest()?)?;
        assert_eq!(h1.storage_at(addr, slot)?, U256::from(101u64));
        assert_eq!(
            h1.code_by_hash(code_hash)?.original_byte_slice(),
            code.as_ref()
        );
        assert_eq!(Arc::strong_count(&p1.accounts), 2);

        let h2 = bridge.switch_head(11, B256::repeat_byte(0x11), p2.latest()?)?;
        assert_eq!(Arc::strong_count(&p1.accounts), 1);
        assert_eq!(Arc::strong_count(&p2.accounts), 2);
        assert!(matches!(
            h1.storage_at(addr, slot),
            Err(SimError::ReorgDetected { .. })
        ));
        assert_eq!(h2.storage_at(addr, slot)?, U256::from(202u64));
        assert_eq!(
            h2.code_by_hash(code_hash)?.original_byte_slice(),
            code.as_ref()
        );

        bridge.release_head();
        assert_eq!(Arc::strong_count(&p2.accounts), 1);
        assert!(matches!(
            h2.storage_at(addr, slot),
            Err(SimError::ReorgDetected { .. })
        ));

        let h3 = bridge.switch_head(12, B256::repeat_byte(0x12), p1.latest()?)?;
        assert_eq!(h3.storage_at(addr, slot)?, U256::from(101u64));
        bridge.shutdown();
        assert_eq!(Arc::strong_count(&p1.accounts), 1);
        Ok(())
    }
}

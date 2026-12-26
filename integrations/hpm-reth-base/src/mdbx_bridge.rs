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
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, DEFAULT_STATE_CHANNEL_CAPACITY, MdbxSnapshotHandle,
    PersistentBridgeMessage, PersistentHeadPin, SharedCodeCache, StateReadRequest,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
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

/// Concrete owner of a block-hash-pinned Reth [`StateProviderBox`] serving synchronous
/// [`StateReadRequest`] messages for [`MdbxSnapshotHandle`].
///
/// Dropping all cloned [`MdbxSnapshotHandle`] handles closes the bounded request channel, causing
/// the background worker thread to exit cleanly and release its MDBX read-only transaction.
pub struct BaseMdbxStateBridge {
    handle: MdbxSnapshotHandle,
    worker: JoinHandle<()>,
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
    /// Spawns a dedicated synchronous MDBX worker thread wrapping `provider` (`Box<dyn
    /// StateProvider + Send + 'static>`) pinned to `(chain, block_number, block_hash)`.
    ///
    /// # Errors
    ///
    /// Returns [`MdbxBridgeError::ThreadSpawn`] if the OS refuses to create the worker thread.
    pub fn spawn(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        provider: StateProviderBox,
        capacity: usize,
    ) -> Result<Self, MdbxBridgeError> {
        let (handle, rx) =
            MdbxSnapshotHandle::channel_pair(chain, block_number, block_hash, capacity);
        let worker_name = format!("hpm-mdbx-base-{block_number}");
        let worker = thread::Builder::new().name(worker_name).spawn(move || {
            run_provider_loop(provider.as_ref(), chain, block_hash, &rx);
        })?;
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

    /// Drops this bridge's handle and blocks until the worker thread exits and releases its
    /// [`StateProviderBox`].
    ///
    /// Callers must ensure no external [`MdbxSnapshotHandle`] clones remain alive before calling
    /// `shutdown`, otherwise the channel will stay open until those clones are dropped.
    pub fn shutdown(self) {
        let Self { handle, worker } = self;
        drop(handle);
        let _ = worker.join();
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

        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        self.tx
            .send(PersistentBridgeMessage::SwitchHead { ack: ack_tx })
            .map_err(|_| MdbxBridgeError::WorkerDisconnected { block_number })?;
        ack_rx
            .recv()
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
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(PersistentBridgeMessage::SwitchHead { ack: ack_tx })
            .is_ok()
        {
            let _ = ack_rx.recv();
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
    while let Ok(msg) = rx.recv() {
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
    while let Ok(request) = rx.recv() {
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

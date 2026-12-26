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
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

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
        while let Ok(req) = rx.recv() {
            self.serve_request(req);
        }
    }

    /// Spawns a dedicated named worker thread owning `provider` and returns a concrete zero-`dyn`
    /// [`MdbxSnapshotHandle`].
    ///
    /// Dropping the returned handle (and all its clones) closes the channel, terminates the
    /// thread promptly, and drops the Reth MDBX read transaction.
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
    ) -> Result<MdbxSnapshotHandle, MdbxBridgeError> {
        let (handle, rx) =
            MdbxSnapshotHandle::channel_pair(chain, block_number, block_hash, capacity.max(1));
        let bridge = Self::new(chain, block_number, block_hash, provider);
        thread::Builder::new()
            .name(format!("hpm-mdbx-l1-{block_number}"))
            .spawn(move || bridge.run_until_closed(&rx))
            .map_err(|source| MdbxBridgeError::ThreadSpawn {
                block_number,
                source,
            })?;
        Ok(handle)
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

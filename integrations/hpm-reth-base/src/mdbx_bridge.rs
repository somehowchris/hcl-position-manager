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
//! - **`TMPO19-29`:** `BasicAccount` strips inline bytecode to `None`; runtime bytecode is always
//!   loaded via `CodeByHash` and pre-seeded with its verified `code_hash`.
//! - **Fail-closed missing witnesses:** Missing non-empty `CodeByHash` and missing `BlockHash`
//!   return `Err(SimError::MissingWitness { .. })` instead of silently fabricating empty code or
//!   zero hashes.

use std::fmt;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, DEFAULT_STATE_CHANNEL_CAPACITY, MdbxSnapshotHandle, StateReadRequest,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use reth_storage_api::{StateProvider, StateProviderBox, StateProviderFactory};

/// Errors produced when constructing a [`BaseMdbxStateBridge`].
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
        let provider = match factory.state_by_block_hash(block_hash) {
            Ok(provider) => provider,
            Err(state_err) => {
                factory
                    .history_by_block_hash(block_hash)
                    .map_err(|history_err| MdbxBridgeError::ProviderLookup {
                        block_hash,
                        detail: format!(
                            "block {block_number} ({block_hash}): state_by_block_hash failed ({state_err}); history_by_block_hash failed ({history_err})"
                        ),
                    })?
            }
        };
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
/// account bytecode resolved exclusively through `CodeByHash`), and fail-closed missing-witness
/// errors.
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
                        let sim_code = SimBytecode::from_stored(bytecode.original_bytes());
                        sim_code.seed_hash(code_hash);
                        Ok(sim_code)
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

//! Concrete Reth MDBX state bridge confining `Box<dyn StateProvider + Send>` strictly inside
//! `integrations/hpm-reth-mainnet` (`SPEC-14 §2.1`, `SPEC-15 §1.2`, `ADR-030`).
//!
//! Exposes a concrete zero-`dyn` [`MdbxSnapshotHandle`] (`CanonicalStateReader::MdbxLocal`)
//! honoring `TMPO19-13` / `TMPO19-19` (absent and EIP-161 empty accounts return `Ok(None)`),
//! `TMPO19-24` (snapshot-pinned cache dropped on block advance), and `TMPO19-29` (`basic_account`
//! strips inline `code` to `None`; runtime bytecode is resolved strictly via `code_by_hash`).

use std::fmt;
use std::sync::mpsc;
use std::thread;

use alloy_primitives::{B256, KECCAK256_EMPTY, U256};
use hpm_domain::Chain;
use hpm_exex_core::{
    CanonicalStateReader, DEFAULT_STATE_CHANNEL_CAPACITY, MdbxSnapshotHandle, StateReadRequest,
};
use hpm_sim::{SimAccountInfo, SimBytecode, SimError};
use reth_provider::{StateProviderBox, StateProviderFactory};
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
        match request {
            StateReadRequest::BasicAccount { address, reply } => {
                let res = self.read_basic_account(address);
                let _ = reply.send(res);
            }
            StateReadRequest::CodeByHash { code_hash, reply } => {
                let res = self.read_code_by_hash(code_hash);
                let _ = reply.send(res);
            }
            StateReadRequest::StorageAt {
                address,
                slot,
                reply,
            } => {
                let res = self.read_storage_at(address, slot);
                let _ = reply.send(res);
            }
            StateReadRequest::BlockHash { number, reply } => {
                let res = self.read_block_hash(number);
                let _ = reply.send(res);
            }
        }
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

    fn provider_unavailable(&self, op: &'static str, err: &ProviderError) -> SimError {
        SimError::RpcUnavailable {
            chain: self.chain,
            block_hash: self.block_hash,
            reason: format!(
                "Reth MDBX {op} failed at block {} ({}): {err}",
                self.block_number, self.block_hash
            ),
        }
    }

    fn read_basic_account(
        &self,
        address: alloy_primitives::Address,
    ) -> Result<Option<SimAccountInfo>, SimError> {
        let maybe_acct = self
            .provider
            .basic_account(&address)
            .map_err(|err| self.provider_unavailable("basic_account", &err))?;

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

    fn read_code_by_hash(&self, code_hash: B256) -> Result<SimBytecode, SimError> {
        if code_hash == KECCAK256_EMPTY || code_hash.is_zero() {
            return Ok(SimBytecode::empty());
        }

        let maybe_code = self
            .provider
            .bytecode_by_hash(&code_hash)
            .map_err(|err| self.provider_unavailable("bytecode_by_hash", &err))?;

        let Some(bytecode) = maybe_code else {
            return Err(SimError::MissingWitness {
                key: format!(
                    "bytecode {code_hash} missing in Reth MDBX snapshot at block {} ({})",
                    self.block_number, self.block_hash
                ),
            });
        };

        let sim_code = SimBytecode::from_stored(bytecode.original_bytes());
        sim_code.seed_hash(code_hash);
        Ok(sim_code)
    }

    fn read_storage_at(
        &self,
        address: alloy_primitives::Address,
        slot: U256,
    ) -> Result<U256, SimError> {
        let key = B256::from(slot);
        let value = self
            .provider
            .storage(address, key)
            .map_err(|err| self.provider_unavailable("storage", &err))?;
        Ok(value.unwrap_or(U256::ZERO))
    }

    fn read_block_hash(&self, number: u64) -> Result<B256, SimError> {
        let maybe_hash = self
            .provider
            .block_hash(number)
            .map_err(|err| self.provider_unavailable("block_hash", &err))?;

        maybe_hash.ok_or_else(|| SimError::MissingWitness {
            key: format!(
                "canonical block hash for height {number} missing in Reth MDBX snapshot at block {}",
                self.block_number
            ),
        })
    }
}

/// Pins a block-hash-locked Reth MDBX [`StateProviderBox`] from `provider_factory` and wraps it
/// into a zero-`dyn` [`CanonicalStateReader::MdbxLocal`].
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
    let provider = provider_factory
        .state_by_block_hash(block_hash)
        .map_err(|source| MdbxBridgeError::ProviderPin {
            block_number,
            block_hash,
            source,
        })?;
    let handle = MdbxStateBridge::spawn(
        chain,
        block_number,
        block_hash,
        provider,
        DEFAULT_STATE_CHANNEL_CAPACITY,
    )?;
    Ok(CanonicalStateReader::MdbxLocal(handle))
}

/// Pins a block-hash-locked Reth MDBX [`StateProviderBox`] via [`pin_canonical_mdbx_reader`],
/// falling back to `provider_factory.latest()` with a structured warning ONLY if historical state
/// for `block_hash` is unavailable in the local provider (e.g., pruned historical catch-up or
/// notification-only test harness).
///
/// # Errors
///
/// Returns [`MdbxBridgeError`] if neither `state_by_block_hash` nor `latest` can be opened, or
/// if spawning the worker thread fails.
pub fn pin_canonical_mdbx_reader_or_latest<P>(
    provider_factory: &P,
    chain: Chain,
    block_number: u64,
    block_hash: B256,
) -> Result<CanonicalStateReader, MdbxBridgeError>
where
    P: StateProviderFactory,
{
    match pin_canonical_mdbx_reader(provider_factory, chain, block_number, block_hash) {
        Ok(reader) => Ok(reader),
        Err(MdbxBridgeError::ProviderPin { source, .. }) => {
            tracing::warn!(
                target: "hpm::reth_mainnet::mdbx",
                block_number,
                block_hash = %block_hash,
                error = %source,
                "state_by_block_hash unavailable; falling back to latest Reth MDBX state snapshot"
            );
            let latest =
                provider_factory
                    .latest()
                    .map_err(|latest_err| MdbxBridgeError::ProviderPin {
                        block_number,
                        block_hash,
                        source: latest_err,
                    })?;
            let handle = MdbxStateBridge::spawn(
                chain,
                block_number,
                block_hash,
                latest,
                DEFAULT_STATE_CHANNEL_CAPACITY,
            )?;
            Ok(CanonicalStateReader::MdbxLocal(handle))
        }
        Err(err) => Err(err),
    }
}

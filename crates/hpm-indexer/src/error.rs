//! Concrete typed error taxonomy for `hpm-indexer` (zero `anyhow`, zero panics).

use std::borrow::Cow;

use alloy_primitives::{Address, B256};
use hpm_domain::{Chain, DiagCode};
use hpm_pool_state::PoolStateError;
use hpm_protocols::ProtocolError;
use hpm_registry::RegistryError;
use hpm_rpc::RpcError;

/// Concrete error enum for `hpm-indexer` hydration, delta-sync, reorg recovery, persistence,
/// discovery, and historical reconstruction operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IndexerError {
    /// Underlying eRPC transport, canonicality, or decoding error.
    #[error("eRPC error: {0}")]
    Rpc(#[from] RpcError),
    /// Pool-state CSR, `SoA`, `rkyv`, or `redb` journal failure.
    #[error("pool-state error: {0}")]
    PoolState(#[from] PoolStateError),
    /// Protocol descriptor or math failure.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Contract registry verification failure.
    #[error("registry error: {0}")]
    Registry(#[from] RegistryError),
    /// Filesystem I/O failure.
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Embedded `redb` metadata/history cache failure.
    #[error("indexer redb store error: {0}")]
    Store(Cow<'static, str>),
    /// `rkyv` serialization or validation failure inside the indexer cache.
    #[error("indexer rkyv codec error: {0}")]
    Archive(Cow<'static, str>),
    /// Invalid caller input (zero address, inverted range, empty seed set, etc.).
    #[error("invalid indexer request: {0}")]
    InvalidInput(Cow<'static, str>),
    /// No active hydrated [`hpm_pool_state::PoolSnapshot`] is published for `chain`.
    #[error("no active pool snapshot published for chain {0}")]
    MissingActiveSnapshot(Chain),
    /// Bytecode or codehash verification failed for a target contract.
    #[error("bytecode verification failed for {address} on {chain}: {reason}")]
    BytecodeVerificationFailed {
        /// Network chain.
        chain: Chain,
        /// Target contract address.
        address: Address,
        /// Observed bytecode hash (`B256::ZERO` if empty).
        observed_codehash: B256,
        /// Failure detail.
        reason: Cow<'static, str>,
    },
    /// Chain reorganization exceeded the retained `redb` rollback journal depth; full re-hydration
    /// is required.
    #[error(
        "reorg on {chain} from block {local_tip} exceeded rollback window ({max_depth} blocks); full re-hydration required"
    )]
    DeepReorgBeyondJournal {
        /// Affected chain.
        chain: Chain,
        /// Local tip block height before rollback attempt.
        local_tip: u64,
        /// Maximum rollback depth searched.
        max_depth: u64,
    },
    /// ABI decode failure for a view call or event log payload.
    #[error("ABI decode failure for {context}: {detail}")]
    AbiDecode {
        /// Static context identifying the call or event.
        context: &'static str,
        /// Underlying decode detail.
        detail: Cow<'static, str>,
    },
    /// Numeric or capacity overflow during indexing.
    #[error("indexer arithmetic/capacity overflow: {0}")]
    Overflow(&'static str),
}

impl IndexerError {
    /// Maps this error to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::Rpc(err) => err.diag_code(),
            Self::PoolState(PoolStateError::ParentHashMismatch { .. })
            | Self::DeepReorgBeyondJournal { .. } => DiagCode::E7003,
            Self::BytecodeVerificationFailed { .. } | Self::Registry(_) => DiagCode::E3031,
            Self::MissingActiveSnapshot(_) => DiagCode::E7002,
            Self::InvalidInput(_) | Self::Protocol(_) => DiagCode::E6001,
            Self::PoolState(_)
            | Self::Io(_)
            | Self::Store(_)
            | Self::Archive(_)
            | Self::AbiDecode { .. }
            | Self::Overflow(_) => DiagCode::E6002,
        }
    }
}

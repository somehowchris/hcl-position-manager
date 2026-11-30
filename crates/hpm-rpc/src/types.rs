//! Pinned [`SnapshotHeader`] and concrete [`RpcError`] taxonomy for `hpm-rpc`.

use alloy_eips::{BlockId, RpcBlockHash};
use alloy_primitives::B256;
use bytes::Bytes;
use hpm_domain::{BlockRef, Chain, DiagCode};

/// Pinned EVM block header driving EIP-1898 block-hash pinned reads (`SPEC-08 §3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SnapshotHeader {
    /// Network chain.
    pub chain: Chain,
    /// Block height.
    pub block_number: u64,
    /// Canonical block hash (`EIP-1898` pin).
    pub block_hash: B256,
    /// Parent block hash for reorg checks.
    pub parent_hash: B256,
    /// State root hash.
    pub state_root: B256,
    /// Block Unix timestamp in seconds.
    pub timestamp: u64,
    /// Block base fee per gas in wei.
    pub base_fee_per_gas: u128,
    /// Optional EIP-4844 excess blob gas.
    pub excess_blob_gas: Option<u64>,
    /// Optional verified block `mixHash` / EIP-4399 `PREVRANDAO` value (`FC-08`).
    pub prevrandao: Option<B256>,
}

impl SnapshotHeader {
    /// Converts to a domain [`BlockRef`].
    #[must_use]
    pub const fn to_block_ref(&self) -> BlockRef {
        BlockRef {
            chain: self.chain,
            number: self.block_number,
            hash: self.block_hash,
            parent_hash: self.parent_hash,
            state_root: self.state_root,
            timestamp: self.timestamp,
        }
    }

    /// Returns an EIP-1898 `BlockId::Hash { block_hash, require_canonical: Some(true) }` pin
    /// guaranteeing zero torn reads across batched RPC queries.
    #[must_use]
    pub const fn eip1898_block_id(&self) -> BlockId {
        BlockId::Hash(RpcBlockHash {
            block_hash: self.block_hash,
            require_canonical: Some(true),
        })
    }
}

/// EVM execution outcome of an EIP-1898-pinned call.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a completed call either succeeds or reverts"
)]
pub enum PinnedCallOutcome {
    /// The call succeeded and returned these bytes.
    Success(Bytes),
    /// Execution reverted with these bytes, or empty bytes if the node supplied none.
    Reverted(Bytes),
}

/// Concrete error enum for `hpm-rpc` operations (zero `anyhow`, zero panics).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RpcError {
    /// Rejected non-eRPC or banned third-party data/simulation endpoint.
    #[error("disallowed RPC endpoint {endpoint}: {reason}")]
    DisallowedEndpoint {
        /// Redacted URL string.
        endpoint: String,
        /// Rejection explanation.
        reason: String,
    },
    /// Chain was not configured in [`crate::ErpcConfig`].
    #[error("no eRPC endpoint configured for chain {0}")]
    UnconfiguredChain(Chain),
    /// JSON-RPC transport or upstream node error.
    #[error("eRPC call '{method}' on {chain} failed: {detail}")]
    RpcCallFailed {
        /// Chain where the RPC call failed.
        chain: Chain,
        /// JSON-RPC method name.
        method: &'static str,
        /// Error detail.
        detail: String,
    },
    /// Requested block header was not returned by eRPC.
    #[error("block not found on {chain}: {selector}")]
    BlockNotFound {
        /// Target chain.
        chain: Chain,
        /// Requested block number/tag/hash.
        selector: String,
    },
    /// Canonical block hash mismatch or reorg detected.
    #[error("torn read / reorg detected on {chain}: expected {expected}, observed {observed}")]
    ReorgDetected {
        /// Affected chain.
        chain: Chain,
        /// Expected block hash.
        expected: B256,
        /// Observed block hash.
        observed: B256,
    },
    /// Failed to ABI-decode `Multicall3.aggregate3` response.
    #[error("Multicall3 response decode error: {0}")]
    MulticallDecode(String),
    /// Invalid block range (`from_block > to_block` or zero chunk size).
    #[error("invalid block range: {0}")]
    InvalidRange(String),
    /// Adaptive `eth_getLogs` chunking reached 1-block granularity and still hit upstream limits.
    #[error("adaptive eth_getLogs exhausted minimum 1-block chunk at block {block}: {detail}")]
    ChunkLimitExhausted {
        /// Block where single-block query failed.
        block: u64,
        /// Upstream error detail.
        detail: String,
    },
    /// Failed to build hardened HTTP transport (`no-redirect`, `no-proxy`).
    #[error("failed to construct hardened eRPC HTTP client: {0}")]
    TransportBuild(String),
}

impl RpcError {
    /// Maps this RPC failure to its canonical HPM [`DiagCode`].
    #[must_use]
    pub const fn diag_code(&self) -> DiagCode {
        match self {
            Self::ReorgDetected { .. } => DiagCode::E7003,
            Self::BlockNotFound { .. } => DiagCode::E7002,
            _ => DiagCode::E6002,
        }
    }
}

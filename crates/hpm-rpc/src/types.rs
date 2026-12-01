//! Pinned [`SnapshotHeader`] and concrete [`RpcError`] taxonomy for `hpm-rpc`.

use alloy_eips::{BlockId, RpcBlockHash};
use alloy_primitives::B256;
use alloy_rpc_types_eth::TransactionReceipt;
use bytes::Bytes;
use hpm_domain::{BlockRef, Chain, DiagCode, UnavailableReason};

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

/// A mined receipt paired with the canonical header that contains it.
#[derive(Debug)]
pub struct CanonicalReceipt {
    /// The receipt, including its execution status.
    pub receipt: TransactionReceipt,
    /// Revalidated header matching the receipt's block hash and height.
    pub header: SnapshotHeader,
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
    /// A read returned block context inconsistent with its pinned header.
    #[error("block context mismatch on {chain} at height {block}: {detail}")]
    BlockContextMismatch {
        /// Network where the read ran.
        chain: Chain,
        /// Height of the expected block.
        block: u64,
        /// The inconsistent field or probe.
        detail: &'static str,
    },
    /// A node returned an unidentifiable receipt for a requested transaction.
    #[error("invalid receipt for {tx_hash} on {chain}: {detail}")]
    InvalidReceipt {
        /// Network where the receipt was requested.
        chain: Chain,
        /// Transaction hash requested by the caller.
        tx_hash: B256,
        /// The missing or inconsistent receipt field.
        detail: &'static str,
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
            Self::BlockContextMismatch { .. } => DiagCode::E6100,
            Self::ReorgDetected { .. } => DiagCode::E7003,
            Self::BlockNotFound { .. } => DiagCode::E7002,
            _ => DiagCode::E6002,
        }
    }

    /// Classifies a failed node observation for callers that preserve unavailable values.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<UnavailableReason> {
        match self {
            Self::BlockNotFound { .. } => Some(UnavailableReason::ArchiveUnavailable),
            Self::RpcCallFailed { detail, .. } => {
                let lower = detail.to_ascii_lowercase();
                if is_canonicality_failure(&lower) {
                    None
                } else if [
                    "missing trie node",
                    "pruned",
                    "archive",
                    "state not available",
                    "historical state",
                    "header not found",
                    "unknown block",
                ]
                .iter()
                .any(|marker| lower.contains(marker))
                {
                    Some(UnavailableReason::ArchiveUnavailable)
                } else if lower.contains("revert") {
                    Some(UnavailableReason::ViewCallReverted)
                } else {
                    Some(UnavailableReason::RpcTimeout)
                }
            }
            Self::ChunkLimitExhausted { .. } => Some(UnavailableReason::RpcTimeout),
            _ => None,
        }
    }

    /// Returns whether smaller requests can resolve this upstream size-limit failure.
    #[must_use]
    pub fn is_payload_limit(&self) -> bool {
        let Self::RpcCallFailed { detail, .. } = self else {
            return false;
        };
        let lower = detail.to_ascii_lowercase();
        !is_block_lookup_failure(&lower)
            && [
                "-32005",
                "payload too large",
                "entity too large",
                "request too large",
                "response size exceeded",
                "response too large",
                "query returned more than",
                "too many results",
                "block range too",
                "status code 413",
                "http error 413",
            ]
            .iter()
            .any(|marker| lower.contains(marker))
    }

    /// Returns whether splitting a Multicall3 slice into smaller halves can recover from this
    /// upstream error (size limits, gas-cap limits, or execution timeouts, never block-lookup,
    /// canonicality, or execution reverts).
    #[must_use]
    pub(crate) fn is_multicall_splittable(&self) -> bool {
        if self.is_payload_limit() {
            return true;
        }
        let Self::RpcCallFailed { detail, .. } = self else {
            return false;
        };
        let lower = detail.to_ascii_lowercase();
        !is_block_lookup_failure(&lower)
            && !lower.contains("revert")
            && [
                "out of gas",
                "gas required exceeds allowance",
                "execution aborted",
                "gas limit",
                "timed out",
                "timeout",
                "deadline exceeded",
            ]
            .iter()
            .any(|marker| lower.contains(marker))
    }

    pub(crate) fn map_pinned_canonicality(self, chain: Chain, expected: B256) -> Self {
        if matches!(
            &self,
            Self::RpcCallFailed { detail, .. }
                if is_canonicality_failure(&detail.to_ascii_lowercase())
        ) {
            Self::ReorgDetected {
                chain,
                expected,
                observed: B256::ZERO,
            }
        } else {
            self
        }
    }

    pub(crate) fn can_retry_pinned_read(&self) -> bool {
        let Self::RpcCallFailed { detail, .. } = self else {
            return false;
        };
        let lower = detail.to_ascii_lowercase();
        !is_canonicality_failure(&lower)
            && (lower.contains("unknown block") || lower.contains("header not found"))
    }
}

fn is_block_lookup_failure(lower: &str) -> bool {
    is_canonicality_failure(lower)
        || ["unknown block", "header not found", "block not found"]
            .iter()
            .any(|marker| lower.contains(marker))
}

fn is_canonicality_failure(lower: &str) -> bool {
    [
        "not canonical",
        "not currently canonical",
        "non-canonical",
        "reorg",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

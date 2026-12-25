//! Pinned [`SnapshotHeader`] and concrete [`RpcError`] taxonomy for `hpm-rpc`.

use std::collections::BTreeMap;

use alloy_eips::{BlockId, RpcBlockHash};
use alloy_primitives::{Address, B256, U256};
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

/// Execution gas and rollup data pricing observed for a pinned block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedGasQuote {
    /// Network whose gas is priced.
    pub chain: Chain,
    /// Height of the observed block.
    pub block_number: u64,
    /// Hash of the observed block.
    pub block_hash: B256,
    /// Block base fee in wei per gas.
    pub base_fee_wei: u128,
    /// Node's priority fee recommendation, or a reward sampled at the pinned block.
    pub priority_fee_wei: u128,
    /// Sum of the base fee and priority fee in wei per gas, saturating at `u128::MAX`.
    pub effective_gas_price_wei: u128,
    /// Rollup-specific data availability fee inputs.
    pub da_model: RollupDaModel,
}

/// Data availability fee inputs for each supported chain family.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of supported DA pricing models"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollupDaModel {
    /// Ethereum Mainnet charges execution gas directly.
    None,
    /// Ecotone or Fjord data pricing on Base and Optimism.
    OpStack {
        /// L1 origin's execution base fee.
        l1_base_fee_wei: u128,
        /// L1 origin's blob base fee.
        blob_base_fee_wei: u128,
        /// Calldata price scalar, scaled by `1e6`.
        base_fee_scalar: u32,
        /// Blob price scalar, scaled by `1e6`.
        blob_fee_scalar: u32,
        /// Whether the block uses Fjord's compression model.
        is_fjord: bool,
        /// Operator fee scalar at the block, or zero before support.
        operator_fee_scalar: u32,
        /// Flat operator fee in wei, or zero before support.
        operator_fee_constant: u64,
    },
    /// Arbitrum Nitro data pricing.
    ArbitrumNitro {
        /// `ArbOS`'s L1 base fee estimate.
        l1_base_fee_estimate_wei: u128,
        /// Wei per L1 calldata byte, already inclusive of the L1 gas per byte.
        per_l1_calldata_byte_wei: u128,
        /// Total L2 base fee including congestion, queried from `ArbGasInfo`.
        l2_base_fee_wei: u128,
        /// Brotli quality used by the pinned `ArbOS` block.
        brotli_level: u8,
        /// Whether the pinned `ArbOS` block charges EIP-1559 tips on sequenced transactions.
        collects_tips: bool,
    },
}

impl RollupDaModel {
    /// Estimates the L1 DA fee for a serialized signed transaction envelope.
    ///
    /// OP Stack uses exact Fjord `FastLZ` length or Ecotone zero/non-zero calldata weights.
    /// Arbitrum prices the Brotli-compressed typed envelope, including its transaction overhead.
    /// To quote an unsigned OP Stack transaction with the oracle's signature allowance, use
    /// [`crate::ErpcClient::estimate_op_stack_l1_fee_pinned`].
    #[must_use]
    pub fn estimate_l1_da_fee_wei(&self, tx_bytes: &[u8]) -> u128 {
        match self {
            Self::OpStack { is_fjord: true, .. } => {
                self.estimate_l1_da_fee_for_bytes(crate::fees::fastlz_size(tx_bytes))
            }
            Self::OpStack { .. } => {
                let calldata_gas = tx_bytes
                    .iter()
                    .map(|&byte| if byte == 0 { 4 } else { 16 })
                    .sum();
                self.op_stack_l1_fee(calldata_gas, 16_000_000)
            }
            Self::ArbitrumNitro { brotli_level, .. } => self.estimate_l1_da_fee_for_bytes(
                crate::fees::nitro_brotli_size(tx_bytes, *brotli_level),
            ),
            Self::None => 0,
        }
    }

    /// Estimates the L1 DA fee for a byte count that includes the transaction envelope.
    ///
    /// Pass the `FastLZ` compressed length for Fjord, raw length for Ecotone (all bytes are
    /// priced at the non-zero rate), or expected compressed size for Arbitrum Nitro.
    #[must_use]
    pub fn estimate_l1_da_fee_for_bytes(&self, compressed_or_raw_len: usize) -> u128 {
        let bytes = u128::try_from(compressed_or_raw_len).unwrap_or(u128::MAX);
        match self {
            Self::None => 0,
            Self::OpStack { is_fjord: true, .. } => {
                let estimated_size_scaled = bytes
                    .saturating_mul(836_500)
                    .saturating_sub(42_585_600)
                    .max(100_000_000);
                self.op_stack_l1_fee(estimated_size_scaled, 1_000_000_000_000)
            }
            Self::OpStack { .. } => self.op_stack_l1_fee(bytes.saturating_mul(16), 16_000_000),
            Self::ArbitrumNitro {
                per_l1_calldata_byte_wei,
                ..
            } => per_l1_calldata_byte_wei.saturating_mul(bytes),
        }
    }

    fn op_stack_l1_fee(&self, size: u128, divisor: u64) -> u128 {
        let Self::OpStack {
            l1_base_fee_wei,
            blob_base_fee_wei,
            base_fee_scalar,
            blob_fee_scalar,
            ..
        } = *self
        else {
            return 0;
        };
        let price = U256::from(l1_base_fee_wei) * U256::from(16 * u64::from(base_fee_scalar))
            + U256::from(blob_base_fee_wei) * U256::from(blob_fee_scalar);
        let fee = price.saturating_mul(U256::from(size)) / U256::from(divisor);
        u128::try_from(fee).unwrap_or(u128::MAX)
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

/// Batch-fetched EIP-1898 block-hash-pinned account states and storage words returned by
/// [`crate::ErpcClient::prefetch_accounts_and_storage_pinned`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefetchedStateBatch {
    /// Pinned `(balance, runtime_bytecode, nonce)` per requested account address.
    pub accounts: BTreeMap<Address, (U256, Bytes, u64)>,
    /// Pinned 32-byte storage words per requested `(address, slot)` pair.
    pub storage: BTreeMap<(Address, U256), B256>,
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
                "message too large",
                "max message size",
                "response size exceeded",
                "exceeds max response size",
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
                "gas cap",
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

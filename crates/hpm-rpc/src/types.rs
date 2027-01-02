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
    /// The node answered a repeated read with a revert or with a lack of state.
    #[error("eRPC call '{method}' on {chain} failed: {detail}")]
    ReadRefuted {
        /// Chain where the read failed.
        chain: Chain,
        /// JSON-RPC method name.
        method: &'static str,
        /// What the node's answer means for the value.
        reason: UnavailableReason,
        /// The node's error.
        detail: String,
    },
    /// A read was repeated and still got no answer, so its value is not known.
    #[error("eRPC call '{method}' on {chain} got no answer after {attempts} attempt(s): {detail}")]
    ReadUnanswered {
        /// Chain where the read failed.
        chain: Chain,
        /// JSON-RPC method name.
        method: &'static str,
        /// Requests sent, the first included.
        attempts: u32,
        /// Detail of the last failure.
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

/// Reasons for a doubt about missing state that start the detail of [`RpcError::ReadUnanswered`].
/// They quote nothing, so [`RpcError::public_message`] shows them.
pub(crate) const MAY_HAVE_STATE: &str = "a node that may have this state gave no usable answer";
pub(crate) const WAS_READ_BEFORE: &str = "this state was there a few minutes ago, and now a node lacks it. If the node that had it is gone for good, its values count as missing after at most 10 minutes, so wait and repeat this";
pub(crate) const LEFT_OUT_BY_MISTAKE: &str = "a node lacks the state of old blocks, but another one has it or may have it, so values were left out by mistake; repeat this";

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

    /// Whether this error from a `_retrying` read is the node's own answer about the pinned block:
    /// the call reverts there, its state is not held, or no Multicall3 is deployed yet.
    ///
    /// Everything else leaves the value open and must not be reported as absent.
    #[must_use]
    pub const fn is_chain_answer(&self) -> bool {
        matches!(self, Self::ReadRefuted { .. } | Self::MulticallDecode(_))
    }

    /// The failure without anything that an upstream sent. Such text may name internal hosts, and
    /// is of any length, so services should show this to their clients instead of [`Display`].
    ///
    /// [`Display`]: core::fmt::Display
    #[must_use]
    pub fn public_message(&self) -> String {
        match self {
            Self::RpcCallFailed { chain, method, .. } | Self::ReadRefuted { chain, method, .. } => {
                format!("eRPC call '{method}' on {chain} failed")
            }
            Self::ReadUnanswered {
                chain,
                method,
                attempts,
                detail,
            } => {
                let failed = format!(
                    "eRPC call '{method}' on {chain} got no answer after {attempts} attempt(s)"
                );
                let known = [MAY_HAVE_STATE, WAS_READ_BEFORE, LEFT_OUT_BY_MISTAKE];
                match known.into_iter().find(|why| detail.starts_with(why)) {
                    Some(why) => format!("{failed}: {why}"),
                    None => failed,
                }
            }
            Self::ChunkLimitExhausted { block, .. } => {
                format!("adaptive eth_getLogs exhausted minimum 1-block chunk at block {block}")
            }
            _ => self.to_string(),
        }
    }

    /// Puts `text` before what the upstream sent.
    pub(crate) fn note(&mut self, text: &str) {
        if let Self::RpcCallFailed { detail, .. } = self {
            detail.insert_str(0, "; ");
            detail.insert_str(0, text);
        }
    }

    pub(crate) fn into_answer(self, reason: UnavailableReason) -> Self {
        match self {
            Self::RpcCallFailed {
                chain,
                method,
                detail,
            } => Self::ReadRefuted {
                chain,
                method,
                reason,
                detail,
            },
            other => other,
        }
    }

    pub(crate) fn into_unanswered(self, attempts: u32) -> Self {
        match self {
            Self::RpcCallFailed {
                chain,
                method,
                detail,
            } => Self::ReadUnanswered {
                chain,
                method,
                attempts,
                detail,
            },
            other => other,
        }
    }

    /// Classifies a failed node observation for callers that preserve unavailable values.
    #[must_use]
    pub fn unavailable_reason(&self) -> Option<UnavailableReason> {
        match self {
            Self::BlockNotFound { .. }
            | Self::ReadRefuted {
                reason: UnavailableReason::ArchiveUnavailable,
                ..
            } => Some(UnavailableReason::ArchiveUnavailable),
            Self::ReadRefuted { .. } => Some(UnavailableReason::ViewCallReverted),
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
            Self::ChunkLimitExhausted { .. } | Self::ReadUnanswered { .. } => {
                Some(UnavailableReason::RpcTimeout)
            }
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

/// Classification of a transient transport or rate-limit fault eligible for bounded retry on
/// strictly idempotent read-only RPC methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TransientRetryKind {
    /// Stale keep-alive socket drop / abrupt TCP EOF or RST: retry immediately once (`0 ms`) so
    /// dropped idle sockets recover in a single RTT on a fresh connection, then apply capped
    /// backoff on subsequent failures.
    ImmediateFirstEof,
    /// Transient HTTP `429`/`502`/`503`/`504`, connect-phase failure, or upstream rate-limit:
    /// retry with capped deterministic jittered backoff.
    BackedOff,
}

/// Closed allowlist of strictly idempotent read-only JSON-RPC methods eligible for bounded
/// transport-fault retry. State-mutating methods (such as `eth_sendRawTransaction` and
/// `eth_sendTransaction`) and unknown methods always return `false`.
#[must_use]
pub(crate) fn is_idempotent_read_method(method: &str) -> bool {
    matches!(
        method,
        "eth_blockNumber"
            | "eth_chainId"
            | "eth_call"
            | "eth_estimateGas"
            | "eth_feeHistory"
            | "eth_gasPrice"
            | "eth_getBalance"
            | "eth_getBlockByHash"
            | "eth_getBlockByNumber"
            | "eth_getBlockReceipts"
            | "eth_getCode"
            | "eth_getLogs"
            | "eth_getProof"
            | "eth_getStorageAt"
            | "eth_getTransactionByHash"
            | "eth_getTransactionCount"
            | "eth_getTransactionReceipt"
            | "eth_maxPriorityFeePerGas"
            | "eth_blobBaseFee"
            | "net_version"
            | "web3_clientVersion"
    )
}

/// Formats an error together with its nested `.source()` display chain so underlying `hyper` /
/// OS TCP EOF, reset, and connect-phase diagnostics are preserved for classification and logs.
/// Wrappers that repeat their source verbatim add nothing.
pub(crate) fn format_error_chain(err: &impl std::error::Error) -> String {
    use core::fmt::Write as _;

    let mut out = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        let text = source.to_string();
        if !out.ends_with(&text) {
            let _ = write!(out, ": {text}");
        }
        current = source.source();
    }
    out
}

/// Whether an upstream failure occurred in the HTTP/TCP transport layer or in a decoded
/// JSON-RPC protocol response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RpcFailureLayer {
    /// Socket/HTTP transport failure (EOF, reset, connect timeout, HTTP 4xx/5xx).
    Transport,
    /// Decoded JSON-RPC error payload or deserialization error.
    Protocol,
}

impl RpcFailureLayer {
    /// Classifies an Alloy JSON-RPC error into its failure layer.
    #[must_use]
    pub(crate) const fn from_alloy_error<E, ErrResp>(
        err: &alloy_json_rpc::RpcError<E, ErrResp>,
    ) -> Self {
        if err.is_transport_error() {
            Self::Transport
        } else {
            Self::Protocol
        }
    }
}

/// Classifies whether an RPC failure string represents a transient transport drop or upstream
/// HTTP `429`/`502`/`503`/`504` / rate-limit fault that is safe to retry for an idempotent
/// read-only RPC method.
///
/// Fail-closed invariants:
/// - Canonicality/reorg failures, block-lookup misses, execution reverts, and payload/range size
///   limits ALWAYS return `None`.
/// - Transport-layer socket/HTTP classifiers ONLY match when `layer == RpcFailureLayer::Transport`,
///   so a contract revert string or JSON-RPC error payload can never masquerade as a socket EOF or
///   5xx.
#[must_use]
pub(crate) fn classify_transient_transport_detail(
    layer: RpcFailureLayer,
    detail: &str,
) -> Option<TransientRetryKind> {
    let lower = detail.to_ascii_lowercase();
    if is_terminal_read_failure(&lower) {
        return None;
    }

    if matches!(layer, RpcFailureLayer::Transport) {
        if [
            "connection closed before message completed",
            "incomplete message",
            "unexpected eof",
            "early eof",
            "unexpected end of file",
            "connection reset",
            "broken pipe",
            "connection aborted",
            "channel closed",
            "dispatch task is gone",
            "error reading a body from connection",
            "error writing a body to connection",
            "error shutting down connection",
            "user body write aborted",
            "connection error",
            "http2 error",
            "stream reset",
            "goaway",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
        {
            return Some(TransientRetryKind::ImmediateFirstEof);
        }

        if [
            "http error 429",
            "http error 502",
            "http error 503",
            "http error 504",
            "429 too many requests",
            "502 bad gateway",
            "503 service unavailable",
            "504 gateway timeout",
            "client error (connect)",
            "tcp connect error",
            "connect timeout",
            "error trying to connect",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
        {
            return Some(TransientRetryKind::BackedOff);
        }

        return None;
    }

    if is_json_rpc_rate_limit_detail(&lower) {
        return Some(TransientRetryKind::BackedOff);
    }

    None
}

fn is_json_rpc_rate_limit_detail(lower: &str) -> bool {
    [
        "rate-limit",
        "rate limit",
        "ratelimit",
        "too many requests",
        "error code 429",
        "code: 429",
        "http 429",
        "status 429",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

/// Canonicality failures, missing blocks and reverts take precedence over retry hints.
pub(crate) fn is_terminal_read_failure(lower: &str) -> bool {
    is_block_lookup_failure(lower) || lower.contains("revert")
}

fn is_block_lookup_failure(lower: &str) -> bool {
    is_canonicality_failure(lower)
        || ["unknown block", "header not found", "block not found"]
            .iter()
            .any(|marker| lower.contains(marker))
}

/// eRPC could not get enough upstreams to agree. The message lists upstream names, so words such as
/// `archive` in it say nothing about the state.
pub(crate) fn is_failed_consensus(lower: &str) -> bool {
    lower.contains("errconsensus")
        || lower.contains("not enough participants")
        || lower.contains("not enough agreement")
}

/// The node does not know the block. For a block whose header was already read, that means the node
/// lags behind or the block was reorged out. It says nothing about the block's state.
pub(crate) fn is_absent_block(lower: &str) -> bool {
    [
        "unknown block",
        "header not found",
        "block not found",
        "block not available",
        "does not have the requested block",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(crate) fn is_execution_revert(lower: &str) -> bool {
    // Nethermind reports a revert as "VM execution error." with the reason in the data.
    lower.contains("execution reverted") || lower.contains("vm execution error")
}

/// The node says that it does not hold the state of a block, in the wording of geth, reth, erigon,
/// Nethermind and the clients derived from them. Words such as `archive` or `pruned` alone also
/// occur in upstream names.
pub(crate) fn names_missing_state(lower: &str) -> bool {
    [
        "missing trie node",
        "state is not available",
        "state not available",
        "state unavailable",
        "no state available",
        "no state found for block",
        "due to pruning",
        "has been pruned",
        "history has been pruned",
        "pruned history unavailable",
        "no historical rpc is available",
        "requires an archive node",
        "requires archive node",
        "not an archive node",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
        || (lower.contains("state at block") && lower.contains("is pruned"))
        || (lower.contains("historical state") && lower.contains("is not available"))
}

/// The node names a limit for the gas or the time of one call. Rate budgets and timeouts of the
/// connection are not such limits: smaller batches would only mean more requests.
pub(crate) fn names_work_limit(lower: &str) -> bool {
    // geth's own time limit for one call.
    lower.contains("execution aborted")
        || names_limit(
            lower,
            &[
                "out of gas",
                // Nethermind.
                "outofgas",
                "gas required exceeds",
                "gas limit",
                "gas cap",
            ],
        )
}

/// As [`names_work_limit`] for the size of a request or reply, which the halves of a batch may meet.
pub(crate) fn names_size_limit(lower: &str) -> bool {
    names_limit(
        lower,
        &[
            "payload too large",
            "entity too large",
            "content too large",
            "body too large",
            "request too large",
            "response too large",
            "message too large",
            "max message size",
            "response size exceeded",
            "exceeds max response size",
            "http error 413",
        ],
    )
}

fn names_limit(lower: &str, markers: &[&str]) -> bool {
    !is_transport_failure(lower)
        && !lower.contains("revert")
        && markers.iter().any(|marker| lower.contains(marker))
}

/// The relay of the CLI lost its upstream. It has already repeated the request, so this is final.
pub(crate) fn is_relayed_failure(lower: &str) -> bool {
    lower.contains("upstream rpc transport error")
}

/// The message reports a connection, a deadline or a budget. It may also name a revert or missing
/// state, for example in a list of attempts, but then the last word was no answer.
pub(crate) fn is_transport_failure(lower: &str) -> bool {
    [
        "connection reset",
        "connection refused",
        "connection closed",
        "connection aborted",
        "connection error",
        "broken pipe",
        "unexpected eof",
        "read tcp",
        "write tcp",
        "dial tcp",
        "no such host",
        "tls handshake",
        "error sending request",
        "timeout",
        "timed out",
        "deadline exceeded",
        "context canceled",
        "rate limit",
        "rate-limit",
        "ratelimit",
        "too many requests",
        "http error 429",
        "http error 5",
        "bad gateway",
        "service unavailable",
        "temporarily unavailable",
        "internal server error",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(crate) fn is_canonicality_failure(lower: &str) -> bool {
    [
        "not canonical",
        "not currently canonical",
        "non-canonical",
        "reorg",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::{
        RpcFailureLayer, TransientRetryKind, classify_transient_transport_detail,
        is_idempotent_read_method,
    };

    #[test]
    fn idempotent_read_allowlist_permits_reads_and_forbids_mutating_or_unknown_methods() {
        for allowed in [
            "eth_call",
            "eth_getBlockByNumber",
            "eth_getBlockByHash",
            "eth_getCode",
            "eth_getBalance",
            "eth_getStorageAt",
            "eth_getLogs",
            "eth_getTransactionCount",
            "eth_getTransactionReceipt",
            "eth_maxPriorityFeePerGas",
            "eth_feeHistory",
        ] {
            assert!(
                is_idempotent_read_method(allowed),
                "expected read method `{allowed}` to be allowlisted"
            );
        }

        for forbidden in [
            "eth_sendRawTransaction",
            "eth_sendTransaction",
            "eth_sendBundle",
            "eth_cancelBundle",
            "mev_sendBundle",
            "eth_sendPrivateTransaction",
            "eth_cancelPrivateTransaction",
            "eth_newFilter",
            "eth_uninstallFilter",
            "debug_traceTransaction",
            "personal_sign",
            "",
            "custom_mutatingMethod",
        ] {
            assert!(
                !is_idempotent_read_method(forbidden),
                "mutating/unknown method `{forbidden}` MUST NOT be retryable"
            );
        }
    }

    #[test]
    fn transient_classifier_separates_transport_drops_http_5xx_429_and_fail_closed_errors() {
        // Stale keep-alive EOF / TCP reset -> immediate 1st retry.
        for eof_msg in [
            "error sending request for url (http://127.0.0.1:4000): client error (SendRequest): connection closed before message completed",
            "request or response body error: Connection reset by peer (os error 104)",
            "error sending request: broken pipe",
            "client error (SendRequest): channel closed",
            "client error (SendRequest): dispatch task is gone",
            "unexpected EOF while reading body",
        ] {
            assert_eq!(
                classify_transient_transport_detail(RpcFailureLayer::Transport, eof_msg),
                Some(TransientRetryKind::ImmediateFirstEof),
                "expected immediate EOF retry for: {eof_msg}"
            );
        }

        // Transient HTTP 429/502/503/504 and connect-phase failures -> backed-off retry.
        for transient_msg in [
            "HTTP error 429 with body: Too Many Requests",
            "HTTP error 502 with body: 502 Bad Gateway",
            "HTTP error 503 with empty body",
            "HTTP error 504 with body: Gateway Timeout",
            "error sending request: client error (Connect): tcp connect error: timed out",
        ] {
            assert_eq!(
                classify_transient_transport_detail(RpcFailureLayer::Transport, transient_msg),
                Some(TransientRetryKind::BackedOff),
                "expected backed-off retry for: {transient_msg}"
            );
        }

        // Non-retryable transport errors (redirects, 400/404/413/500, explicit request timeout).
        for non_retry_transport in [
            "HTTP error 302 with empty body",
            "HTTP error 400 with body: bad request",
            "HTTP error 404 with empty body",
            "HTTP error 413 with body: payload too large",
            "HTTP error 500 with body: internal server error",
            "error sending request for url (http://127.0.0.1:4000): operation timed out",
        ] {
            assert_eq!(
                classify_transient_transport_detail(
                    RpcFailureLayer::Transport,
                    non_retry_transport
                ),
                None,
                "must NOT retry transport error: {non_retry_transport}"
            );
        }

        // Protocol-layer rate-limits retry; reverts, canonicality, header-lag, and spoofed
        // transport strings inside JSON-RPC errors MUST NOT retry!
        assert_eq!(
            classify_transient_transport_detail(
                RpcFailureLayer::Protocol,
                "server returned an error response: error code -32005: rate-limit exceeded",
            ),
            Some(TransientRetryKind::BackedOff)
        );
        assert_eq!(
            classify_transient_transport_detail(
                RpcFailureLayer::Protocol,
                "server returned an error response: error code 429: Too Many Requests",
            ),
            Some(TransientRetryKind::BackedOff)
        );

        for non_retry_protocol in [
            "server returned an error response: error code 3: execution reverted: HTTP error 502",
            "server returned an error response: error code -32000: connection reset by peer",
            "server returned an error response: error code -32000: block is not canonical",
            "server returned an error response: error code -32000: header not found",
            "server returned an error response: error code -32000: upstream unavailable",
            "server returned an error response: error code -32005: Log response size exceeded",
            "server returned an error response: error code -32602: invalid address 0x429",
        ] {
            assert_eq!(
                classify_transient_transport_detail(RpcFailureLayer::Protocol, non_retry_protocol),
                None,
                "must NOT retry protocol error: {non_retry_protocol}"
            );
        }
    }
}

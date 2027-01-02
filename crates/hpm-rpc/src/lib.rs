#![doc = include_str!("../README.md")]

//! Strictly RPC-only Alloy provider wrapper ([`ErpcClient`]) targeting local `erpc` gateways,
//! with EIP-1898 block-hash pinning, `Multicall3` call batching, adaptive chunked `eth_getLogs`,
//! and archive-tier historical state reads (`SPEC-08`).
//!
//! Zero first-party `dyn`, zero `ethers`, zero non-RPC data APIs, and redacted `Debug` output.

pub mod client;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps fee internals private and satisfies unreachable_pub"
)]
mod evidence;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps fee internals private and satisfies unreachable_pub"
)]
mod fees;
pub mod guard;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps log routing private and satisfies unreachable_pub"
)]
mod log_route;
pub mod logs;
pub mod multicall;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps waiting for rate limits private and satisfies unreachable_pub"
)]
mod pace;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps fee internals private and satisfies unreachable_pub"
)]
mod pruning;
pub mod retry;
#[expect(
    clippy::redundant_pub_crate,
    reason = "explicit crate visibility keeps fee internals private and satisfies unreachable_pub"
)]
mod transport;
pub mod types;

pub use client::{
    DEFAULT_CODE_BATCH_CONCURRENCY, ErpcClient, ErpcTelemetry, MAX_CODE_BATCH_CONCURRENCY,
    MAX_MULTICALL_CONCURRENCY,
};
pub use evidence::{KnownReplies, shortest_reply};
pub use guard::{
    DEFAULT_ERPC_BASE_URL, DEFAULT_ERPC_CONNECT_TIMEOUT, DEFAULT_ERPC_POOL_IDLE_TIMEOUT,
    DEFAULT_ERPC_REQUEST_TIMEOUT, DEFAULT_ERPC_TCP_KEEPALIVE, ErpcConfig, ErpcEndpointPolicy,
    PathValidationMode, build_strict_erpc_http_client, build_strict_erpc_http_client_with_timeouts,
    redact_url_for_debug, validate_erpc_url,
};
pub use logs::{
    AdaptiveRangeCursor, DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS,
    DEFAULT_MAX_ADAPTIVE_LOG_CHUNK_BLOCKS, DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS, LogScanRequest,
    is_log_limit_error, is_log_rate_limit_error,
};
pub use multicall::{
    ARB_SYS_ADDRESS, MAX_MULTICALL_BATCH_SIZE, MAX_MULTICALL_CALLDATA_BYTES, MULTICALL3_ADDRESS,
    MulticallFailurePolicy, MulticallRequest, MulticallResult, decode_aggregate3_output,
    encode_aggregate3_call, estimated_aggregate3_calldata_bytes, partition_multicall_batches,
};
pub use pruning::PruningMark;
pub use retry::DEFAULT_READ_RETRY_WINDOW;
pub use transport::{excerpt, hide_credentials};
pub use types::{
    CanonicalReceipt, PinnedCallOutcome, PinnedGasQuote, PrefetchedStateBatch, RollupDaModel,
    RpcError, SnapshotHeader,
};

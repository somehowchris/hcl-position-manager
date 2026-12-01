#![doc = include_str!("../README.md")]

//! Strictly RPC-only Alloy provider wrapper ([`ErpcClient`]) targeting local `erpc` gateways,
//! with EIP-1898 block-hash pinning, `Multicall3` call batching, adaptive chunked `eth_getLogs`,
//! and archive-tier historical state reads (`SPEC-08`).
//!
//! Zero first-party `dyn`, zero `ethers`, zero non-RPC data APIs, and redacted `Debug` output.

pub mod client;
pub mod guard;
pub mod logs;
pub mod multicall;
pub mod types;

pub use client::ErpcClient;
pub use guard::{
    DEFAULT_ERPC_BASE_URL, DEFAULT_ERPC_CONNECT_TIMEOUT, DEFAULT_ERPC_REQUEST_TIMEOUT, ErpcConfig,
    ErpcEndpointPolicy, PathValidationMode, build_strict_erpc_http_client,
    build_strict_erpc_http_client_with_timeouts, redact_url_for_debug, validate_erpc_url,
};
pub use logs::{
    AdaptiveRangeCursor, DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS, DEFAULT_PUBLIC_LOG_CHUNK_BLOCKS,
    LogScanRequest, is_log_limit_error,
};
pub use multicall::{
    ARB_SYS_ADDRESS, MAX_MULTICALL_BATCH_SIZE, MAX_MULTICALL_CALLDATA_BYTES, MULTICALL3_ADDRESS,
    MulticallFailurePolicy, MulticallRequest, MulticallResult, decode_aggregate3_output,
    encode_aggregate3_call, partition_multicall_batches,
};
pub use types::{CanonicalReceipt, PinnedCallOutcome, RpcError, SnapshotHeader};

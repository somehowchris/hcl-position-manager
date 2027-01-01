//! Strictly RPC-only [`ErpcClient`] wrapping `alloy-rpc-client`.
//!
//! Provides EIP-1898 block-hash pinning, `scc` async-safe coalescing & code caching, `Multicall3`
//! batching, adaptive `eth_getLogs`, and archive-tier historical reads.

mod canonical;

use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::{fmt, future::Future};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use alloy_eips::eip2930::AccessList;
use alloy_eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy_json_rpc::{RequestPacket, RpcRecv, RpcSend};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U64, U256};
use alloy_rpc_client::{RpcClient, Waiter};
use alloy_rpc_types_eth::{
    Block, FeeHistory, Filter, FilterBlockOption, Header, Log, TransactionInput,
    TransactionReceipt, TransactionRequest,
};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use futures_util::future::abortable;
use futures_util::stream::{self, FuturesUnordered, StreamExt};
use hpm_domain::Chain;
use serde::Deserialize;
use tokio::runtime::{Handle as TokioHandle, Id as TokioRuntimeId};
use tokio::sync::{Notify, OnceCell, Semaphore, watch};
use tower::ServiceExt;
use url::Url;

mod code_batch;

use self::code_batch::{CodeBatchReplies, is_terminal_code_failure};
use crate::fees::{self, GAS_PRICE_ORACLE, getL1FeeCall};
use crate::guard::{
    CacheReadMode, ErpcConfig, build_strict_erpc_http_client_skip_cache_read,
    build_strict_erpc_http_client_with_timeouts,
};
use crate::logs::{
    AdaptiveRangeCursor, BatchSupport, BlockWindow, DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS,
    LogScanRequest, LogScanScheduler, LogWorkUnit, UnitErrorFlag, is_block_range_hard_cap_error,
    is_log_limit_error, is_log_rate_limit_error, is_log_transient_timeout_error,
};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallRequest, MulticallResult, block_context_calls,
    decode_aggregate3_output_bytes, encode_with_suffix, partition_with_suffix,
    verify_block_context,
};
use crate::types::{
    CanonicalReceipt, PinnedCallOutcome, PinnedGasQuote, PrefetchedStateBatch, RollupDaModel,
    RpcError, RpcFailureLayer, SnapshotHeader, TransientRetryKind,
    classify_transient_transport_detail, format_error_chain, is_idempotent_read_method,
};

mod ordered_headers;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdvisoryAccessListResponse {
    #[serde(default)]
    access_list: AccessList,
}

#[derive(Debug, Deserialize)]
struct BlockWithTransactions {
    #[serde(flatten)]
    header: Header,
    transactions: Vec<TransactionIdentity>,
}

#[derive(Debug, Deserialize)]
struct TransactionIdentity {
    hash: B256,
    from: Address,
    nonce: Option<U64>,
    #[serde(rename = "type", default)]
    kind: U64,
}

/// Cache key for block-hash-pinned `eth_getCode` responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CodeCacheKey {
    chain: Chain,
    block_hash: B256,
    address: Address,
}

/// Request coalescing key for concurrent identical block-pinned `eth_call` queries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CoalesceReadKey {
    chain: Chain,
    block_hash: B256,
    target: Address,
    calldata: Bytes,
}

/// Only a decoded node response can establish a shared failure. Transport errors and
/// arbitrary diagnostics can also contain revert or reorg text.
fn is_definite_call_failure(response: &alloy_json_rpc::ErrorPayload) -> bool {
    let message = response.message.as_ref();
    match response.code {
        3 => message == "execution reverted" || message.starts_with("execution reverted:"),
        -32000 => matches!(
            message,
            "block is not canonical" | "block is not currently canonical"
        ),
        _ => false,
    }
}

struct RequestFailure {
    error: RpcError,
    definite_call_failure: bool,
}

impl From<RpcError> for RequestFailure {
    fn from(error: RpcError) -> Self {
        Self {
            error,
            definite_call_failure: false,
        }
    }
}

/// Completed in-flight calls hold bytes or the original node diagnostic. Other errors
/// leave the cell uninitialized so the next waiter can try again.
type CallFlight = Arc<OnceCell<Result<Bytes, String>>>;

/// Default maximum concurrent `eth_getCode` misses issued by [`ErpcClient::get_codes_pinned_batch`].
pub const DEFAULT_CODE_BATCH_CONCURRENCY: usize = 24;

/// Maximum individual JSON-RPC calls packed into a single HTTP array batch request.
const MAX_JSON_RPC_BATCH_ITEMS: usize = 100;

/// Confirm that singleton header reads are recovering before widening a failed batch.
const RECEIPT_RETRY_PROBES: usize = 2;

/// Bulk reads leave room for another batch's first probes.
const RECEIPT_BULK_LIMIT: usize = DEFAULT_CODE_BATCH_CONCURRENCY - RECEIPT_RETRY_PROBES;

/// Headroom a probe leaves for batches that have admitted both probes and can widen.
const RECEIPT_BULK_RESERVE: u8 = 2;

/// Upper bound on concurrent `eth_getCode` misses issued by [`ErpcClient::get_codes_pinned_batch`].
pub const MAX_CODE_BATCH_CONCURRENCY: usize = 32;

/// Maximum `eth_getCode` calls packed into a single JSON-RPC array batch HTTP request.
const MAX_CODE_JSON_RPC_BATCH_SIZE: usize = 100;

/// Maximum `eth_getBlockByNumber` calls packed into a single JSON-RPC array batch HTTP request.
const MAX_HEADER_JSON_RPC_BATCH_SIZE: usize = 100;

/// Bounded concurrent JSON-RPC array batch HTTP requests issued by
/// [`ErpcClient::fetch_snapshot_headers_batch`].
const DEFAULT_HEADER_BATCH_CONCURRENCY: usize = 8;

/// Maximum transient transport / HTTP 429 / 5xx retries for strictly idempotent read-only RPCs.
const MAX_TRANSIENT_READ_RETRIES: u32 = 3;

/// Hard ceiling (milliseconds) on per-attempt deterministic backoff during transient read retries.
const MAX_TRANSIENT_BACKOFF_MS: u64 = 500;

/// Default bounded concurrency for partitioned `Multicall3` sub-batches when the caller uses the
/// standard [`ErpcClient::multicall3_pinned`] / [`ErpcClient::multicall3_pinned_checked`] APIs.
const DEFAULT_MULTICALL_CONCURRENCY: usize = 8;

/// Upper bound on concurrent `Multicall3` sub-batches issued by
/// [`ErpcClient::multicall3_pinned_concurrent`] and
/// [`ErpcClient::multicall3_pinned_checked_concurrent`].
pub const MAX_MULTICALL_CONCURRENCY: usize = 16;

/// Maximum JSON-RPC sub-calls packed into one chunked state-prefetch array batch.
const PREFETCH_JSON_RPC_BATCH_MAX_CALLS: usize = 256;

/// One full rejected state array fits in a single wave of smaller requests.
const PREFETCH_REDUCED_WIDTH: usize =
    PREFETCH_JSON_RPC_BATCH_MAX_CALLS / PREFETCH_MAX_CONCURRENT_BATCHES;

/// Maximum JSON-RPC sub-calls packed into one advisory `eth_createAccessList` array batch.
const ACCESS_LIST_BATCH_MAX_CALLS: usize = 64;

/// Maximum concurrent in-flight JSON-RPC array batches issued by prefetch helpers.
const PREFETCH_MAX_CONCURRENT_BATCHES: usize = 8;

/// Bounded concurrency used when JSON-RPC array batching is unavailable and prefetch falls back
/// to individual pinned RPC calls.
const PREFETCH_SINGLE_FALLBACK_CONCURRENCY: usize = 24;

/// Maximum `eth_getBlockByNumber` sub-calls packed into one speculative header-batch request.
const BLOCK_HEADER_BATCH_MAX_CALLS: usize = 256;

/// Bounded concurrent disjoint block-range work units scanned by [`ErpcClient::get_logs_adaptive`]
/// once the scan span exceeds the single-window short-range threshold.
const LOG_SCAN_WINDOW_CONCURRENCY: usize = 16;

/// Bounded maximum number of disjoint `eth_getLogs` windows packed into a single JSON-RPC array
/// batch HTTP POST (automatically falls back to single requests on unsupported upstreams).
const LOG_SCAN_MAX_BATCH_SIZE: usize = 16;

/// Descending full-block chunk width fetched concurrently by `find_tx_by_nonce_linear`.
const LINEAR_BATCH_WIDTH: usize = 16;

/// Minimum block span required before `binary_search_nonce_block` switches from 2-way binary
/// search to 16-ary concurrent `eth_getTransactionCount` probing (`<= 2_048` preserves `<= 13`
/// probe counts on small windows).
const NONCE_CONCURRENT_SEARCH_MIN_SPAN: u64 = 2_048;

/// Number of concurrent interior `eth_getTransactionCount` probes per wave (16-ary search).
const NONCE_CONCURRENT_PROBE_COUNT: usize = 15;

/// Span threshold above which `resolve_block_by_timestamp` widens concurrent `Midpoint` probing
/// from 3 interior points (4-way split) to 7 interior points (8-way split).
const TIMESTAMP_WIDE_SPAN_THRESHOLD: u64 = 100_000;

/// Concurrent interior probes used by `resolve_block_by_timestamp` in `Midpoint` mode when
/// `old_span > TIMESTAMP_WIDE_SPAN_THRESHOLD`.
const TIMESTAMP_WIDE_MIDPOINT_PROBES: usize = 7;

/// Concurrent interior probes used by `resolve_block_by_timestamp` in `Midpoint` mode when
/// `4 <= old_span <= TIMESTAMP_WIDE_SPAN_THRESHOLD`.
const TIMESTAMP_NARROW_MIDPOINT_PROBES: usize = 3;

/// Client-wide in-flight RPC concurrency ceiling shared across discovery, hydration, and
/// simulation so overlapping callers cannot multiply upstream pressure.
const DEFAULT_MAX_IN_FLIGHT_RPCS: usize = 64;

/// Dedicated client-wide concurrency cap for `eth_getLogs` scans so parallel venue discovery and
/// wide-range windowing cannot burst past upstream `method:eth_getLogs` rate limits while leaving
/// `eth_call` / `Multicall3` free to use the remaining `rpc_semaphore` capacity.
const DEFAULT_MAX_IN_FLIGHT_LOG_SCANS: usize = 24;

const CHAIN_SLOT_COUNT: usize = 4;

#[inline]
const fn chain_slot(chain: Chain) -> usize {
    match chain {
        Chain::EthereumMainnet => 0,
        Chain::Base => 1,
        Chain::Optimism => 2,
        Chain::ArbitrumOne => 3,
    }
}

/// Maximum cached bytecode entries retained per [`ErpcClient`] to bound memory in long-running
/// daemon processes.
const MAX_CODE_CACHE_ENTRIES: usize = 16_384;

/// Lock-free telemetry counters observed on an [`ErpcClient`] instance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErpcTelemetry {
    /// Total `Multicall3.aggregate3` RPC chunk calls executed (including halved retries).
    pub multicall_chunks_executed: u64,
    /// Total times a `Multicall3.aggregate3` slice was halved after an upstream gas/payload limit.
    pub multicall_chunk_splits: u64,
    /// Total individual sub-calls completed across all `Multicall3` batches.
    pub multicall_calls_executed: u64,
    /// Total `eth_getCode` reads satisfied from `code_cache` without an upstream RPC call.
    pub code_cache_hits: u64,
    /// Total upstream `eth_getCode` RPC calls issued (cache misses and uncached reads).
    pub code_cache_misses: u64,
    /// Total [`ErpcClient::verify_header_canonical`] RPC checks performed.
    pub canonical_checks: u64,
}

#[derive(Default)]
struct ClientTelemetryCounters {
    multicall_chunks_executed: AtomicU64,
    multicall_chunk_splits: AtomicU64,
    multicall_calls_executed: AtomicU64,
    code_cache_hits: AtomicU64,
    code_cache_misses: AtomicU64,
    canonical_checks: AtomicU64,
}

impl ClientTelemetryCounters {
    fn snapshot(&self) -> ErpcTelemetry {
        ErpcTelemetry {
            multicall_chunks_executed: self.multicall_chunks_executed.load(Ordering::Relaxed),
            multicall_chunk_splits: self.multicall_chunk_splits.load(Ordering::Relaxed),
            multicall_calls_executed: self.multicall_calls_executed.load(Ordering::Relaxed),
            code_cache_hits: self.code_cache_hits.load(Ordering::Relaxed),
            code_cache_misses: self.code_cache_misses.load(Ordering::Relaxed),
            canonical_checks: self.canonical_checks.load(Ordering::Relaxed),
        }
    }

    fn inc_multicall_chunks(&self) {
        self.multicall_chunks_executed
            .fetch_add(1, Ordering::Relaxed);
    }

    fn inc_multicall_splits(&self) {
        self.multicall_chunk_splits.fetch_add(1, Ordering::Relaxed);
    }

    fn add_multicall_calls(&self, count: usize) {
        let delta = u64::try_from(count).unwrap_or(u64::MAX);
        self.multicall_calls_executed
            .fetch_add(delta, Ordering::Relaxed);
    }

    fn inc_code_cache_hits(&self) {
        self.code_cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    fn inc_code_cache_misses(&self) {
        self.code_cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    fn inc_canonical_checks(&self) {
        self.canonical_checks.fetch_add(1, Ordering::Relaxed);
    }
}

/// Drop guard removing an in-flight `read_coalescer` singleflight entry if the leader future is
/// cancelled before normal async cleanup runs, comparing `Arc::ptr_eq` to prevent ABA deletion of
/// a newer leader's cell.
struct CoalesceCleanupGuard<'a> {
    map: &'a scc::HashMap<CoalesceReadKey, CallFlight>,
    key: Option<&'a CoalesceReadKey>,
    cell: CallFlight,
}

impl Drop for CoalesceCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self.map.remove_if_sync(key, |v| Arc::ptr_eq(v, &self.cell));
        }
    }
}

/// Singleflight coordination state for in-flight `eth_getCode` fetches (both single and
/// JSON-RPC batched).
enum CodeFlightState {
    Pending,
    Ready(Bytes),
    Failed,
}

/// Drop guard removing an in-flight `code_coalescer` singleflight entry and waking any waiting
/// followers if the leader future fails or is cancelled, comparing `Arc::ptr_eq` to prevent ABA
/// deletion of a newer leader's channel.
struct CodeCoalesceCleanupGuard {
    map: Arc<scc::HashMap<CodeCacheKey, Arc<watch::Sender<CodeFlightState>>>>,
    key: Option<CodeCacheKey>,
    tx: Arc<watch::Sender<CodeFlightState>>,
}

impl CodeCoalesceCleanupGuard {
    async fn finish(mut self, state: CodeFlightState) {
        // Keep Drop armed across the await. A cancelled removal must not strand the
        // channel in the map, and a woken follower must be able to claim a new flight.
        if let Some(key) = self.key {
            let _ = self
                .map
                .remove_if_async(&key, |v| Arc::ptr_eq(v, &self.tx))
                .await;
            self.key = None;
        }
        let _ = self.tx.send_replace(state);
    }
}

impl Drop for CodeCoalesceCleanupGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self.map.remove_if_sync(&key, |v| Arc::ptr_eq(v, &self.tx));
            let _ = self.tx.send_replace(CodeFlightState::Failed);
        }
    }
}

enum CodeFlightClaim {
    Cached(Bytes),
    Leader(CodeCoalesceCleanupGuard),
    Follower(watch::Receiver<CodeFlightState>),
}

enum CodeRead {
    Ready(Bytes),
    Fetch(Option<CodeCoalesceCleanupGuard>),
}

#[derive(Clone, Copy)]
enum PermitTier {
    Standard,
    LogScan,
    /// An uncached single read, carrying the number of attempts already spent in arrays.
    LiveBatchRecovery(u32),
}

/// Cache value for block-hash-pinned `eth_getCode` responses with lock-free LRU sequence tracking.
struct CodeCacheEntry {
    last_access_seq: AtomicU64,
    code: Bytes,
}

/// Cancel-safe guard resetting an `AtomicBool` latch to `false` on drop.
struct AtomicFlagGuard<'a>(&'a AtomicBool);

impl Drop for AtomicFlagGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

const MAX_FOREIGN_RUNTIME_CLIENTS: usize = 16;

mod probes;
pub use probes::HeaderProbes;

enum ResolvedRpcClient<'a> {
    Primary(&'a RpcClient),
    Foreign(Arc<RpcClient>),
}

impl Deref for ResolvedRpcClient<'_> {
    type Target = RpcClient;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Primary(client) => client,
            Self::Foreign(client) => client,
        }
    }
}

fn make_rpc_client(
    url: &Url,
    connect_timeout: Duration,
    request_timeout: Duration,
    cache_mode: CacheReadMode,
) -> Result<RpcClient, RpcError> {
    let http_client = match cache_mode {
        CacheReadMode::SkipCacheRead => {
            build_strict_erpc_http_client_skip_cache_read(connect_timeout, request_timeout)?
        }
        CacheReadMode::AllowCache => {
            build_strict_erpc_http_client_with_timeouts(connect_timeout, request_timeout)?
        }
    };
    Ok(RpcClient::new_http_with_client(http_client, url.clone()))
}

/// Backpressure for one sequence of pinned batches after a successful
/// support probe.
///
/// A fresh window starts at normal concurrency. After throttling, new
/// requests join the first backoff and at most four arrays resume at a time.
/// Two histories resuming after repeated backoffs also narrow overlapping
/// peers on the same client and chain. Those peers can keep reading during
/// the initial backoff and never share the delay or refusal.
#[derive(Debug)]
pub struct PinnedBatchWindow {
    initial_reports: OnceLock<u64>,
    answered: AtomicBool,
    repeated: AtomicBool,
    reported: AtomicBool,
    reduced: OnceLock<tokio::time::Instant>,
    recovery: Semaphore,
    stopped: Notify,
}

impl Default for PinnedBatchWindow {
    fn default() -> Self {
        Self {
            initial_reports: OnceLock::new(),
            answered: AtomicBool::new(false),
            repeated: AtomicBool::new(false),
            reported: AtomicBool::new(false),
            reduced: OnceLock::new(),
            recovery: Semaphore::new(4),
            stopped: Notify::new(),
        }
    }
}

impl PinnedBatchWindow {
    const RECOVERY_WIDTH: usize = 16;

    async fn acquire<'a>(
        &'a self,
        reports: &AtomicU64,
        slots: &'a Semaphore,
        attempt: u32,
    ) -> Option<(
        tokio::sync::SemaphorePermit<'a>,
        Option<tokio::sync::SemaphorePermit<'a>>,
    )> {
        let initial = *self
            .initial_reports
            .get_or_init(|| reports.load(Ordering::Relaxed));
        if let Some(&deadline) = self.reduced.get()
            && deadline > tokio::time::Instant::now()
        {
            tokio::time::sleep_until(deadline).await;
        }
        // Report pressure once, when this history resumes. Other histories
        // can still use idle slots while their peers are backing off.
        let repeated = self.repeated.load(Ordering::Relaxed);
        if repeated && !self.reported.swap(true, Ordering::Relaxed) {
            reports.fetch_add(1, Ordering::Relaxed);
        }
        let shared = reports.load(Ordering::Relaxed).wrapping_sub(initial) >= 2;
        let local = if shared || self.reduced.get().is_some() {
            Some(self.recovery.acquire().await.ok()?)
        } else {
            None
        };
        // Wait for room in a 16-array wave before resuming. FIFO keeps
        // later arrivals behind this read. Retain only the slot we use.
        let slot = if (repeated && attempt > 0) || shared {
            let needed =
                u32::try_from(DEFAULT_MAX_IN_FLIGHT_RPCS - Self::RECOVERY_WIDTH + 1).ok()?;
            // A waiting retry can reserve every free slot. If a sibling
            // confirms rejection, give that capacity back to healthy peers
            // without waiting for unrelated in-flight arrays to finish.
            let stopped = self.stopped.notified();
            if self.recovery.is_closed() {
                return None;
            }
            tokio::select! {
                biased;
                () = stopped => return None,
                permits = slots.acquire_many(needed) => permits.ok()?.split(1)?,
            }
        } else {
            slots.acquire().await.ok()?
        };
        (!self.recovery.is_closed()).then_some((slot, local))
    }

    async fn back_off_unanswered(&self, delay: Duration, slots: &Semaphore, finished: &Notify) {
        // Once this history has made progress, a late failure should not
        // wait on unrelated, slower histories. Sample before sleeping.
        let early = !self.answered.load(Ordering::Relaxed);
        self.reduce(delay);
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(MAX_TRANSIENT_BACKOFF_MS);
        tokio::time::sleep(delay).await;
        // An immediate refusal can beat every reply from a slow wave.
        // Wait for room before spending the only retry, without reserving
        // permits ahead of healthy peers. Repeated refusals already use
        // the FIFO recovery gate. Bound the wait even if peers stall.
        loop {
            let progress = finished.notified();
            let stopped = self.stopped.notified();
            if !early
                || self.repeated.load(Ordering::Relaxed)
                || self.recovery.is_closed()
                || slots.available_permits() > DEFAULT_MAX_IN_FLIGHT_RPCS - Self::RECOVERY_WIDTH
            {
                return;
            }
            tokio::select! {
                biased;
                () = stopped => return,
                () = tokio::time::sleep_until(deadline) => return,
                () = progress => {},
            }
        }
    }

    fn close(&self) {
        self.recovery.close();
        self.stopped.notify_waiters();
    }

    fn reduce(&self, delay: Duration) {
        let deadline = tokio::time::Instant::now() + delay;
        if self.reduced.set(deadline).is_err() {
            self.repeated.store(true, Ordering::Relaxed);
        }
    }
}

enum BatchRefusal {
    Retryable,
    Rejected,
}

/// Strictly RPC-only Alloy JSON-RPC client pinned to local `erpc` gateways (`SPEC-08 §3`).
///
/// Uses lock-free / async-safe `scc::HashMap` (zero `dashmap`, zero `std::sync::Mutex`, zero
/// `dyn` trait objects) and redacts all endpoint credentials in `Debug` output.
pub struct ErpcClient {
    config: ErpcConfig,
    clients: BTreeMap<Chain, RpcClient>,
    uncached_clients: BTreeMap<Chain, RpcClient>,
    primary_runtime_id: OnceLock<TokioRuntimeId>,
    foreign_runtime_clients: scc::HashMap<(TokioRuntimeId, Chain, CacheReadMode), Arc<RpcClient>>,
    code_cache: scc::HashMap<CodeCacheKey, CodeCacheEntry>,
    code_cache_seq: AtomicU64,
    code_cache_evicting: AtomicBool,
    max_code_cache_entries: usize,
    code_coalescer: Arc<scc::HashMap<CodeCacheKey, Arc<watch::Sender<CodeFlightState>>>>,
    read_coalescer: scc::HashMap<CoalesceReadKey, CallFlight>,
    rpc_semaphore: Arc<Semaphore>,
    log_scan_semaphore: Arc<Semaphore>,
    receipt_retry_semaphore: Semaphore,
    receipt_probe_semaphore: Semaphore,
    receipt_wide_batches: AtomicUsize,
    receipt_bulk_idle: Notify,
    receipt_bulk_semaphore: Semaphore,
    pinned_slots: [(Semaphore, Notify); CHAIN_SLOT_COUNT],
    pinned_pressure: [AtomicU64; CHAIN_SLOT_COUNT],
    batch_supported: [AtomicBool; CHAIN_SLOT_COUNT],
    access_list_supported: [AtomicBool; CHAIN_SLOT_COUNT],
    retry_jitter_seq: AtomicU64,
    telemetry: ClientTelemetryCounters,
}

impl fmt::Debug for ErpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErpcClient")
            .field("config", &self.config)
            .field("cached_code_entries", &self.code_cache.len())
            .field("telemetry", &self.telemetry.snapshot())
            .finish_non_exhaustive()
    }
}

impl ErpcClient {
    /// Constructs a validated [`ErpcClient`] targeting ONLY endpoints validated by `config`,
    /// backed by a hardened HTTP transport with redirects disabled (`Policy::none()`) and
    /// implicit system proxies disabled (`.no_proxy()`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::DisallowedEndpoint`] if `config` contains no valid endpoints, or
    /// [`RpcError::TransportBuild`] if constructing the hardened HTTP transport fails.
    pub fn new(config: ErpcConfig) -> Result<Self, RpcError> {
        if config.endpoints().is_empty() {
            return Err(RpcError::DisallowedEndpoint {
                endpoint: "<empty>".to_owned(),
                reason: "at least one chain endpoint must be configured".to_owned(),
            });
        }
        let mut clients = BTreeMap::new();
        let mut uncached_clients = BTreeMap::new();
        for (&chain, url) in config.endpoints() {
            let client = make_rpc_client(
                url,
                config.connect_timeout(),
                config.request_timeout(),
                CacheReadMode::AllowCache,
            )?;
            let uncached_client = make_rpc_client(
                url,
                config.connect_timeout(),
                config.request_timeout(),
                CacheReadMode::SkipCacheRead,
            )?;
            clients.insert(chain, client);
            uncached_clients.insert(chain, uncached_client);
        }
        let primary_runtime_id = OnceLock::new();
        if let Ok(handle) = TokioHandle::try_current() {
            let _ = primary_runtime_id.set(handle.id());
        }
        Ok(Self {
            config,
            clients,
            uncached_clients,
            primary_runtime_id,
            foreign_runtime_clients: scc::HashMap::new(),
            code_cache: scc::HashMap::new(),
            code_cache_seq: AtomicU64::new(1),
            code_cache_evicting: AtomicBool::new(false),
            max_code_cache_entries: MAX_CODE_CACHE_ENTRIES,
            code_coalescer: Arc::new(scc::HashMap::new()),
            read_coalescer: scc::HashMap::new(),
            rpc_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_IN_FLIGHT_RPCS)),
            log_scan_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_IN_FLIGHT_LOG_SCANS)),
            receipt_retry_semaphore: Semaphore::new(DEFAULT_CODE_BATCH_CONCURRENCY),
            receipt_probe_semaphore: Semaphore::new(DEFAULT_CODE_BATCH_CONCURRENCY),
            receipt_wide_batches: AtomicUsize::new(0),
            receipt_bulk_idle: Notify::new(),
            receipt_bulk_semaphore: Semaphore::new(RECEIPT_BULK_LIMIT),
            pinned_slots: std::array::from_fn(|_| {
                (Semaphore::new(DEFAULT_MAX_IN_FLIGHT_RPCS), Notify::new())
            }),
            pinned_pressure: [const { AtomicU64::new(0) }; CHAIN_SLOT_COUNT],
            batch_supported: [const { AtomicBool::new(true) }; CHAIN_SLOT_COUNT],
            access_list_supported: [const { AtomicBool::new(true) }; CHAIN_SLOT_COUNT],
            retry_jitter_seq: AtomicU64::new(0),
            telemetry: ClientTelemetryCounters::default(),
        })
    }

    /// Returns `true` while JSON-RPC array batching is enabled for `chain` (auto-disables cleanly
    /// if the upstream endpoint rejects array batches).
    #[must_use]
    pub fn is_json_rpc_batch_supported(&self, chain: Chain) -> bool {
        self.batch_supported
            .get(chain_slot(chain))
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn disable_json_rpc_batch(&self, chain: Chain) {
        if let Some(flag) = self.batch_supported.get(chain_slot(chain)) {
            flag.store(false, Ordering::Release);
        }
    }

    /// Returns `true` while advisory `eth_createAccessList` prefetch hints are enabled for `chain`
    /// (auto-disables cleanly if the upstream explicitly reports the method unsupported).
    #[must_use]
    pub fn is_access_list_supported(&self, chain: Chain) -> bool {
        self.access_list_supported
            .get(chain_slot(chain))
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    fn disable_access_list(&self, chain: Chain) {
        if let Some(flag) = self.access_list_supported.get(chain_slot(chain)) {
            flag.store(false, Ordering::Release);
        }
    }

    /// Borrows the validated [`ErpcConfig`].
    #[must_use]
    pub const fn config(&self) -> &ErpcConfig {
        &self.config
    }

    /// Returns a point-in-time snapshot of lock-free batching, caching, and canonicality counters.
    #[must_use]
    pub fn telemetry(&self) -> ErpcTelemetry {
        self.telemetry.snapshot()
    }

    fn resolve_client_for(
        &self,
        chain: Chain,
        cache_mode: CacheReadMode,
    ) -> Result<ResolvedRpcClient<'_>, RpcError> {
        let primary_map = match cache_mode {
            CacheReadMode::SkipCacheRead => &self.uncached_clients,
            CacheReadMode::AllowCache => &self.clients,
        };
        let primary = primary_map
            .get(&chain)
            .ok_or(RpcError::UnconfiguredChain(chain))?;
        let Ok(handle) = TokioHandle::try_current() else {
            return Ok(ResolvedRpcClient::Primary(primary));
        };
        let current_id = handle.id();
        let bound_id = *self.primary_runtime_id.get_or_init(|| current_id);
        if bound_id == current_id {
            return Ok(ResolvedRpcClient::Primary(primary));
        }

        // Cross-runtime call (e.g., an ErpcClient built on Runtime A invoked from a dedicated
        // OS-thread runtime such as ErpcDbBridge): isolate Hyper's HTTP pool to `current_id` so
        // connections driven by another runtime are never reused or leaked into Runtime A's pool.
        let key = (current_id, chain, cache_mode);
        if let Some(existing) = self
            .foreign_runtime_clients
            .read_sync(&key, |_, client| Arc::clone(client))
        {
            return Ok(ResolvedRpcClient::Foreign(existing));
        }
        let url = self
            .config
            .endpoints()
            .get(&chain)
            .ok_or(RpcError::UnconfiguredChain(chain))?;
        let built = Arc::new(make_rpc_client(
            url,
            self.config.connect_timeout(),
            self.config.request_timeout(),
            cache_mode,
        )?);
        if self.foreign_runtime_clients.len() >= MAX_FOREIGN_RUNTIME_CLIENTS {
            self.foreign_runtime_clients.clear_sync();
        }
        match self
            .foreign_runtime_clients
            .insert_sync(key, Arc::clone(&built))
        {
            Ok(()) => Ok(ResolvedRpcClient::Foreign(built)),
            Err(_) => Ok(ResolvedRpcClient::Foreign(
                self.foreign_runtime_clients
                    .read_sync(&key, |_, client| Arc::clone(client))
                    .unwrap_or(built),
            )),
        }
    }

    fn client_for(&self, chain: Chain) -> Result<ResolvedRpcClient<'_>, RpcError> {
        self.resolve_client_for(chain, CacheReadMode::AllowCache)
    }

    fn uncached_client_for(&self, chain: Chain) -> Result<ResolvedRpcClient<'_>, RpcError> {
        self.resolve_client_for(chain, CacheReadMode::SkipCacheRead)
    }

    fn transient_retry_delay(&self, kind: TransientRetryKind, retry_idx: u32) -> Duration {
        match kind {
            TransientRetryKind::ImmediateFirstEof if retry_idx == 0 => Duration::ZERO,
            TransientRetryKind::ImmediateFirstEof | TransientRetryKind::BackedOff => {
                let shift = if matches!(kind, TransientRetryKind::ImmediateFirstEof) {
                    retry_idx.saturating_sub(1).min(4)
                } else {
                    retry_idx.min(4)
                };
                let base_ms = 40_u64.saturating_mul(1_u64 << shift);
                let jitter_span = (base_ms / 2).max(1);
                let seq = self.retry_jitter_seq.fetch_add(1, Ordering::Relaxed);
                let jitter_ms = seq % jitter_span;
                Duration::from_millis(
                    base_ms
                        .saturating_add(jitter_ms)
                        .min(MAX_TRANSIENT_BACKOFF_MS),
                )
            }
        }
    }

    fn read_retry_delay(
        &self,
        chain: Chain,
        method: &'static str,
        attempt: u32,
        layer: RpcFailureLayer,
        detail: &str,
    ) -> Option<Duration> {
        if attempt >= MAX_TRANSIENT_READ_RETRIES {
            return None;
        }
        let kind = classify_transient_transport_detail(layer, detail)?;
        let delay = self.transient_retry_delay(kind, attempt);
        tracing::debug!(
            %chain,
            method,
            attempt = attempt + 1,
            delay_ms = delay.as_millis(),
            ?kind,
            reason = %detail,
            "retrying idempotent read-only RPC after transient transport fault"
        );
        Some(delay)
    }

    async fn request_with_client_and_permit<P: RpcSend, R: RpcRecv>(
        &self,
        client: &RpcClient,
        chain: Chain,
        method: &'static str,
        params: P,
        tier: PermitTier,
    ) -> Result<R, RequestFailure> {
        let allow_retry = is_idempotent_read_method(method);
        let mut attempt = match tier {
            PermitTier::LiveBatchRecovery(attempts) => attempts,
            PermitTier::Standard | PermitTier::LogScan => 0,
        };
        loop {
            let result =
                {
                    let log_permit = if matches!(tier, PermitTier::LogScan) {
                        Some(self.log_scan_semaphore.acquire().await.map_err(|err| {
                            RpcError::RpcCallFailed {
                                chain,
                                method,
                                detail: format!("log scan semaphore closed: {err}"),
                            }
                        })?)
                    } else {
                        None
                    };
                    let rpc_permit = self.rpc_semaphore.acquire().await.map_err(|e| {
                        RpcError::RpcCallFailed {
                            chain,
                            method,
                            detail: format!("rpc concurrency semaphore closed: {e}"),
                        }
                    })?;
                    let res = client.request::<_, R>(method, &params).await;
                    drop(rpc_permit);
                    drop(log_permit);
                    res
                };
            let retry_delay = match result {
                Ok(val) => return Ok(val),
                Err(error) => {
                    let detail = format_error_chain(&error);
                    if allow_retry
                        && let Some(delay) = self.read_retry_delay(
                            chain,
                            method,
                            attempt,
                            RpcFailureLayer::from_alloy_error(&error),
                            &detail,
                        )
                    {
                        delay
                    } else {
                        return Err(RequestFailure {
                            error: RpcError::RpcCallFailed {
                                chain,
                                method,
                                detail,
                            },
                            definite_call_failure: method == "eth_call"
                                && error.as_error_resp().is_some_and(is_definite_call_failure),
                        });
                    }
                }
            };
            if !retry_delay.is_zero() {
                tokio::time::sleep(retry_delay).await;
            }
            attempt = attempt.saturating_add(1);
        }
    }

    async fn request_with_permit<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
        tier: PermitTier,
    ) -> Result<R, RpcError> {
        let client = match tier {
            PermitTier::LiveBatchRecovery(_) => self.uncached_client_for(chain)?,
            PermitTier::Standard | PermitTier::LogScan => self.client_for(chain)?,
        };
        self.request_with_client_and_permit(&client, chain, method, params, tier)
            .await
            .map_err(|failure| failure.error)
    }

    async fn request<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
    ) -> Result<R, RpcError> {
        self.request_with_permit(chain, method, params, PermitTier::Standard)
            .await
    }

    async fn request_uncached<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
    ) -> Result<R, RpcError> {
        let client = self.uncached_client_for(chain)?;
        self.request_with_client_and_permit(&client, chain, method, params, PermitTier::Standard)
            .await
            .map_err(|failure| failure.error)
    }

    /// Fetches and pins a [`SnapshotHeader`] via `eth_getBlockByNumber(block, false)`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::RpcCallFailed`], or
    /// [`RpcError::BlockNotFound`].
    pub async fn fetch_snapshot_header(
        &self,
        chain: Chain,
        block: BlockNumberOrTag,
    ) -> Result<SnapshotHeader, RpcError> {
        let maybe_block: Option<Block> = self
            .request(chain, "eth_getBlockByNumber", (block, false))
            .await?;
        let blk = maybe_block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: format!("{block:?}"),
        })?;
        Ok(snapshot_header(chain, &blk.header))
    }

    /// Fetches block headers for every height in `heights` concurrently via bounded single-call
    /// `eth_getBlockByNumber(height, false)` requests, preserving exact input order.
    ///
    /// Each slot resolves independently: missing blocks ([`RpcError::BlockNotFound`]) map to
    /// `Ok(None)`, while transport or RPC failures stay isolated in that slot's `Err` rather than
    /// aborting earlier slots so callers can enforce exact priority-order error precedence.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] if `chain` is not configured on this client.
    /// Per-height upstream errors are returned inside the corresponding output slot.
    pub async fn fetch_snapshot_headers_by_number(
        &self,
        chain: Chain,
        heights: &[u64],
    ) -> Result<Vec<Result<Option<SnapshotHeader>, RpcError>>, RpcError> {
        let _ = self.client_for(chain)?;
        if heights.is_empty() {
            return Ok(Vec::new());
        }
        if let [only] = heights {
            let outcome = match self
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(*only))
                .await
            {
                Ok(header) => Ok(Some(header)),
                Err(RpcError::BlockNotFound { .. }) => Ok(None),
                Err(err) => Err(err),
            };
            return Ok(vec![outcome]);
        }

        let mut ordered: Vec<Result<Option<SnapshotHeader>, RpcError>> =
            (0..heights.len()).map(|_| Ok(None)).collect();
        let mut fetches = stream::iter(heights.iter().copied().enumerate())
            .map(|(idx, height)| async move {
                let outcome = match self
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(height))
                    .await
                {
                    Ok(header) => Ok(Some(header)),
                    Err(RpcError::BlockNotFound { .. }) => Ok(None),
                    Err(err) => Err(err),
                };
                (idx, outcome)
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);

        while let Some((idx, outcome)) = fetches.next().await {
            if let Some(slot) = ordered.get_mut(idx) {
                *slot = outcome;
            }
        }
        Ok(ordered)
    }

    /// Like [`Self::fetch_snapshot_header`], but never answered from the gateway's cache.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::RpcCallFailed`], or
    /// [`RpcError::BlockNotFound`].
    pub async fn fetch_snapshot_header_uncached(
        &self,
        chain: Chain,
        block: BlockNumberOrTag,
    ) -> Result<SnapshotHeader, RpcError> {
        let maybe_block: Option<Block> = self
            .request_uncached(chain, "eth_getBlockByNumber", (block, false))
            .await?;
        let blk = maybe_block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: format!("{block:?}"),
        })?;
        Ok(snapshot_header(chain, &blk.header))
    }

    /// Fetches [`SnapshotHeader`]s for every unique block number in `blocks` using bounded
    /// JSON-RPC array batches of `eth_getBlockByNumber(block, false)`, falling back automatically
    /// to concurrent single RPC calls if the upstream endpoint rejects JSON-RPC array batches.
    ///
    /// - Returns an empty [`BTreeMap`] with zero RPC traffic when `blocks` is empty.
    /// - Deduplicates `blocks` deterministically and validates that every returned header matches
    ///   its requested height.
    /// - Retries transient TCP EOF / reset / HTTP `429`/`502`/`503`/`504` transport faults cleanly
    ///   without prematurely disabling JSON-RPC batching.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::BlockNotFound`],
    /// [`RpcError::BlockContextMismatch`], or [`RpcError::RpcCallFailed`].
    pub async fn fetch_snapshot_headers_batch(
        &self,
        chain: Chain,
        blocks: &[u64],
    ) -> Result<BTreeMap<u64, SnapshotHeader>, RpcError> {
        if blocks.is_empty() {
            return Ok(BTreeMap::new());
        }
        let _ = self.client_for(chain)?;

        let unique: Vec<u64> = blocks
            .iter()
            .copied()
            .collect::<BTreeSet<u64>>()
            .into_iter()
            .collect();

        if unique.len() == 1
            && let Some(&block) = unique.first()
        {
            let hdr = self
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block))
                .await?;
            if hdr.block_number != block {
                return Err(RpcError::BlockContextMismatch {
                    chain,
                    block,
                    detail: "batch block header number",
                });
            }
            return Ok(BTreeMap::from([(block, hdr)]));
        }

        if !self.is_json_rpc_batch_supported(chain) {
            let fallback_budget = Arc::new(Semaphore::new(DEFAULT_CODE_BATCH_CONCURRENCY));
            let pairs = self
                .fetch_headers_single_concurrent(chain, &unique, &fallback_budget)
                .await?;
            return Ok(pairs.into_iter().collect());
        }

        let unique_ref = unique.as_slice();
        let chunk_count = unique_ref.len().div_ceil(MAX_HEADER_JSON_RPC_BATCH_SIZE);
        let fallback_budget = Arc::new(Semaphore::new(DEFAULT_CODE_BATCH_CONCURRENCY));
        let mut results = BTreeMap::new();
        let mut chunk_stream = stream::iter(0..chunk_count)
            .map(|chunk_idx| {
                let budget = Arc::clone(&fallback_budget);
                async move {
                    let start = chunk_idx.saturating_mul(MAX_HEADER_JSON_RPC_BATCH_SIZE);
                    let end = start
                        .saturating_add(MAX_HEADER_JSON_RPC_BATCH_SIZE)
                        .min(unique_ref.len());
                    let chunk = unique_ref.get(start..end).unwrap_or_default();
                    self.fetch_header_batch_chunk(chain, chunk, &budget).await
                }
            })
            .buffer_unordered(DEFAULT_HEADER_BATCH_CONCURRENCY);

        while let Some(chunk_res) = chunk_stream.next().await {
            match chunk_res {
                Ok(pairs) => {
                    for (block, hdr) in pairs {
                        results.insert(block, hdr);
                    }
                }
                Err(err) => {
                    drop(chunk_stream);
                    return Err(err);
                }
            }
        }
        Ok(results)
    }

    async fn fetch_header_batch_chunk(
        &self,
        chain: Chain,
        initial_chunk: &[u64],
        fallback_budget: &Semaphore,
    ) -> Result<Vec<(u64, SnapshotHeader)>, RpcError> {
        let mut out = Vec::with_capacity(initial_chunk.len());
        let mut pending: Vec<&[u64]> = vec![initial_chunk];

        while let Some(slice) = pending.pop() {
            if slice.is_empty() {
                continue;
            }
            if !self.is_json_rpc_batch_supported(chain) || slice.len() == 1 {
                let mut pairs = self
                    .fetch_headers_single_concurrent(chain, slice, fallback_budget)
                    .await?;
                out.append(&mut pairs);
                continue;
            }

            match self
                .send_header_json_rpc_batch(chain, slice, fallback_budget)
                .await
            {
                Ok(mut pairs) => out.append(&mut pairs),
                Err(BatchChunkError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(chain);
                    let mut pairs = self
                        .fetch_headers_single_concurrent(chain, slice, fallback_budget)
                        .await?;
                    out.append(&mut pairs);
                }
                Err(BatchChunkError::PayloadTooLarge) if slice.len() > 1 => {
                    let mid = slice.len() / 2;
                    if let Some((left, right)) = slice.split_at_checked(mid) {
                        pending.push(right);
                        pending.push(left);
                    }
                }
                Err(BatchChunkError::PayloadTooLarge) => {
                    let mut pairs = self
                        .fetch_headers_single_concurrent(chain, slice, fallback_budget)
                        .await?;
                    out.append(&mut pairs);
                }
                Err(BatchChunkError::Rpc(err)) => return Err(err),
            }
        }
        Ok(out)
    }

    async fn send_header_json_rpc_batch(
        &self,
        chain: Chain,
        blocks: &[u64],
        fallback_budget: &Semaphore,
    ) -> Result<Vec<(u64, SnapshotHeader)>, BatchChunkError> {
        const METHOD: &str = "eth_getBlockByNumber";
        let client = self.client_for(chain).map_err(BatchChunkError::Rpc)?;

        for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
            let mut batch = client.new_batch();
            let mut waiters = Vec::with_capacity(blocks.len());
            for &block in blocks {
                let params = (BlockNumberOrTag::Number(block), false);
                let waiter = batch
                    .add_call::<_, Option<Block>>(METHOD, &params)
                    .map_err(|err| {
                        BatchChunkError::Rpc(RpcError::RpcCallFailed {
                            chain,
                            method: METHOD,
                            detail: format_error_chain(&err),
                        })
                    })?;
                waiters.push((block, waiter));
            }

            let send_res = {
                let _budget_permit = fallback_budget.acquire().await.map_err(|e| {
                    BatchChunkError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail: format!("header batch concurrency semaphore closed: {e}"),
                    })
                })?;
                let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
                    BatchChunkError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail: format!("rpc concurrency semaphore closed: {e}"),
                    })
                })?;
                batch.send().await
            };

            if let Err(err) = send_res {
                let detail = format_error_chain(&err);
                if let Some(kind) = classify_transient_transport_detail(
                    RpcFailureLayer::from_alloy_error(&err),
                    &detail,
                ) {
                    if attempt < MAX_TRANSIENT_READ_RETRIES {
                        let delay = self.transient_retry_delay(kind, attempt);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    if matches!(kind, TransientRetryKind::ImmediateFirstEof) {
                        // Repeated immediate socket drops on fresh connections for a JSON-RPC
                        // array batch indicate an upstream/proxy that closes connections on array
                        // payloads; fall back to single requests (which still fail closed if the
                        // upstream is genuinely unreachable).
                        return Err(BatchChunkError::BatchUnsupported);
                    }
                }
                return Err(classify_batch_send_error(chain, METHOD, detail));
            }

            return self
                .collect_header_batch_waiters(chain, waiters, fallback_budget)
                .await;
        }

        Err(BatchChunkError::Rpc(RpcError::RpcCallFailed {
            chain,
            method: METHOD,
            detail: String::from("transient RPC batch retry loop exhausted"),
        }))
    }

    async fn collect_header_batch_waiters(
        &self,
        chain: Chain,
        waiters: Vec<(u64, Waiter<Option<Block>>)>,
        fallback_budget: &Semaphore,
    ) -> Result<Vec<(u64, SnapshotHeader)>, BatchChunkError> {
        const METHOD: &str = "eth_getBlockByNumber";
        let mut resolved = Vec::with_capacity(waiters.len());
        let mut retry_blocks = Vec::new();
        let mut iter = waiters.into_iter();

        while let Some((block, waiter)) = iter.next() {
            match waiter.await {
                Ok(Some(blk)) => {
                    let hdr = snapshot_header(chain, &blk.header);
                    if hdr.block_number != block {
                        return Err(BatchChunkError::Rpc(RpcError::BlockContextMismatch {
                            chain,
                            block,
                            detail: "batch block header number",
                        }));
                    }
                    resolved.push((block, hdr));
                }
                Ok(None) => {
                    return Err(BatchChunkError::Rpc(RpcError::BlockNotFound {
                        chain,
                        selector: block.to_string(),
                    }));
                }
                Err(err) => {
                    let detail = format_error_chain(&err);
                    if is_batch_payload_limit(&detail) {
                        if resolved.is_empty() {
                            return Err(BatchChunkError::PayloadTooLarge);
                        }
                        retry_blocks.push(block);
                        continue;
                    }
                    if is_json_rpc_batch_unsupported_error(&detail) {
                        self.disable_json_rpc_batch(chain);
                        retry_blocks.push(block);
                        for (rem_block, _) in iter {
                            retry_blocks.push(rem_block);
                        }
                        break;
                    }
                    if classify_transient_transport_detail(
                        RpcFailureLayer::from_alloy_error(&err),
                        &detail,
                    )
                    .is_some()
                    {
                        retry_blocks.push(block);
                        continue;
                    }
                    return Err(BatchChunkError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail,
                    }));
                }
            }
        }

        if !retry_blocks.is_empty() {
            let mut recovered = self
                .fetch_headers_single_concurrent(chain, &retry_blocks, fallback_budget)
                .await
                .map_err(BatchChunkError::Rpc)?;
            resolved.append(&mut recovered);
        }
        Ok(resolved)
    }

    async fn fetch_headers_single_concurrent(
        &self,
        chain: Chain,
        blocks: &[u64],
        fallback_budget: &Semaphore,
    ) -> Result<Vec<(u64, SnapshotHeader)>, RpcError> {
        let mut out = Vec::with_capacity(blocks.len());
        let mut fetches = stream::iter(blocks.iter().copied())
            .map(|block| async move {
                let _budget_permit =
                    fallback_budget
                        .acquire()
                        .await
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getBlockByNumber",
                            detail: format!("header batch fallback semaphore closed: {err}"),
                        })?;
                let hdr = self
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(block))
                    .await?;
                if hdr.block_number != block {
                    return Err(RpcError::BlockContextMismatch {
                        chain,
                        block,
                        detail: "batch block header number",
                    });
                }
                Ok::<(u64, SnapshotHeader), RpcError>((block, hdr))
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);

        while let Some(item) = fetches.next().await {
            match item {
                Ok(pair) => out.push(pair),
                Err(err) => {
                    drop(fetches);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    /// Quotes execution gas and rollup DA inputs for `header` using chain RPC.
    ///
    /// The base fee and rollup data inputs are tied to the supplied hash. The node's live
    /// priority fee recommendation is chain-scoped. If that method is unsupported, the
    /// gas-weighted median reward from the pinned block is used.
    ///
    /// # Errors
    ///
    /// Returns an RPC, canonicality, or decoding error if the required pricing inputs cannot
    /// be observed. OP Stack DA state reads require Ecotone or later.
    pub async fn fetch_pinned_gas_quote(
        &self,
        header: &SnapshotHeader,
    ) -> Result<PinnedGasQuote, RpcError> {
        let chain = header.chain;
        let base_fee_wei = if header.base_fee_per_gas == 0 {
            let observed = self.fetch_block_by_hash(chain, header.block_hash).await?;
            if observed.block_number != header.block_number {
                return Err(RpcError::BlockContextMismatch {
                    chain,
                    block: header.block_number,
                    detail: "gas quote header height",
                });
            }
            observed.base_fee_per_gas
        } else {
            header.base_fee_per_gas
        };
        let (da_model, priority_fee_wei) = match chain {
            Chain::EthereumMainnet => {
                let tip = self.fetch_priority_fee(header, base_fee_wei).await?;
                (RollupDaModel::None, tip)
            }
            Chain::Base | Chain::Optimism => {
                let requests = fees::op_stack_requests();
                let (results, tip) = tokio::try_join!(
                    self.multicall3_pinned(header, &requests),
                    self.fetch_priority_fee(header, base_fee_wei),
                )?;
                (fees::decode_op_stack(header, &results)?, tip)
            }
            Chain::ArbitrumOne => {
                let requests = fees::arbitrum_requests();
                let results = self.multicall3_pinned(header, &requests).await?;
                let da_model = fees::decode_arbitrum(header, &results)?;
                let tip = if matches!(
                    da_model,
                    RollupDaModel::ArbitrumNitro {
                        collects_tips: false,
                        ..
                    }
                ) {
                    0
                } else {
                    self.fetch_priority_fee(header, base_fee_wei).await?
                };
                (da_model, tip)
            }
        };

        Ok(PinnedGasQuote {
            chain,
            block_number: header.block_number,
            block_hash: header.block_hash,
            base_fee_wei,
            priority_fee_wei,
            effective_gas_price_wei: base_fee_wei.saturating_add(priority_fee_wei),
            da_model,
        })
    }

    async fn fetch_priority_fee(
        &self,
        header: &SnapshotHeader,
        base_fee_wei: u128,
    ) -> Result<u128, RpcError> {
        const METHOD: &str = "eth_maxPriorityFeePerGas";
        let chain = header.chain;
        let client = self.client_for(chain)?;
        for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
            let permit =
                self.rpc_semaphore
                    .acquire()
                    .await
                    .map_err(|e| RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail: format!("rpc concurrency semaphore closed: {e}"),
                    })?;
            let response = client.request::<_, U256>(METHOD, [(); 0]).await;
            drop(permit);
            match response {
                Ok(tip) => {
                    return u128::try_from(tip).map_err(|err| RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail: err.to_string(),
                    });
                }
                Err(err)
                    if err.as_error_resp().is_some_and(|error| {
                        let message = error.message.to_ascii_lowercase();
                        matches!(error.code, -32601 | -32004)
                            || [
                                "method not supported",
                                "method is not supported",
                                "method not available",
                                "method is not available",
                                "method not found",
                            ]
                            .iter()
                            .any(|marker| message.contains(marker))
                    }) =>
                {
                    break;
                }
                Err(err) => {
                    let detail = format_error_chain(&err);
                    if attempt < MAX_TRANSIENT_READ_RETRIES
                        && let Some(kind) = classify_transient_transport_detail(
                            RpcFailureLayer::from_alloy_error(&err),
                            &detail,
                        )
                    {
                        let delay = self.transient_retry_delay(kind, attempt);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail,
                    });
                }
            }
        }

        let history: FeeHistory = self
            .request(
                chain,
                "eth_feeHistory",
                (
                    U64::from(1),
                    BlockNumberOrTag::Number(header.block_number),
                    [50_u8],
                ),
            )
            .await?;
        // feeHistory accepts a height, so verify that the height still refers to the pinned hash.
        self.verify_header_canonical(header).await?;
        if history.oldest_block != header.block_number
            || history
                .latest_block_base_fee()
                .is_some_and(|fee| fee != base_fee_wei)
        {
            return Err(RpcError::BlockContextMismatch {
                chain,
                block: header.block_number,
                detail: "fee history block context",
            });
        }
        if let Some([rewards]) = history.reward.as_deref()
            && let [tip] = rewards.as_slice()
        {
            return Ok(*tip);
        }
        Err(RpcError::RpcCallFailed {
            chain,
            method: "eth_feeHistory",
            detail: "missing median reward for the pinned block".to_owned(),
        })
    }

    /// Returns `GasPriceOracle.getL1Fee(bytes)` for an unsigned OP Stack transaction at `header`.
    ///
    /// The supplied transaction must be serialized in the oracle's unsigned RLP format. The
    /// oracle adds its own signature-size allowance.
    ///
    /// # Errors
    ///
    /// Returns an error for other chains or if the hash-pinned call or fee decoding fails.
    pub async fn estimate_op_stack_l1_fee_pinned(
        &self,
        header: &SnapshotHeader,
        unsigned_tx_rlp: &[u8],
    ) -> Result<u128, RpcError> {
        if !matches!(header.chain, Chain::Base | Chain::Optimism) {
            return Err(RpcError::RpcCallFailed {
                chain: header.chain,
                method: "eth_call",
                detail: "GasPriceOracle is available on Base and Optimism".to_owned(),
            });
        }
        let calldata = getL1FeeCall {
            unsignedTxRlp: AlloyBytes::copy_from_slice(unsigned_tx_rlp),
        };
        let data = self
            .eth_call_pinned(header, GAS_PRICE_ORACLE, calldata.abi_encode().into())
            .await?;
        fees::narrow_fee(header, fees::decode_return::<getL1FeeCall>(header, &data)?)
    }

    /// Looks up a receipt and revalidates its inclusion before returning it.
    ///
    /// Reverted transactions still have canonical receipts. The caller decides whether
    /// a successful execution is required.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidReceipt`] for missing or mismatched receipt identity,
    /// [`RpcError::ReorgDetected`] on a canonicality mismatch, or an upstream read error.
    pub async fn get_receipt_canonical(
        &self,
        chain: Chain,
        tx_hash: B256,
    ) -> Result<Option<CanonicalReceipt>, RpcError> {
        if tx_hash.is_zero() {
            return Err(RpcError::InvalidReceipt {
                chain,
                tx_hash,
                detail: "zero transaction hash",
            });
        }
        let receipt: Option<TransactionReceipt> = self
            .request(chain, "eth_getTransactionReceipt", (tx_hash,))
            .await?;
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        self.verify_receipt_canonical(chain, tx_hash, receipt)
            .await
            .map(Some)
    }

    /// Probes `tx_hashes` in bounded concurrent single-call `eth_getTransactionReceipt` requests
    /// and returns the FIRST index-order match after revalidating its canonical block inclusion.
    ///
    /// Preserves exact serial-loop semantics across `0..tx_hashes.len()` for validation
    /// (`B256::ZERO` -> [`RpcError::InvalidReceipt`]), RPC failures, and canonical verification:
    /// an earlier index's receipt short-circuits before any later index's error is observed, an
    /// earlier index's error surfaces before any later index's receipt, and canonical block
    /// verification (`fetch_block_by_hash` + live canonicality check) runs ONLY on the first
    /// matched receipt.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidReceipt`], [`RpcError::ReorgDetected`], or an upstream read
    /// error matching sequential calls to [`Self::get_receipt_canonical`].
    pub async fn get_first_canonical_receipt_in_order(
        &self,
        chain: Chain,
        tx_hashes: &[B256],
    ) -> Result<Option<(B256, CanonicalReceipt)>, RpcError> {
        match tx_hashes {
            [] => return Ok(None),
            [single] => {
                let tx_hash = *single;
                return self
                    .get_receipt_canonical(chain, tx_hash)
                    .await
                    .map(|opt| opt.map(|canonical| (tx_hash, canonical)));
            }
            _ => {}
        }

        let mut slots: Vec<Option<Result<Option<TransactionReceipt>, RpcError>>> =
            std::iter::repeat_with(|| None)
                .take(tx_hashes.len())
                .collect();
        let mut next_index = 0_usize;

        let mut probes = stream::iter(tx_hashes.iter().copied().enumerate())
            .map(|(idx, tx_hash)| async move {
                if tx_hash.is_zero() {
                    return (
                        idx,
                        Err(RpcError::InvalidReceipt {
                            chain,
                            tx_hash,
                            detail: "zero transaction hash",
                        }),
                    );
                }
                let res: Result<Option<TransactionReceipt>, RpcError> = self
                    .request(chain, "eth_getTransactionReceipt", (tx_hash,))
                    .await;
                (idx, res)
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);

        while let Some((idx, res)) = probes.next().await {
            if let Some(slot) = slots.get_mut(idx) {
                *slot = Some(res);
            }
            while let Some(ready) = slots.get_mut(next_index).and_then(Option::take) {
                let tx_hash = tx_hashes.get(next_index).copied().unwrap_or(B256::ZERO);
                match ready {
                    Err(err) => {
                        drop(probes);
                        return Err(err);
                    }
                    Ok(None) => {
                        next_index = next_index.saturating_add(1);
                    }
                    Ok(Some(receipt)) => {
                        drop(probes);
                        let canonical = self
                            .verify_receipt_canonical(chain, tx_hash, receipt)
                            .await?;
                        return Ok(Some((tx_hash, canonical)));
                    }
                }
            }
        }

        Ok(None)
    }

    async fn verify_receipt_canonical(
        &self,
        chain: Chain,
        tx_hash: B256,
        receipt: TransactionReceipt,
    ) -> Result<CanonicalReceipt, RpcError> {
        let invalid = |detail| RpcError::InvalidReceipt {
            chain,
            tx_hash,
            detail,
        };
        if receipt.transaction_hash != tx_hash {
            return Err(invalid("returned transaction hash differs from request"));
        }
        let block_hash = receipt
            .block_hash
            .filter(|hash| !hash.is_zero())
            .ok_or_else(|| invalid("missing block hash"))?;
        let block_number = receipt
            .block_number
            .ok_or_else(|| invalid("missing block number"))?;
        let (header, live) = tokio::try_join!(
            self.fetch_block_by_hash(chain, block_hash),
            self.fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(block_number)),
        )?;
        if header.block_number != block_number {
            return Err(invalid("receipt height differs from block hash's header"));
        }
        self.telemetry.inc_canonical_checks();
        self.check_header_matches_live(&header, &live).await?;
        Ok(CanonicalReceipt { receipt, header })
    }

    /// Looks up canonical receipts for every unique transaction hash in `tx_hashes` in at most
    /// two batched RPC roundtrips when the upstream accepts the arrays. An HTTP 413 batch
    /// rejection tries smaller receipt arrays once before the existing single-read fallback.
    ///
    /// 1. **RTT 1:** Batched `eth_getTransactionReceipt` across all unique `tx_hashes`. Returns
    ///    immediately with `None` entries if every requested transaction is still pending.
    /// 2. **RTT 2:** Deduplicated `eth_getBlockByHash` + `eth_getBlockByNumber` canonicality
    ///    verification across all distinct receipt blocks.
    ///
    /// Preserves exact fail-closed validation parity with [`Self::get_receipt_canonical`] for
    /// zero hashes, mismatched receipt identity, missing block metadata, reverted receipts
    /// (`status == 0` still yields `Some(CanonicalReceipt)`), and reorgs ([`RpcError::ReorgDetected`]).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::InvalidReceipt`],
    /// [`RpcError::BlockNotFound`], [`RpcError::ReorgDetected`], or [`RpcError::RpcCallFailed`].
    pub async fn get_receipts_canonical_batch(
        &self,
        chain: Chain,
        tx_hashes: &[B256],
    ) -> Result<BTreeMap<B256, Option<CanonicalReceipt>>, RpcError> {
        if tx_hashes.is_empty() {
            return Ok(BTreeMap::new());
        }
        let _ = self.client_for(chain)?;
        let mut unique_set = BTreeSet::new();
        for &tx_hash in tx_hashes {
            if tx_hash.is_zero() {
                return Err(RpcError::InvalidReceipt {
                    chain,
                    tx_hash,
                    detail: "zero transaction hash",
                });
            }
            unique_set.insert(tx_hash);
        }
        let unique_hashes: Vec<B256> = unique_set.into_iter().collect();

        let raw_receipts = self.fetch_receipts_raw_batch(chain, &unique_hashes).await?;
        let (mut results, found_receipts, block_hashes, block_numbers) =
            validate_raw_receipt_batch(chain, raw_receipts)?;

        if found_receipts.is_empty() {
            return Ok(results);
        }

        let (headers_by_hash, mut live_by_number) = self
            .fetch_canonical_block_pairs_batch(chain, &block_hashes, &block_numbers)
            .await?;

        let mut canonical_pairs: BTreeSet<(B256, u64)> = BTreeSet::new();
        for &(tx_hash, _, block_hash, block_number) in &found_receipts {
            let Some(header) = headers_by_hash.get(&block_hash) else {
                return Err(RpcError::BlockNotFound {
                    chain,
                    selector: format!("{block_hash}"),
                });
            };
            if header.block_number != block_number {
                return Err(RpcError::InvalidReceipt {
                    chain,
                    tx_hash,
                    detail: "receipt height differs from block hash's header",
                });
            }
            canonical_pairs.insert((block_hash, block_number));
        }

        for (block_hash, block_number) in canonical_pairs {
            let Some(header) = headers_by_hash.get(&block_hash) else {
                return Err(RpcError::BlockNotFound {
                    chain,
                    selector: format!("{block_hash}"),
                });
            };
            self.telemetry.inc_canonical_checks();
            let live = match live_by_number.remove(&block_number) {
                Some(Ok(live_hdr)) => {
                    live_by_number.insert(block_number, Ok(live_hdr));
                    live_hdr
                }
                Some(Err(err)) => return Err(err),
                None => {
                    return Err(RpcError::BlockNotFound {
                        chain,
                        selector: format!("{:?}", BlockNumberOrTag::Number(block_number)),
                    });
                }
            };
            self.check_header_matches_live(header, &live).await?;
        }

        for (tx_hash, receipt, block_hash, _) in found_receipts {
            let Some(&header) = headers_by_hash.get(&block_hash) else {
                return Err(RpcError::BlockNotFound {
                    chain,
                    selector: format!("{block_hash}"),
                });
            };
            results.insert(tx_hash, Some(CanonicalReceipt { receipt, header }));
        }

        Ok(results)
    }

    async fn fetch_receipts_raw_batch(
        &self,
        chain: Chain,
        tx_hashes: &[B256],
    ) -> Result<Vec<(B256, Option<TransactionReceipt>)>, RpcError> {
        if let &[single] = tx_hashes {
            let receipt: Option<TransactionReceipt> = self
                .request(chain, "eth_getTransactionReceipt", (single,))
                .await?;
            return Ok(vec![(single, receipt)]);
        }

        if self.is_json_rpc_batch_supported(chain) {
            match self
                .fetch_receipts_raw_batched_chunks(chain, tx_hashes)
                .await
            {
                Ok(receipts) => return Ok(receipts),
                Err(BatchCallError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(chain);
                }
                Err(BatchCallError::Rpc(err)) => return Err(err),
            }
        }

        self.fetch_receipts_raw_single_concurrent(chain, tx_hashes)
            .await
    }

    async fn fetch_receipts_raw_batched_chunks(
        &self,
        chain: Chain,
        tx_hashes: &[B256],
    ) -> Result<Vec<(B256, Option<TransactionReceipt>)>, BatchCallError> {
        let chunks: Vec<&[B256]> = tx_hashes.chunks(MAX_JSON_RPC_BATCH_ITEMS).collect();
        if let &[only_chunk] = chunks.as_slice() {
            return self.fetch_receipts_chunk_batched(chain, only_chunk).await;
        }
        let chunks_ref = chunks.as_slice();
        let mut out = Vec::with_capacity(tx_hashes.len());
        let mut fetches = stream::iter(0..chunks_ref.len())
            .map(|idx| async move {
                let chunk = chunks_ref.get(idx).copied().unwrap_or_default();
                self.fetch_receipts_chunk_batched(chain, chunk).await
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
        while let Some(res) = fetches.next().await {
            match res {
                Ok(mut chunk_out) => out.append(&mut chunk_out),
                Err(err) => {
                    drop(fetches);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_receipts_chunk_batched(
        &self,
        chain: Chain,
        chunk: &[B256],
    ) -> Result<Vec<(B256, Option<TransactionReceipt>)>, BatchCallError> {
        if let Some(receipts) = self.try_receipt_batch(chain, chunk).await? {
            return Ok(receipts);
        }
        // Keep one POST in flight per chunk. On another batch rejection the caller
        // still owns the single-read fallback and its shared concurrency bound.
        if chunk.len() < 4 {
            return Err(BatchCallError::BatchUnsupported);
        }
        let mut receipts = Vec::with_capacity(chunk.len());
        for half in chunk.chunks(chunk.len().div_ceil(2)) {
            let part = self
                .try_receipt_batch(chain, half)
                .await?
                .ok_or(BatchCallError::BatchUnsupported)?;
            receipts.extend(part);
        }
        Ok(receipts)
    }

    // Only an HTTP 413 already eligible for single-read fallback can return None.
    async fn try_receipt_batch(
        &self,
        chain: Chain,
        chunk: &[B256],
    ) -> Result<Option<Vec<(B256, Option<TransactionReceipt>)>>, BatchCallError> {
        let client = self.client_for(chain).map_err(BatchCallError::Rpc)?;
        let mut batch = client.new_batch();
        let mut waiters = Vec::with_capacity(chunk.len());
        for &tx_hash in chunk {
            let waiter = batch
                .add_call::<_, Option<TransactionReceipt>>("eth_getTransactionReceipt", &(tx_hash,))
                .map_err(|err| {
                    BatchCallError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionReceipt",
                        detail: err.to_string(),
                    })
                })?;
            waiters.push((tx_hash, waiter));
        }

        let send_res = {
            let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
                BatchCallError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getTransactionReceipt",
                    detail: format!("rpc concurrency semaphore closed: {e}"),
                })
            })?;
            batch.send().await
        };
        if let Err(err) = send_res {
            let detail = err.to_string();
            if is_json_rpc_batch_unsupported_error(&detail) {
                if err
                    .as_transport_err()
                    .and_then(|transport| transport.as_http_error())
                    .is_some_and(|http| http.status == 413)
                    && !detail.to_ascii_lowercase().contains("revert")
                {
                    let error = RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionReceipt",
                        detail,
                    };
                    if error.is_payload_limit() {
                        return Ok(None);
                    }
                }
                return Err(BatchCallError::BatchUnsupported);
            }
            return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                chain,
                method: "eth_getTransactionReceipt",
                detail,
            }));
        }

        let mut responses = Vec::with_capacity(waiters.len());
        for (tx_hash, waiter) in waiters {
            responses.push((tx_hash, waiter.await));
        }
        if responses.iter().any(|(_, res)| {
            res.as_ref()
                .is_err_and(|err| is_json_rpc_batch_unsupported_error(&err.to_string()))
        }) {
            return Err(BatchCallError::BatchUnsupported);
        }

        let mut out = Vec::with_capacity(responses.len());
        for (tx_hash, res) in responses {
            match res {
                Ok(maybe_receipt) => out.push((tx_hash, maybe_receipt)),
                Err(err) => {
                    return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionReceipt",
                        detail: err.to_string(),
                    }));
                }
            }
        }
        Ok(Some(out))
    }

    async fn fetch_receipts_raw_single_concurrent(
        &self,
        chain: Chain,
        tx_hashes: &[B256],
    ) -> Result<Vec<(B256, Option<TransactionReceipt>)>, RpcError> {
        let mut out = Vec::with_capacity(tx_hashes.len());
        let mut fetches = stream::iter(tx_hashes.iter().copied())
            .map(|tx_hash| async move {
                let maybe: Option<TransactionReceipt> = self
                    .request(chain, "eth_getTransactionReceipt", (tx_hash,))
                    .await?;
                Ok::<(B256, Option<TransactionReceipt>), RpcError>((tx_hash, maybe))
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
        while let Some(res) = fetches.next().await {
            match res {
                Ok(pair) => out.push(pair),
                Err(err) => {
                    drop(fetches);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_canonical_block_pairs_batch(
        &self,
        chain: Chain,
        block_hashes: &[B256],
        block_numbers: &[u64],
    ) -> Result<
        (
            BTreeMap<B256, SnapshotHeader>,
            BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
        ),
        RpcError,
    > {
        if self.is_json_rpc_batch_supported(chain) {
            match self
                .fetch_canonical_block_pairs_batched(chain, block_hashes, block_numbers)
                .await
            {
                Ok(res) => return Ok(res),
                Err(BatchCallError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(chain);
                }
                Err(BatchCallError::Rpc(err)) => return Err(err),
            }
        }

        let by_hash_fut = async {
            let mut map = BTreeMap::new();
            let mut fetches = stream::iter(block_hashes.iter().copied())
                .map(|hash| async move {
                    let hdr = self.fetch_block_by_hash(chain, hash).await?;
                    Ok::<(B256, SnapshotHeader), RpcError>((hash, hdr))
                })
                .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
            while let Some(res) = fetches.next().await {
                match res {
                    Ok((hash, hdr)) => {
                        map.insert(hash, hdr);
                    }
                    Err(err) => {
                        drop(fetches);
                        return Err(err);
                    }
                }
            }
            Ok::<BTreeMap<B256, SnapshotHeader>, RpcError>(map)
        };

        let by_num_fut = async {
            let mut map = BTreeMap::new();
            let mut fetches = stream::iter(block_numbers.iter().copied())
                .map(|num| async move {
                    let res = self
                        .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(num))
                        .await;
                    (num, res)
                })
                .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
            while let Some((num, res)) = fetches.next().await {
                map.insert(num, res);
            }
            map
        };

        let (by_hash_res, live_by_number) = tokio::join!(by_hash_fut, by_num_fut);
        Ok((by_hash_res?, live_by_number))
    }

    async fn fetch_canonical_block_pairs_batched(
        &self,
        chain: Chain,
        block_hashes: &[B256],
        block_numbers: &[u64],
    ) -> Result<
        (
            BTreeMap<B256, SnapshotHeader>,
            BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
        ),
        BatchCallError,
    > {
        let mut keys = Vec::with_capacity(block_hashes.len().saturating_add(block_numbers.len()));
        for &hash in block_hashes {
            keys.push(HeaderLookupKey::ByHash(hash));
        }
        for &num in block_numbers {
            keys.push(HeaderLookupKey::ByNumber(num));
        }

        let chunks: Vec<&[HeaderLookupKey]> = keys.chunks(MAX_JSON_RPC_BATCH_ITEMS).collect();
        let mut headers_by_hash: BTreeMap<B256, SnapshotHeader> = BTreeMap::new();
        let mut live_by_number: BTreeMap<u64, Result<SnapshotHeader, RpcError>> = BTreeMap::new();
        let mut retry_hashes: Vec<B256> = Vec::new();

        if let &[only_chunk] = chunks.as_slice() {
            self.fetch_header_lookup_chunk_batched(
                chain,
                only_chunk,
                &mut headers_by_hash,
                &mut live_by_number,
                &mut retry_hashes,
            )
            .await?;
        } else {
            let chunks_ref = chunks.as_slice();
            let mut fetches = stream::iter(0..chunks_ref.len())
                .map(|idx| async move {
                    let chunk = chunks_ref.get(idx).copied().unwrap_or_default();
                    let mut h_map = BTreeMap::new();
                    let mut n_map = BTreeMap::new();
                    let mut retries = Vec::new();
                    self.fetch_header_lookup_chunk_batched(
                        chain,
                        chunk,
                        &mut h_map,
                        &mut n_map,
                        &mut retries,
                    )
                    .await?;
                    Ok::<_, BatchCallError>((h_map, n_map, retries))
                })
                .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
            while let Some(res) = fetches.next().await {
                match res {
                    Ok((h_map, n_map, mut retries)) => {
                        headers_by_hash.extend(h_map);
                        live_by_number.extend(n_map);
                        retry_hashes.append(&mut retries);
                    }
                    Err(err) => {
                        drop(fetches);
                        return Err(err);
                    }
                }
            }
        }

        if !retry_hashes.is_empty() {
            self.retry_receipt_headers(chain, &retry_hashes, &mut headers_by_hash)
                .await
                .map_err(BatchCallError::Rpc)?;
        }

        Ok((headers_by_hash, live_by_number))
    }

    async fn retry_receipt_headers(
        &self,
        chain: Chain,
        hashes: &[B256],
        headers: &mut BTreeMap<B256, SnapshotHeader>,
    ) -> Result<(), RpcError> {
        let batch = ReceiptRetryBatch::new(self, chain, hashes.len());
        let mut pending = FuturesUnordered::new();
        let mut active = BTreeMap::new();
        let mut next = 0;
        let mut failure = None;
        loop {
            // Cap the distance past the oldest outstanding hash, even when later reads
            // finish quickly. Only widen once both probes have succeeded.
            let oldest = active.first_key_value().map_or(next, |(&idx, _)| idx);
            let end = if oldest < RECEIPT_RETRY_PROBES {
                RECEIPT_RETRY_PROBES
            } else {
                oldest.saturating_add(DEFAULT_CODE_BATCH_CONCURRENCY)
            };
            while failure.is_none() && next < end {
                let Some(&hash) = hashes.get(next) else { break };
                let idx = next;
                let (read, cancel) = abortable(batch.read(hash, idx));
                active.insert(idx, cancel);
                pending.push(async move { (idx, read.await) });
                next += 1;
            }
            let Some((idx, result)) = pending.next().await else {
                break;
            };
            active.remove(&idx);
            match result {
                Ok(Ok(header)) => {
                    headers.insert(header.block_hash, header);
                }
                Ok(Err(err)) => {
                    // Only earlier reads can change which error wins. Cancel later reads
                    // immediately, including those waiting for permits or in backoff.
                    for (_, cancel) in active.split_off(&idx) {
                        cancel.abort();
                    }
                    failure = Some(err);
                }
                Err(_) => {} // Cancelled after an earlier failure.
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn fetch_header_lookup_chunk_batched(
        &self,
        chain: Chain,
        chunk: &[HeaderLookupKey],
        headers_by_hash: &mut BTreeMap<B256, SnapshotHeader>,
        live_by_number: &mut BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
        retry_hashes: &mut Vec<B256>,
    ) -> Result<(), BatchCallError> {
        if self
            .try_header_lookup_chunk(chain, chunk, headers_by_hash, live_by_number, retry_hashes)
            .await?
        {
            return Ok(());
        }
        // One smaller pass per rejected array, keeping one POST in flight per
        // original chunk. Further rejections use the existing single-read fallback.
        if chunk.len() < 4 {
            return Err(BatchCallError::BatchUnsupported);
        }
        for half in chunk.chunks(chunk.len().div_ceil(2)) {
            if !self
                .try_header_lookup_chunk(chain, half, headers_by_hash, live_by_number, retry_hashes)
                .await?
            {
                return Err(BatchCallError::BatchUnsupported);
            }
        }
        Ok(())
    }

    // Only an HTTP 413 already eligible for single-read fallback returns false.
    async fn try_header_lookup_chunk(
        &self,
        chain: Chain,
        chunk: &[HeaderLookupKey],
        headers_by_hash: &mut BTreeMap<B256, SnapshotHeader>,
        live_by_number: &mut BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
        retry_hashes: &mut Vec<B256>,
    ) -> Result<bool, BatchCallError> {
        let client = self
            .uncached_client_for(chain)
            .map_err(BatchCallError::Rpc)?;
        let mut batch = client.new_batch();
        let mut waiters = Vec::with_capacity(chunk.len());
        for &key in chunk {
            let waiter = match key {
                HeaderLookupKey::ByHash(hash) => batch
                    .add_call::<_, Option<Block>>("eth_getBlockByHash", &(hash, false))
                    .map_err(|err| {
                        BatchCallError::Rpc(RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getBlockByHash",
                            detail: err.to_string(),
                        })
                    })?,
                HeaderLookupKey::ByNumber(num) => batch
                    .add_call::<_, Option<Block>>(
                        "eth_getBlockByNumber",
                        &(BlockNumberOrTag::Number(num), false),
                    )
                    .map_err(|err| {
                        BatchCallError::Rpc(RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getBlockByNumber",
                            detail: err.to_string(),
                        })
                    })?,
            };
            waiters.push((key, waiter));
        }

        let send_res = {
            let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
                BatchCallError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getBlockByHash+eth_getBlockByNumber",
                    detail: format!("rpc concurrency semaphore closed: {e}"),
                })
            })?;
            batch.send().await
        };
        if let Err(err) = send_res {
            let detail = err.to_string();
            if is_json_rpc_batch_unsupported_error(&detail) {
                if err
                    .as_transport_err()
                    .and_then(|transport| transport.as_http_error())
                    .is_some_and(|http| http.status == 413)
                    && !detail.to_ascii_lowercase().contains("revert")
                {
                    let error = RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getBlockByHash+eth_getBlockByNumber",
                        detail,
                    };
                    if error.is_payload_limit() {
                        return Ok(false);
                    }
                }
                return Err(BatchCallError::BatchUnsupported);
            }
            return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                chain,
                method: "eth_getBlockByHash+eth_getBlockByNumber",
                detail,
            }));
        }

        let mut responses = Vec::with_capacity(waiters.len());
        for (key, waiter) in waiters {
            responses.push((key, waiter.await));
        }
        if responses.iter().any(|(_, res)| {
            res.as_ref()
                .is_err_and(|err| is_json_rpc_batch_unsupported_error(&err.to_string()))
        }) {
            return Err(BatchCallError::BatchUnsupported);
        }

        for (key, response) in responses {
            record_header_lookup_response(
                chain,
                key,
                response,
                headers_by_hash,
                live_by_number,
                retry_hashes,
            )?;
        }
        Ok(true)
    }

    /// Fetches canonical [`SnapshotHeader`]s for every unique block height in `block_numbers`
    /// using JSON-RPC array batching when supported, transparently falling back to
    /// bounded-concurrent single calls if batching is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::BlockNotFound`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn fetch_headers_by_number_batch(
        &self,
        chain: Chain,
        block_numbers: &[u64],
    ) -> Result<BTreeMap<u64, SnapshotHeader>, RpcError> {
        if block_numbers.is_empty() {
            return Ok(BTreeMap::new());
        }
        let unique: Vec<u64> = block_numbers
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if let &[single] = unique.as_slice() {
            let hdr = self
                .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(single))
                .await?;
            let mut out = BTreeMap::new();
            out.insert(single, hdr);
            return Ok(out);
        }

        let (_, live_by_number) = self
            .fetch_canonical_block_pairs_batch(chain, &[], &unique)
            .await?;
        let mut out = BTreeMap::new();
        for (num, res) in live_by_number {
            out.insert(num, res?);
        }
        Ok(out)
    }

    /// Finds a mined, nonce-consuming transaction by sender and nonce in the given block range.
    ///
    /// For ranges of 3 or more blocks, probes lightweight `eth_getTransactionCount` endpoints and
    /// binary-searches in `O(log R)` calls to fetch at most one full block (falling back to a
    /// reverse block scan if the RPC does not serve historical `eth_getTransactionCount`). Checks
    /// canonicality and continuity against the newest block. Rollup deposits do not consume EOA
    /// nonces and are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] for an empty range, [`RpcError::ReorgDetected`]
    /// if the inspected range changed, or a read error when a full block is unavailable.
    pub async fn find_tx_by_nonce(
        &self,
        chain: Chain,
        from: Address,
        nonce: u64,
        blocks: RangeInclusive<u64>,
    ) -> Result<Option<B256>, RpcError> {
        if blocks.is_empty() {
            return Err(RpcError::InvalidRange("empty transaction range".to_owned()));
        }
        let start = *blocks.start();
        let end = *blocks.end();
        if end.saturating_sub(start) < 2 {
            return self
                .find_tx_by_nonce_linear(chain, from, nonce, start, end)
                .await;
        }
        self.find_tx_by_nonce_indexed(chain, from, nonce, start, end)
            .await
    }

    async fn find_tx_by_nonce_indexed(
        &self,
        chain: Chain,
        from: Address,
        nonce: u64,
        start: u64,
        end: u64,
    ) -> Result<Option<B256>, RpcError> {
        // Pin the canonical upper-bound header BEFORE issuing any nonce-count probe so that a
        // mid-probe reorg cannot hide a transaction behind an early `Ok(None)` miss.
        let anchor = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(end))
            .await?;

        let (start_prev_count, end_count) = match self
            .fetch_nonce_window_bounds(chain, from, start, end)
            .await
        {
            Ok(bounds) => bounds,
            Err(err) if is_tx_count_fallback_error(&err) => {
                return self
                    .find_tx_by_nonce_linear(chain, from, nonce, start, end)
                    .await;
            }
            Err(err) => return Err(err),
        };

        if start_prev_count > end_count {
            self.verify_header_canonical(&anchor).await?;
            return self
                .find_tx_by_nonce_linear(chain, from, nonce, start, end)
                .await;
        }
        if end_count <= nonce || start_prev_count > nonce {
            self.verify_header_canonical(&anchor).await?;
            return Ok(None);
        }

        let candidate = match self
            .binary_search_nonce_block(
                chain,
                from,
                nonce,
                start..=end,
                (start_prev_count, end_count),
            )
            .await?
        {
            NonceSearchOutcome::Candidate(height) => height,
            NonceSearchOutcome::FallbackLinear | NonceSearchOutcome::NonMonotonic => {
                self.verify_header_canonical(&anchor).await?;
                return self
                    .find_tx_by_nonce_linear(chain, from, nonce, start, end)
                    .await;
            }
        };

        let block: Option<BlockWithTransactions> = self
            .request(
                chain,
                "eth_getBlockByNumber",
                (BlockNumberOrTag::Number(candidate), true),
            )
            .await?;
        let block = block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: candidate.to_string(),
        })?;
        let header = snapshot_header(chain, &block.header);
        if header.block_number != candidate {
            return Err(RpcError::BlockContextMismatch {
                chain,
                block: candidate,
                detail: "full block number",
            });
        }
        if candidate == end && header.block_hash != anchor.block_hash {
            return Err(RpcError::ReorgDetected {
                chain,
                expected: anchor.block_hash,
                observed: header.block_hash,
            });
        }
        if candidate.saturating_add(1) == end && header.block_hash != anchor.parent_hash {
            return Err(RpcError::ReorgDetected {
                chain,
                expected: anchor.parent_hash,
                observed: header.block_hash,
            });
        }

        let found = scan_block_for_nonce(chain, candidate, &block.transactions, from, nonce)?;
        if candidate == end {
            self.verify_header_canonical(&header).await?;
        } else {
            tokio::try_join!(
                self.verify_header_canonical(&header),
                self.verify_header_canonical(&anchor),
            )?;
        }
        Ok(found)
    }

    async fn fetch_nonce_window_bounds(
        &self,
        chain: Chain,
        from: Address,
        start: u64,
        end: u64,
    ) -> Result<(u64, u64), RpcError> {
        if let Some(prev) = start.checked_sub(1) {
            let (start_prev_count, end_count) = tokio::try_join!(
                self.fetch_tx_count_at_number(chain, from, prev),
                self.fetch_tx_count_at_number(chain, from, end),
            )?;
            Ok((start_prev_count, end_count))
        } else {
            let end_count = self.fetch_tx_count_at_number(chain, from, end).await?;
            Ok((0, end_count))
        }
    }

    async fn fetch_tx_count_at_number(
        &self,
        chain: Chain,
        from: Address,
        block: u64,
    ) -> Result<u64, RpcError> {
        let count: U64 = self
            .request(
                chain,
                "eth_getTransactionCount",
                (from, BlockNumberOrTag::Number(block)),
            )
            .await?;
        Ok(count.to::<u64>())
    }

    async fn fetch_tx_counts_concurrent(
        &self,
        chain: Chain,
        from: Address,
        heights: &[u64],
    ) -> Vec<Result<u64, RpcError>> {
        if heights.is_empty() {
            return Vec::new();
        }
        if let [only] = heights {
            return vec![self.fetch_tx_count_at_number(chain, from, *only).await];
        }

        let mut ordered: Vec<Result<u64, RpcError>> = (0..heights.len()).map(|_| Ok(0)).collect();
        let mut fetches = stream::iter(heights.iter().copied().enumerate())
            .map(|(idx, height)| async move {
                let outcome = self.fetch_tx_count_at_number(chain, from, height).await;
                (idx, outcome)
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);

        while let Some((idx, outcome)) = fetches.next().await {
            if let Some(slot) = ordered.get_mut(idx) {
                *slot = outcome;
            }
        }
        ordered
    }

    async fn binary_search_nonce_block(
        &self,
        chain: Chain,
        from: Address,
        nonce: u64,
        range: RangeInclusive<u64>,
        count_bounds: (u64, u64),
    ) -> Result<NonceSearchOutcome, RpcError> {
        let mut lo = *range.start();
        let mut hi = *range.end();
        let initial_span = hi.saturating_sub(lo);
        let (mut lower_count, mut upper_count) = count_bounds;
        while lo < hi {
            let span = hi - lo;
            if initial_span > NONCE_CONCURRENT_SEARCH_MIN_SPAN && span >= 4 {
                let probes = k_ary_nonce_probes(lo, hi, NONCE_CONCURRENT_PROBE_COUNT);
                let results = self.fetch_tx_counts_concurrent(chain, from, &probes).await;

                let mut validated = Vec::with_capacity(probes.len());
                let mut prev_count = lower_count;
                for res in results {
                    let count = match res {
                        Ok(count) => count,
                        Err(err) if is_tx_count_fallback_error(&err) => {
                            return Ok(NonceSearchOutcome::FallbackLinear);
                        }
                        Err(err) => return Err(err),
                    };
                    if count < prev_count || count > upper_count {
                        return Ok(NonceSearchOutcome::NonMonotonic);
                    }
                    prev_count = count;
                    validated.push(count);
                }

                let mut new_lo = lo;
                let mut new_hi = hi;
                let mut new_lower = lower_count;
                let mut new_upper = upper_count;
                for (probe, count) in probes.into_iter().zip(validated) {
                    if count > nonce {
                        new_hi = probe;
                        new_upper = count;
                        break;
                    }
                    new_lo = probe.saturating_add(1);
                    new_lower = count;
                }
                lo = new_lo;
                hi = new_hi;
                lower_count = new_lower;
                upper_count = new_upper;
            } else {
                let mid = lo + span / 2;
                let mid_count = match self.fetch_tx_count_at_number(chain, from, mid).await {
                    Ok(count) => count,
                    Err(err) if is_tx_count_fallback_error(&err) => {
                        return Ok(NonceSearchOutcome::FallbackLinear);
                    }
                    Err(err) => return Err(err),
                };
                if mid_count < lower_count || mid_count > upper_count {
                    return Ok(NonceSearchOutcome::NonMonotonic);
                }
                if mid_count > nonce {
                    hi = mid;
                    upper_count = mid_count;
                } else {
                    lo = mid + 1;
                    lower_count = mid_count;
                }
            }
        }
        Ok(NonceSearchOutcome::Candidate(lo))
    }

    async fn find_tx_by_nonce_linear(
        &self,
        chain: Chain,
        from: Address,
        nonce: u64,
        start: u64,
        end: u64,
    ) -> Result<Option<B256>, RpcError> {
        let mut anchor: Option<SnapshotHeader> = None;
        let mut parent = None;
        let mut found = None;
        let max_step = u64::try_from(LINEAR_BATCH_WIDTH.saturating_sub(1)).unwrap_or(15);
        let mut chunk_hi = end;

        while chunk_hi >= start {
            let span_from_start = chunk_hi.saturating_sub(start);
            let chunk_lo = chunk_hi.saturating_sub(span_from_start.min(max_step));
            // Preserve descending error and match precedence. Dropping the stream at a
            // match cancels only older reads, including retries still in backoff.
            let mut blocks = stream::iter((chunk_lo..=chunk_hi).rev())
                .map(|height| async move {
                    let result: Result<Option<BlockWithTransactions>, RpcError> = self
                        .request(
                            chain,
                            "eth_getBlockByNumber",
                            (BlockNumberOrTag::Number(height), true),
                        )
                        .await;
                    (height, result)
                })
                .buffered(LINEAR_BATCH_WIDTH);

            while let Some((height, block_res)) = blocks.next().await {
                let block = block_res?.ok_or_else(|| RpcError::BlockNotFound {
                    chain,
                    selector: height.to_string(),
                })?;
                let header = snapshot_header(chain, &block.header);
                if header.block_number != height {
                    return Err(RpcError::BlockContextMismatch {
                        chain,
                        block: height,
                        detail: "full block number",
                    });
                }
                if let Some(expected) = parent
                    && header.block_hash != expected
                {
                    return Err(RpcError::ReorgDetected {
                        chain,
                        expected,
                        observed: header.block_hash,
                    });
                }
                if height == end {
                    anchor = Some(header);
                }
                parent = Some(header.parent_hash);

                found = scan_block_for_nonce(chain, height, &block.transactions, from, nonce)?;
                if found.is_some() {
                    break;
                }
            }

            if found.is_some() || chunk_lo <= start {
                break;
            }
            let Some(next_hi) = chunk_lo.checked_sub(1) else {
                break;
            };
            chunk_hi = next_hi;
        }
        if let Some(header) = anchor {
            self.verify_header_canonical(&header).await?;
        }
        Ok(found)
    }

    /// Fetches a specific block header by exact `block_hash` via `eth_getBlockByHash(hash, false)`
    /// (supporting parent-hash-chained `BLOCKHASH` ancestry resolution for `FC-08`).
    ///
    /// Fails closed with [`RpcError::ReorgDetected`] if the returned header hash disagrees with
    /// the requested `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::RpcCallFailed`],
    /// [`RpcError::BlockNotFound`], or [`RpcError::ReorgDetected`].
    pub async fn fetch_block_by_hash(
        &self,
        chain: Chain,
        block_hash: B256,
    ) -> Result<SnapshotHeader, RpcError> {
        let maybe_block: Option<Block> =
            retry_pinned_read(|| self.request(chain, "eth_getBlockByHash", (block_hash, false)))
                .await
                .map_err(|err| err.map_pinned_canonicality(chain, block_hash))?;
        let blk = maybe_block.ok_or_else(|| RpcError::BlockNotFound {
            chain,
            selector: format!("{block_hash}"),
        })?;
        if blk.header.hash != block_hash {
            return Err(RpcError::ReorgDetected {
                chain,
                expected: block_hash,
                observed: blk.header.hash,
            });
        }
        Ok(snapshot_header(chain, &blk.header))
    }

    /// Revalidates that `header` is STILL the canonical block at `header.block_number` on
    /// `header.chain` by querying `eth_getBlockByNumber(header.block_number, false)` with
    /// `X-ERPC-Skip-Cache-Read: true` so the eRPC gateway cannot serve a stale cached block after
    /// a recent reorg.
    ///
    /// If the canonical block hash, parent hash, or state root no longer matches `header`, every
    /// cached bytecode entry for `(header.chain, header.block_hash)` is immediately purged and
    /// [`RpcError::ReorgDetected`] is returned fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] if `header` was reorged off the canonical chain,
    /// [`RpcError::BlockNotFound`] if the block height is absent, or [`RpcError::RpcCallFailed`]
    /// on transport failure.
    pub async fn verify_header_canonical(&self, header: &SnapshotHeader) -> Result<(), RpcError> {
        self.telemetry.inc_canonical_checks();
        let live = self
            .fetch_snapshot_header_uncached(
                header.chain,
                BlockNumberOrTag::Number(header.block_number),
            )
            .await?;
        self.check_header_matches_live(header, &live).await
    }

    async fn check_header_matches_live(
        &self,
        header: &SnapshotHeader,
        live: &SnapshotHeader,
    ) -> Result<(), RpcError> {
        if live.block_hash != header.block_hash
            || live.block_number != header.block_number
            || live.timestamp != header.timestamp
            || live.parent_hash != header.parent_hash
            || live.state_root != header.state_root
            || header
                .prevrandao
                .is_some_and(|expected| live.prevrandao != Some(expected))
        {
            self.invalidate_block_cache(header.chain, header.block_hash)
                .await;
            return Err(RpcError::ReorgDetected {
                chain: header.chain,
                expected: header.block_hash,
                observed: live.block_hash,
            });
        }
        Ok(())
    }

    /// Evicts all cached bytecode entries pinned to `(chain, block_hash)`.
    pub async fn invalidate_block_cache(&self, chain: Chain, block_hash: B256) {
        self.code_cache
            .retain_async(|k, _| !(k.chain == chain && k.block_hash == block_hash))
            .await;
    }

    /// Fetches runtime bytecode at `address` directly from upstream `eth_getCode` pinned to
    /// `header`'s EIP-1898 `block_hash` (`requireCanonical: true`) WITHOUT reading from cache,
    /// attaching `X-ERPC-Skip-Cache-Read: true` to bypass eRPC read caching as well.
    ///
    /// Use this non-cached path for approval-critical evidence where upstream canonicality must be
    /// proven live on every single read.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] if `eth_getCode` fails or the block is non-canonical.
    pub async fn get_code_pinned_uncached(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<Bytes, RpcError> {
        self.telemetry.inc_code_cache_misses();
        let params = (address, header.eip1898_block_id());
        let bytes: AlloyBytes =
            retry_pinned_read(|| self.request_uncached(header.chain, "eth_getCode", &params))
                .await
                .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?;
        Ok(bytes.0)
    }

    async fn read_cached_code(&self, key: &CodeCacheKey) -> Option<Bytes> {
        self.code_cache
            .read_async(key, |_, entry| {
                let seq = self.code_cache_seq.fetch_add(1, Ordering::Relaxed);
                entry.last_access_seq.store(seq, Ordering::Relaxed);
                Bytes::clone(&entry.code)
            })
            .await
    }

    async fn evict_code_cache_if_full(&self) {
        if self.code_cache.len() < self.max_code_cache_entries {
            return;
        }
        if self
            .code_cache_evicting
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = AtomicFlagGuard(&self.code_cache_evicting);

        let current_len = self.code_cache.len();
        if current_len < self.max_code_cache_entries {
            return;
        }
        let evict_target = (current_len / 4).max(1);
        let mut seqs = Vec::with_capacity(current_len);
        let _ = self
            .code_cache
            .any_async(|_, entry| {
                seqs.push(entry.last_access_seq.load(Ordering::Relaxed));
                false
            })
            .await;
        if seqs.is_empty() {
            return;
        }
        let nth = evict_target.min(seqs.len()).saturating_sub(1);
        let (_, &mut cutoff_seq, _) = seqs.select_nth_unstable(nth);

        let mut evicted = 0_usize;
        self.code_cache
            .retain_async(|_, entry| {
                if evicted < evict_target
                    && entry.last_access_seq.load(Ordering::Relaxed) <= cutoff_seq
                {
                    evicted = evicted.saturating_add(1);
                    false
                } else {
                    true
                }
            })
            .await;
    }

    async fn insert_cached_code(&self, key: CodeCacheKey, code: Bytes) {
        self.evict_code_cache_if_full().await;
        let seq = self.code_cache_seq.fetch_add(1, Ordering::Relaxed);
        let _ = self
            .code_cache
            .upsert_async(
                key,
                CodeCacheEntry {
                    last_access_seq: AtomicU64::new(seq),
                    code,
                },
            )
            .await;
    }

    /// Fetches runtime bytecode at `address` strictly pinned to `header`'s EIP-1898 `block_hash`
    /// (`requireCanonical: true`), caching per `(chain, block_hash, address)`.
    ///
    /// Before serving ANY cached hit, revalidates that `header` is still canonical via
    /// [`Self::verify_header_canonical`] so a reorged block can NEVER be served from stale cache.
    /// Concurrent cache misses for the same `(chain, block_hash, address)` coalesce via
    /// singleflight so at most one upstream `eth_getCode` call is issued.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] if a cached block is no longer canonical, or
    /// [`RpcError::RpcCallFailed`] if `eth_getCode` fails or the block is non-canonical.
    pub async fn get_code_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<Bytes, RpcError> {
        let key = CodeCacheKey {
            chain: header.chain,
            block_hash: header.block_hash,
            address,
        };
        if let Some(entry) = self.read_cached_code(&key).await {
            self.verify_header_canonical(header).await?;
            self.telemetry.inc_code_cache_hits();
            return Ok(entry);
        }

        self.fetch_and_cache_code_coalesced(header, key).await
    }

    /// Fetches runtime bytecode at `address` pinned to `header`'s EIP-1898 `block_hash`
    /// (`requireCanonical: true`), resolving `code_cache` hits **without** re-invoking
    /// [`Self::verify_header_canonical`].
    ///
    /// Callers MUST have already verified `header` canonical for the active read pass (for
    /// example via [`Self::verify_header_canonical`]). Cache misses still pin
    /// `requireCanonical: true` upstream, coalesce concurrent duplicate in-flight reads, and
    /// invalidate the block's code cache if upstream reports [`RpcError::ReorgDetected`].
    ///
    /// Prefer [`Self::get_codes_pinned_batch`] when verifying multiple contract addresses in a
    /// single hydration pass.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::ReorgDetected`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_code_pinned_assumed_canonical(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<Bytes, RpcError> {
        let key = CodeCacheKey {
            chain: header.chain,
            block_hash: header.block_hash,
            address,
        };
        if let Some(entry) = self.read_cached_code(&key).await {
            self.telemetry.inc_code_cache_hits();
            return Ok(entry);
        }

        self.fetch_and_cache_code_coalesced(header, key).await
    }

    /// Fetches runtime bytecode for every unique address in `addresses` strictly pinned to
    /// `header`'s EIP-1898 `block_hash` (`requireCanonical: true`), verifying canonicality ONCE
    /// at the start of the batch pass and issuing bounded JSON-RPC array batches of `eth_getCode`
    /// when supported (with automatic fallback to concurrent single calls when unsupported).
    ///
    /// - Returns an empty [`BTreeMap`] with zero RPC traffic when `addresses` is empty.
    /// - Calls [`Self::verify_header_canonical`] **once** up front (failing closed with
    ///   [`RpcError::ReorgDetected`] and purging the block's cache on reorg).
    /// - Deduplicates `addresses` deterministically and serves cache hits directly from
    ///   `code_cache` without extra RPC calls or repeated canonicality checks.
    /// - Packs cache misses into bounded JSON-RPC array batches (up to 100 calls per HTTP batch)
    ///   dispatched up to `max_concurrency.clamp(1, MAX_CODE_BATCH_CONCURRENCY)` in flight,
    ///   preserving singleflight coalescing across concurrent overlapping callers and falling back
    ///   cleanly if the upstream rejects JSON-RPC array batches.
    /// - On a terminal chunk failure, stops scheduling new chunks and checks outstanding
    ///   replies for a reorg. A reorg takes precedence over other chunk errors. Otherwise
    ///   the first failing chunk in address order among those dispatched wins.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::ReorgDetected`],
    /// [`RpcError::BlockNotFound`], or [`RpcError::RpcCallFailed`].
    pub async fn get_codes_pinned_batch(
        &self,
        header: &SnapshotHeader,
        addresses: &[Address],
        max_concurrency: usize,
    ) -> Result<BTreeMap<Address, Bytes>, RpcError> {
        if addresses.is_empty() {
            return Ok(BTreeMap::new());
        }

        self.verify_header_canonical(header).await?;

        let unique: BTreeSet<Address> = addresses.iter().copied().collect();
        let mut results = BTreeMap::new();
        let mut leaders = Vec::new();
        let mut followers = Vec::new();

        for address in unique {
            let key = CodeCacheKey {
                chain: header.chain,
                block_hash: header.block_hash,
                address,
            };
            match self.claim_code_flight(key).await {
                CodeFlightClaim::Cached(code) => {
                    results.insert(address, code);
                }
                CodeFlightClaim::Leader(guard) => {
                    leaders.push((key, guard));
                }
                CodeFlightClaim::Follower(rx) => {
                    followers.push((key, rx));
                }
            }
        }

        if leaders.is_empty() && followers.is_empty() {
            return Ok(results);
        }

        let concurrency = max_concurrency.clamp(1, MAX_CODE_BATCH_CONCURRENCY);
        match self
            .fetch_code_flights(header, leaders, followers, concurrency)
            .await
        {
            Ok(pairs) => {
                results.extend(pairs);
                Ok(results)
            }
            Err(err) => {
                if matches!(err, RpcError::ReorgDetected { .. }) {
                    self.invalidate_block_cache(header.chain, header.block_hash)
                        .await;
                }
                Err(err)
            }
        }
    }

    async fn claim_code_flight(&self, key: CodeCacheKey) -> CodeFlightClaim {
        loop {
            if let Some(code) = self.read_cached_code(&key).await {
                self.telemetry.inc_code_cache_hits();
                return CodeFlightClaim::Cached(code);
            }
            if let Some(rx) = self
                .code_coalescer
                .read_async(&key, |_, tx| tx.subscribe())
                .await
            {
                return CodeFlightClaim::Follower(rx);
            }
            let (tx, _rx) = watch::channel(CodeFlightState::Pending);
            let tx = Arc::new(tx);
            if self
                .code_coalescer
                .insert_async(key, Arc::clone(&tx))
                .await
                .is_ok()
            {
                let guard = CodeCoalesceCleanupGuard {
                    map: Arc::clone(&self.code_coalescer),
                    key: Some(key),
                    tx,
                };
                if let Some(code) = self.read_cached_code(&key).await {
                    guard
                        .finish(CodeFlightState::Ready(Bytes::clone(&code)))
                        .await;
                    self.telemetry.inc_code_cache_hits();
                    return CodeFlightClaim::Cached(code);
                }
                return CodeFlightClaim::Leader(guard);
            }
            if let Some(rx) = self
                .code_coalescer
                .read_async(&key, |_, existing| existing.subscribe())
                .await
            {
                return CodeFlightClaim::Follower(rx);
            }
        }
    }

    async fn fetch_code_flights(
        &self,
        header: &SnapshotHeader,
        leaders: Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        followers: Vec<(CodeCacheKey, watch::Receiver<CodeFlightState>)>,
        concurrency: usize,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        let call_budget = CodeBatchBudget::new(concurrency);
        let singles = !self.is_json_rpc_batch_supported(header.chain) || leaders.len() <= 1;
        if singles && followers.is_empty() {
            return self
                .fetch_code_leaders_single(header, leaders, concurrency, &call_budget)
                .await;
        }

        // A follower can become a reader if its owner drops. Drive those reads
        // alongside chunks so neither side cancels a late reorg from the other.
        let budget = &call_budget;
        let mut waits = stream::iter(followers.into_iter().take_while(|_| !budget.is_closed()))
            .map(|(key, rx)| async move {
                let Some(read) = budget
                    .while_open(self.prepare_code_read(key, Some(rx)))
                    .await
                else {
                    return Ok(CodeBatchOutcome::Stopped);
                };
                let code = match read {
                    CodeRead::Ready(bytes) => bytes,
                    CodeRead::Fetch(guard) => {
                        let Some(result) = self.fetch_code_single(header, key, guard, budget).await
                        else {
                            return Ok(CodeBatchOutcome::Stopped);
                        };
                        result.map_err(|err| (key.address, err))?
                    }
                };
                Ok(CodeBatchOutcome::Single(key.address, code))
            })
            .buffer_unordered(concurrency);

        let mut pending = if singles {
            VecDeque::from([leaders])
        } else {
            VecDeque::from(split_owned_chunks(leaders, MAX_CODE_JSON_RPC_BATCH_SIZE))
        };
        let mut in_flight = FuturesUnordered::new();
        let mut out = Vec::new();
        let mut failure: Option<(Address, RpcError)> = None;
        loop {
            while !call_budget.is_closed() && in_flight.len() < concurrency {
                let Some(chunk) = pending.pop_front() else {
                    break;
                };
                let Some((key, _)) = chunk.first() else {
                    continue;
                };
                let first = key.address;
                let fetch = self.fetch_code_batch_chunk(header, chunk, concurrency, &call_budget);
                in_flight.push(async move { fetch.await.map_err(|err| (first, err)) });
            }
            let result = tokio::select! {
                Some(result) = in_flight.next() => result,
                Some(result) = waits.next() => result,
                else => return failure.map_or(Ok(out), |(_, err)| Err(err)),
            };
            match result {
                Err((first, err)) => {
                    record_code_failure(&call_budget, &mut failure, first, err)?;
                    pending.clear();
                }
                Ok(CodeBatchOutcome::Single(address, code)) => out.push((address, code)),
                Ok(CodeBatchOutcome::Resolved(mut pairs)) => out.append(&mut pairs),
                Ok(CodeBatchOutcome::Split(mut chunk)) if !call_budget.is_closed() => {
                    // Preserve depth-first, left-before-right traversal at concurrency one.
                    let right = chunk.split_off(chunk.len() / 2);
                    pending.push_front(right);
                    pending.push_front(chunk);
                }
                Ok(CodeBatchOutcome::Split(_) | CodeBatchOutcome::Stopped) => {}
            }
        }
    }

    async fn fetch_code_batch_chunk(
        &self,
        header: &SnapshotHeader,
        mut chunk: Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        fallback_concurrency: usize,
        call_budget: &CodeBatchBudget,
    ) -> Result<CodeBatchOutcome, RpcError> {
        if chunk.len() > 1 && self.is_json_rpc_batch_supported(header.chain) {
            match self
                .send_code_json_rpc_batch(header, &mut chunk, fallback_concurrency, call_budget)
                .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(BatchChunkError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(header.chain);
                }
                Err(BatchChunkError::PayloadTooLarge) if chunk.len() > 1 => {
                    return Ok(CodeBatchOutcome::Split(chunk));
                }
                Err(BatchChunkError::PayloadTooLarge) => {}
                Err(BatchChunkError::Rpc(err)) => return Err(err),
            }
        }
        self.fetch_code_leaders_single(header, chunk, fallback_concurrency, call_budget)
            .await
            .map(CodeBatchOutcome::Resolved)
    }

    async fn send_code_json_rpc_batch(
        &self,
        header: &SnapshotHeader,
        chunk: &mut Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        fallback_concurrency: usize,
        call_budget: &CodeBatchBudget,
    ) -> Result<CodeBatchOutcome, BatchChunkError> {
        const METHOD: &str = "eth_getCode";
        let chain = header.chain;
        let client = self.client_for(chain).map_err(BatchChunkError::Rpc)?;
        let block_id = header.eip1898_block_id();

        for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
            // Alloy waiters discard errors with a null id. Read the packet on
            // the same transport so a gateway-wide rejection isn't lost.
            let mut batch = RequestPacket::with_capacity(chunk.len());
            let mut slots = BTreeMap::new();
            for (index, (key, _)) in chunk.iter().enumerate() {
                let request = client
                    .make_request(METHOD, (key.address, block_id))
                    .serialize()
                    .map_err(|err| {
                        BatchChunkError::Rpc(RpcError::RpcCallFailed {
                            chain,
                            method: METHOD,
                            detail: format_error_chain(&err),
                        })
                    })?;
                slots.insert(request.id().clone(), index);
                batch.push(request);
            }

            let send_res = {
                let Ok(_budget_permit) = call_budget.permits.acquire().await else {
                    return Ok(CodeBatchOutcome::Stopped);
                };
                let Some(_permit) = call_budget
                    .rpc_permit(&self.rpc_semaphore, chain)
                    .await
                    .map_err(BatchChunkError::Rpc)?
                else {
                    return Ok(CodeBatchOutcome::Stopped);
                };
                client.transport().clone().oneshot(batch).await
            };

            let err = match send_res {
                Err(err) => err,
                Ok(packet) => {
                    let replies = CodeBatchReplies::decode(header, &slots, &packet)?;
                    drop(packet);
                    drop(slots);
                    return self
                        .collect_code_batch_replies(
                            header,
                            chunk,
                            replies,
                            fallback_concurrency,
                            call_budget,
                        )
                        .await
                        .map(CodeBatchOutcome::Resolved);
                }
            };
            // Inspect the gateway body before letting its HTTP status trigger
            // retries, splits or a chain-wide switch to single reads.
            let error = RpcError::RpcCallFailed {
                chain,
                method: METHOD,
                detail: format_error_chain(&err),
            }
            .map_pinned_canonicality(chain, header.block_hash);
            let RpcError::RpcCallFailed { ref detail, .. } = error else {
                return Err(BatchChunkError::Rpc(error));
            };
            if is_terminal_code_failure(err.as_error_resp(), detail) {
                return Err(BatchChunkError::Rpc(error));
            }
            if let Some(kind) =
                classify_transient_transport_detail(RpcFailureLayer::from_alloy_error(&err), detail)
            {
                if call_budget.is_closed() {
                    return Ok(CodeBatchOutcome::Stopped);
                }
                if attempt < MAX_TRANSIENT_READ_RETRIES {
                    let delay = self.transient_retry_delay(kind, attempt);
                    if !call_budget.wait_to_retry(delay).await {
                        return Ok(CodeBatchOutcome::Stopped);
                    }
                    continue;
                }
                if matches!(kind, TransientRetryKind::ImmediateFirstEof) {
                    return Err(BatchChunkError::BatchUnsupported);
                }
            }
            if is_batch_payload_limit(detail) || error.is_payload_limit() {
                return Err(BatchChunkError::PayloadTooLarge);
            }
            // Compare capability diagnostics against the original message. The
            // formatted error chain can repeat the HTTP status and response body.
            let message = err
                .as_transport_err()
                .and_then(|transport| transport.as_http_error())
                .map_or(detail.as_str(), |http| http.body.as_str());
            if code_batch::rejects_batches(message) {
                return Err(BatchChunkError::BatchUnsupported);
            }
            return Err(BatchChunkError::Rpc(error));
        }

        Err(BatchChunkError::Rpc(RpcError::RpcCallFailed {
            chain,
            method: METHOD,
            detail: String::from("transient RPC batch retry loop exhausted"),
        }))
    }

    async fn collect_code_batch_replies(
        &self,
        header: &SnapshotHeader,
        chunk: &mut Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        replies: CodeBatchReplies,
        fallback_concurrency: usize,
        call_budget: &CodeBatchBudget,
    ) -> Result<Vec<(Address, Bytes)>, BatchChunkError> {
        let chain = header.chain;
        let owned_chunk = core::mem::take(chunk);
        let mut resolved = Vec::with_capacity(owned_chunk.len());
        let mut single_fallbacks = Vec::new();
        for ((key, guard), code) in owned_chunk.into_iter().zip(replies.codes) {
            if let Some(bytes) = code {
                if call_budget.is_closed() {
                    continue;
                }
                self.telemetry.inc_code_cache_misses();
                self.insert_cached_code(key, Bytes::clone(&bytes)).await;
                guard
                    .finish(CodeFlightState::Ready(Bytes::clone(&bytes)))
                    .await;
                resolved.push((key.address, bytes));
            } else if matches!(replies.outcome, Some(BatchChunkError::Rpc(_))) {
                guard.finish(CodeFlightState::Failed).await;
            } else {
                single_fallbacks.push((key, guard));
            }
        }

        match replies.outcome {
            Some(BatchChunkError::Rpc(err)) => return Err(BatchChunkError::Rpc(err)),
            // Split wholly rejected arrays. For a partial reply, retain the
            // successes and recover only the missing entries as singles.
            Some(BatchChunkError::PayloadTooLarge) if resolved.is_empty() => {
                *chunk = single_fallbacks;
                return Err(BatchChunkError::PayloadTooLarge);
            }
            Some(BatchChunkError::BatchUnsupported) => self.disable_json_rpc_batch(chain),
            Some(BatchChunkError::PayloadTooLarge) | None => {}
        }
        if !single_fallbacks.is_empty() && !call_budget.is_closed() {
            let mut recovered = self
                .fetch_code_leaders_single(
                    header,
                    single_fallbacks,
                    fallback_concurrency,
                    call_budget,
                )
                .await
                .map_err(BatchChunkError::Rpc)?;
            resolved.append(&mut recovered);
        }
        Ok(resolved)
    }

    async fn fetch_code_leaders_single(
        &self,
        header: &SnapshotHeader,
        leaders: Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        concurrency: usize,
        call_budget: &CodeBatchBudget,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        let mut out = Vec::with_capacity(leaders.len());
        let mut failure = None;
        let mut fetches =
            stream::iter(leaders.into_iter().take_while(|_| !call_budget.is_closed()))
                .map(|(key, guard)| async move {
                    let result = self
                        .fetch_code_single(header, key, Some(guard), call_budget)
                        .await?;
                    Some((key.address, result))
                })
                .buffer_unordered(concurrency);

        while let Some(item) = fetches.next().await {
            match item {
                Some((address, Ok(code))) => out.push((address, code)),
                Some((address, Err(err))) => {
                    record_code_failure(call_budget, &mut failure, address, err)?;
                }
                None => {}
            }
        }
        failure.map_or(Ok(out), |(_, err)| Err(err))
    }

    async fn fetch_code_single(
        &self,
        header: &SnapshotHeader,
        key: CodeCacheKey,
        guard: Option<CodeCoalesceCleanupGuard>,
        budget: &CodeBatchBudget,
    ) -> Option<Result<Bytes, RpcError>> {
        let _permit = budget.permits.acquire().await.ok()?;
        let result = self
            .read_code_batch_single(header, key.address, budget)
            .await
            .transpose()?;
        Some(self.finish_code_leader(header, key, guard, result).await)
    }

    // Unlike a standalone read, a singleton may lose its retry budget when a sibling
    // fails. Stop only between attempts. A reply on the wire can still report a reorg.
    async fn read_code_batch_single(
        &self,
        header: &SnapshotHeader,
        address: Address,
        budget: &CodeBatchBudget,
    ) -> Result<Option<Bytes>, RpcError> {
        const METHOD: &str = "eth_getCode";
        let chain = header.chain;
        let client = self.uncached_client_for(chain)?;
        let params = (address, header.eip1898_block_id());
        let mut pinned_delays = pinned_read_delays();
        let mut attempt = 0;
        self.telemetry.inc_code_cache_misses();
        loop {
            let Some(permit) = budget.rpc_permit(&self.rpc_semaphore, chain).await? else {
                return Ok(None);
            };
            let result = client.request::<_, AlloyBytes>(METHOD, &params).await;
            drop(permit);
            let error = match result {
                Ok(bytes) => return Ok(Some(bytes.0)),
                Err(error) => error,
            };
            let detail = format_error_chain(&error);
            if is_terminal_code_failure(error.as_error_resp(), &detail) {
                return Err(RpcError::RpcCallFailed {
                    chain,
                    method: METHOD,
                    detail,
                }
                .map_pinned_canonicality(chain, header.block_hash));
            }
            let delay = if let Some(delay) = self.read_retry_delay(
                chain,
                METHOD,
                attempt,
                RpcFailureLayer::from_alloy_error(&error),
                &detail,
            ) {
                attempt += 1;
                delay
            } else {
                let err = RpcError::RpcCallFailed {
                    chain,
                    method: METHOD,
                    detail,
                }
                .map_pinned_canonicality(chain, header.block_hash);
                let Some(delay) = pinned_delays.next().filter(|_| err.can_retry_pinned_read())
                else {
                    return Err(err);
                };
                // Each new header-lag attempt has its own transport retry allowance.
                attempt = 0;
                delay
            };
            if !budget.wait_to_retry(delay).await {
                return Ok(None);
            }
        }
    }

    async fn finish_code_leader(
        &self,
        header: &SnapshotHeader,
        key: CodeCacheKey,
        guard: Option<CodeCoalesceCleanupGuard>,
        result: Result<Bytes, RpcError>,
    ) -> Result<Bytes, RpcError> {
        let state = match &result {
            Ok(bytes) => {
                self.insert_cached_code(key, Bytes::clone(bytes)).await;
                CodeFlightState::Ready(Bytes::clone(bytes))
            }
            Err(err) => {
                if matches!(err, RpcError::ReorgDetected { .. }) {
                    self.invalidate_block_cache(header.chain, header.block_hash)
                        .await;
                }
                CodeFlightState::Failed
            }
        };
        if let Some(guard) = guard {
            guard.finish(state).await;
        }
        result
    }

    // No RPC is issued while waiting for a foreign flight. A closed budget
    // can interrupt this phase without losing a response owned by this call.
    async fn prepare_code_read(
        &self,
        key: CodeCacheKey,
        initial: Option<watch::Receiver<CodeFlightState>>,
    ) -> CodeRead {
        if let Some(mut rx) = initial
            && let Some(code) = ready_code(&mut rx).await
        {
            return CodeRead::Ready(code);
        }
        for _ in 0_u8..2 {
            match self.claim_code_flight(key).await {
                CodeFlightClaim::Cached(code) => return CodeRead::Ready(code),
                CodeFlightClaim::Leader(guard) => return CodeRead::Fetch(Some(guard)),
                CodeFlightClaim::Follower(mut rx) => {
                    if let Some(code) = ready_code(&mut rx).await {
                        return CodeRead::Ready(code);
                    }
                }
            }
        }
        CodeRead::Fetch(None)
    }

    async fn fetch_and_cache_code_coalesced(
        &self,
        header: &SnapshotHeader,
        key: CodeCacheKey,
    ) -> Result<Bytes, RpcError> {
        match self.prepare_code_read(key, None).await {
            CodeRead::Ready(code) => Ok(code),
            CodeRead::Fetch(guard) => {
                let result = self.get_code_pinned_uncached(header, key.address).await;
                self.finish_code_leader(header, key, guard, result).await
            }
        }
    }

    /// Reads storage slot `slot` of `address` strictly pinned to `header`'s EIP-1898 `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_storage_at_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
        slot: U256,
    ) -> Result<B256, RpcError> {
        let params = (address, slot, header.eip1898_block_id());
        retry_pinned_read(|| async {
            self.request(header.chain, "eth_getStorageAt", &params)
                .await
        })
        .await
        .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
    }

    /// Reads native balance of `address` strictly pinned to `header`'s EIP-1898 `block_hash`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_balance_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<U256, RpcError> {
        let params = (address, header.eip1898_block_id());
        retry_pinned_read(|| self.request(header.chain, "eth_getBalance", &params))
            .await
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
    }

    /// Reads the account transaction count (nonce) of `address` strictly pinned to `header`'s
    /// EIP-1898 `block_hash` (`requireCanonical: true`) via `eth_getTransactionCount` (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] on transport or canonicality failure.
    pub async fn get_transaction_count_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<u64, RpcError> {
        let params = (address, header.eip1898_block_id());
        let count: U64 =
            retry_pinned_read(|| self.request(header.chain, "eth_getTransactionCount", &params))
                .await
                .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?;
        Ok(count.to::<u64>())
    }

    /// Reads EIP-1898-pinned account transaction counts (nonces) for every unique address in
    /// `addresses` at `header` in a single JSON-RPC array batch when supported, falling back to
    /// bounded-concurrent single calls if batching is rejected. An HTTP 413 splits the
    /// affected chunk once and leaves array support enabled for smaller requests.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::ReorgDetected`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_transaction_counts_pinned_batch(
        &self,
        header: &SnapshotHeader,
        addresses: &[Address],
    ) -> Result<BTreeMap<Address, u64>, RpcError> {
        if addresses.is_empty() {
            return Ok(BTreeMap::new());
        }
        let unique: Vec<Address> = addresses
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if let &[single] = unique.as_slice() {
            let count = self.get_transaction_count_pinned(header, single).await?;
            let mut out = BTreeMap::new();
            out.insert(single, count);
            return Ok(out);
        }

        if self.is_json_rpc_batch_supported(header.chain) {
            match self
                .get_transaction_counts_pinned_batched(header, &unique)
                .await
            {
                Ok(counts) => return Ok(counts),
                Err(BatchCallError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(header.chain);
                }
                Err(BatchCallError::Rpc(err)) => return Err(err),
            }
        }

        let mut out = BTreeMap::new();
        let mut fetches = stream::iter(unique)
            .map(|addr| async move {
                let count = self.get_transaction_count_pinned(header, addr).await?;
                Ok::<(Address, u64), RpcError>((addr, count))
            })
            .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
        while let Some(res) = fetches.next().await {
            match res {
                Ok((addr, count)) => {
                    out.insert(addr, count);
                }
                Err(err) => {
                    drop(fetches);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_transaction_counts_chunk_batched(
        &self,
        header: &SnapshotHeader,
        chunk: &[Address],
    ) -> Result<(Vec<(Address, u64)>, Vec<Address>), BatchCallError> {
        if let Some(result) = self.try_nonce_batch(header, chunk).await? {
            return Ok(result);
        }
        // Keep one in-flight request per chunk. A second 413 sends only that half
        // through the existing bounded single-read retry path.
        let mut counts = Vec::with_capacity(chunk.len());
        let mut retries = Vec::new();
        for half in chunk.chunks(chunk.len().div_ceil(2).max(1)) {
            if half.len() > 1
                && let Some((values, failed)) = self.try_nonce_batch(header, half).await?
            {
                counts.extend(values);
                retries.extend(failed);
            } else {
                retries.extend_from_slice(half);
            }
        }
        Ok((counts, retries))
    }

    // None means the HTTP gateway rejected this array as too large.
    async fn try_nonce_batch(
        &self,
        header: &SnapshotHeader,
        chunk: &[Address],
    ) -> Result<Option<(Vec<(Address, u64)>, Vec<Address>)>, BatchCallError> {
        let chain = header.chain;
        let client = self.client_for(chain).map_err(BatchCallError::Rpc)?;
        let block_id = header.eip1898_block_id();
        let mut batch = client.new_batch();
        let mut waiters = Vec::with_capacity(chunk.len());
        for &addr in chunk {
            let waiter = batch
                .add_call::<_, U64>("eth_getTransactionCount", &(addr, block_id))
                .map_err(|err| {
                    BatchCallError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionCount",
                        detail: err.to_string(),
                    })
                })?;
            waiters.push((addr, waiter));
        }
        let send_res = {
            let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
                BatchCallError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getTransactionCount",
                    detail: format!("rpc concurrency semaphore closed: {e}"),
                })
            })?;
            batch.send().await
        };
        if let Err(err) = send_res {
            let oversized = err
                .as_transport_err()
                .and_then(|transport| transport.as_http_error())
                .is_some_and(|http| http.status == 413);
            let detail = err.to_string();
            if !oversized && is_json_rpc_batch_unsupported_error(&detail) {
                return Err(BatchCallError::BatchUnsupported);
            }
            let can_split = oversized && !detail.to_ascii_lowercase().contains("revert");
            let error = RpcError::RpcCallFailed {
                chain,
                method: "eth_getTransactionCount",
                detail,
            }
            .map_pinned_canonicality(chain, header.block_hash);
            if can_split && error.is_payload_limit() {
                return Ok(None);
            }
            return Err(BatchCallError::Rpc(error));
        }
        let mut responses = Vec::with_capacity(waiters.len());
        for (addr, waiter) in waiters {
            responses.push((addr, waiter.await));
        }
        if responses.iter().any(|(_, res)| {
            res.as_ref()
                .is_err_and(|err| is_json_rpc_batch_unsupported_error(&err.to_string()))
        }) {
            return Err(BatchCallError::BatchUnsupported);
        }
        let mut counts = Vec::with_capacity(responses.len());
        let mut retry_addrs = Vec::new();
        for (addr, res) in responses {
            match res {
                Ok(count) => counts.push((addr, count.to::<u64>())),
                Err(err) => {
                    let rpc_err = RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionCount",
                        detail: err.to_string(),
                    };
                    if rpc_err.can_retry_pinned_read() {
                        retry_addrs.push(addr);
                    } else {
                        return Err(BatchCallError::Rpc(
                            rpc_err.map_pinned_canonicality(chain, header.block_hash),
                        ));
                    }
                }
            }
        }
        Ok(Some((counts, retry_addrs)))
    }

    async fn get_transaction_counts_pinned_batched(
        &self,
        header: &SnapshotHeader,
        addresses: &[Address],
    ) -> Result<BTreeMap<Address, u64>, BatchCallError> {
        let _ = self.client_for(header.chain).map_err(BatchCallError::Rpc)?;
        let mut out = BTreeMap::new();
        if addresses.is_empty() {
            return Ok(out);
        }
        let retry_addrs = if addresses.len() <= MAX_JSON_RPC_BATCH_ITEMS {
            let (chunk_counts, chunk_retries) = self
                .fetch_transaction_counts_chunk_batched(header, addresses)
                .await?;
            for (addr, count) in chunk_counts {
                out.insert(addr, count);
            }
            chunk_retries
        } else {
            let mut retry_addrs = Vec::new();
            let chunk_count = addresses.len().div_ceil(MAX_JSON_RPC_BATCH_ITEMS);
            let mut fetches = stream::iter(0..chunk_count)
                .map(|idx| async move {
                    let start = idx.saturating_mul(MAX_JSON_RPC_BATCH_ITEMS);
                    let end = start
                        .saturating_add(MAX_JSON_RPC_BATCH_ITEMS)
                        .min(addresses.len());
                    let chunk = addresses.get(start..end).unwrap_or(&[]);
                    self.fetch_transaction_counts_chunk_batched(header, chunk)
                        .await
                })
                .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
            while let Some(res) = fetches.next().await {
                match res {
                    Ok((chunk_counts, chunk_retries)) => {
                        for (addr, count) in chunk_counts {
                            out.insert(addr, count);
                        }
                        retry_addrs.extend(chunk_retries);
                    }
                    Err(err) => {
                        drop(fetches);
                        return Err(err);
                    }
                }
            }
            retry_addrs
        };

        if let &[single] = retry_addrs.as_slice() {
            let count = self
                .get_transaction_count_pinned(header, single)
                .await
                .map_err(BatchCallError::Rpc)?;
            out.insert(single, count);
        } else if !retry_addrs.is_empty() {
            let mut retries = stream::iter(retry_addrs)
                .map(|addr| async move {
                    let count = self
                        .get_transaction_count_pinned(header, addr)
                        .await
                        .map_err(BatchCallError::Rpc)?;
                    Ok::<(Address, u64), BatchCallError>((addr, count))
                })
                .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);
            while let Some(res) = retries.next().await {
                match res {
                    Ok((addr, count)) => {
                        out.insert(addr, count);
                    }
                    Err(err) => {
                        drop(retries);
                        return Err(err);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Reads `(balance, code, nonce)` of `address` strictly pinned to `header`'s EIP-1898
    /// `block_hash` (`requireCanonical: true`) in **one** JSON-RPC batch HTTP roundtrip when the
    /// upstream supports JSON-RPC array batches, transparently falling back to three concurrent
    /// pinned RPC calls if the upstream rejects batch requests.
    ///
    /// Always attaches `X-ERPC-Skip-Cache-Read: true` on both the batched and fallback paths so
    /// simulation and guardian account/bytecode reads prove live upstream canonicality even when
    /// eRPC caches EIP-1898 `blockHash` responses (`FC-08`).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::ReorgDetected`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_account_state_pinned(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<(U256, Bytes, u64), RpcError> {
        if self.is_json_rpc_batch_supported(header.chain) {
            match self.get_account_state_pinned_batched(header, address).await {
                Ok(state) => return Ok(state),
                Err(BatchAccountError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(header.chain);
                }
                Err(BatchAccountError::Rpc(err)) => return Err(err),
            }
        }
        let params = (address, header.eip1898_block_id());
        let balance_fut = async {
            retry_pinned_read(|| self.request_uncached(header.chain, "eth_getBalance", &params))
                .await
                .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
        };
        let nonce_fut = async {
            let count: U64 = retry_pinned_read(|| {
                self.request_uncached(header.chain, "eth_getTransactionCount", &params)
            })
            .await
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?;
            Ok::<u64, RpcError>(count.to::<u64>())
        };
        let (balance, code, nonce) = tokio::try_join!(
            balance_fut,
            self.get_code_pinned_uncached(header, address),
            nonce_fut,
        )?;
        Ok((balance, code, nonce))
    }

    async fn get_account_state_pinned_batched(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<(U256, Bytes, u64), BatchAccountError> {
        let chain = header.chain;
        let client = self
            .uncached_client_for(chain)
            .map_err(BatchAccountError::Rpc)?;
        let params = (address, header.eip1898_block_id());

        for attempt in 1_u64..=4 {
            let (bal_waiter, code_waiter, nonce_waiter) = match self
                .dispatch_account_state_batch(&client, chain, &params)
                .await?
            {
                AccountStateBatchOutcome::Sent {
                    bal_waiter,
                    code_waiter,
                    nonce_waiter,
                } => (bal_waiter, code_waiter, nonce_waiter),
                AccountStateBatchOutcome::SendFailed { layer, detail } => {
                    if let Some(kind) = classify_transient_transport_detail(layer, &detail) {
                        if attempt <= 3 {
                            let retry_idx = u32::try_from(attempt.saturating_sub(1)).unwrap_or(0);
                            let delay = self.transient_retry_delay(kind, retry_idx);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        if matches!(kind, TransientRetryKind::ImmediateFirstEof) {
                            return Err(BatchAccountError::BatchUnsupported);
                        }
                    }
                    if is_json_rpc_batch_unsupported_error(&detail) {
                        return Err(BatchAccountError::BatchUnsupported);
                    }
                    let rpc_err = RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getBalance+eth_getCode+eth_getTransactionCount",
                        detail,
                    };
                    if attempt <= 3 && rpc_err.can_retry_pinned_read() {
                        tokio::time::sleep(Duration::from_millis(250 * attempt)).await;
                        continue;
                    }
                    return Err(BatchAccountError::Rpc(
                        rpc_err.map_pinned_canonicality(chain, header.block_hash),
                    ));
                }
            };

            let bal_res = bal_waiter.await.map_err(|err| RpcError::RpcCallFailed {
                chain,
                method: "eth_getBalance",
                detail: format_error_chain(&err),
            });
            let code_res = code_waiter.await.map_err(|err| RpcError::RpcCallFailed {
                chain,
                method: "eth_getCode",
                detail: format_error_chain(&err),
            });
            let nonce_res = nonce_waiter.await.map_err(|err| RpcError::RpcCallFailed {
                chain,
                method: "eth_getTransactionCount",
                detail: format_error_chain(&err),
            });

            let has_batch_unsupported = [
                bal_res.as_ref().err(),
                code_res.as_ref().err(),
                nonce_res.as_ref().err(),
            ]
            .into_iter()
            .flatten()
            .any(|err| {
                matches!(
                    err,
                    RpcError::RpcCallFailed { detail, .. }
                        if is_json_rpc_batch_unsupported_error(detail)
                )
            });
            if has_batch_unsupported {
                return Err(BatchAccountError::BatchUnsupported);
            }

            match (bal_res, code_res, nonce_res) {
                (Ok(balance), Ok(code), Ok(nonce)) => {
                    self.telemetry.inc_code_cache_misses();
                    return Ok((balance, code.0, nonce.to::<u64>()));
                }
                (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                    if attempt <= 3 && err.can_retry_pinned_read() {
                        tokio::time::sleep(Duration::from_millis(250 * attempt)).await;
                        continue;
                    }
                    return Err(BatchAccountError::Rpc(
                        err.map_pinned_canonicality(chain, header.block_hash),
                    ));
                }
            }
        }
        Err(BatchAccountError::BatchUnsupported)
    }

    /// Executes a best-effort advisory `eth_createAccessList` call pinned to `header`'s EIP-1898
    /// `block_hash` (`requireCanonical: true`).
    ///
    /// The returned [`AccessList`] is strictly a prefetch hint and is NEVER trusted for execution
    /// semantics, gas accounting, or verification (`FC-08`). Returns `Ok(None)` when the upstream
    /// does not support `eth_createAccessList`, returns `null`, or rejects the call; returns
    /// [`RpcError::ReorgDetected`] only if upstream explicitly reports the pinned block
    /// non-canonical.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] or [`RpcError::ReorgDetected`].
    pub async fn create_access_list_pinned(
        &self,
        header: &SnapshotHeader,
        request: &TransactionRequest,
    ) -> Result<Option<AccessList>, RpcError> {
        let _ = self.client_for(header.chain)?;
        if !self.is_access_list_supported(header.chain) {
            return Ok(None);
        }
        let params = (request, header.eip1898_block_id());
        let res: Result<Option<AdvisoryAccessListResponse>, RpcError> =
            retry_pinned_read(|| self.request(header.chain, "eth_createAccessList", &params)).await;
        match res {
            Ok(Some(resp)) => Ok(Some(resp.access_list)),
            Ok(None) => Ok(None),
            Err(err) => {
                let mapped = err.map_pinned_canonicality(header.chain, header.block_hash);
                if matches!(mapped, RpcError::ReorgDetected { .. }) {
                    return Err(mapped);
                }
                if let RpcError::RpcCallFailed { ref detail, .. } = mapped
                    && is_method_unsupported_detail(detail)
                {
                    self.disable_access_list(header.chain);
                }
                Ok(None)
            }
        }
    }

    /// Executes best-effort advisory `eth_createAccessList` calls for `requests` pinned to
    /// `header`'s EIP-1898 `block_hash` (`requireCanonical: true`), using chunked JSON-RPC array
    /// batches (up to 64 calls per batch, up to 8 concurrent batches) when supported and falling
    /// back transparently to bounded concurrent single requests when batching is unavailable.
    ///
    /// Returned entries align 1:1 with `requests`; unsupported or reverted calls resolve to
    /// `None` without failing the batch. Only [`RpcError::UnconfiguredChain`] and
    /// [`RpcError::ReorgDetected`] fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] or [`RpcError::ReorgDetected`].
    pub async fn create_access_lists_pinned_batch(
        &self,
        header: &SnapshotHeader,
        requests: &[TransactionRequest],
    ) -> Result<Vec<Option<AccessList>>, RpcError> {
        let _ = self.client_for(header.chain)?;
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if !self.is_access_list_supported(header.chain) {
            return Ok((0..requests.len()).map(|_| None).collect());
        }
        if let [single] = requests {
            return Ok(vec![self.create_access_list_pinned(header, single).await?]);
        }

        let mut results: Vec<Option<AccessList>> = (0..requests.len()).map(|_| None).collect();
        let mut fallback_indices: Vec<usize> = Vec::new();

        if self.is_json_rpc_batch_supported(header.chain) {
            let mut chunks: Vec<RangeInclusive<usize>> = Vec::new();
            let mut start = 0usize;
            while start < requests.len() {
                let end = start
                    .saturating_add(ACCESS_LIST_BATCH_MAX_CALLS)
                    .min(requests.len())
                    .saturating_sub(1);
                chunks.push(start..=end);
                start = end.saturating_add(1);
            }

            let mut stream = stream::iter(chunks)
                .map(|range| self.execute_access_list_batch_chunk(header, requests, range))
                .buffer_unordered(PREFETCH_MAX_CONCURRENT_BATCHES);

            while let Some(chunk_res) = stream.next().await {
                match chunk_res {
                    Ok(AccessListChunkOutcome::Completed(pairs)) => {
                        for (idx, list) in pairs {
                            if let Some(slot) = results.get_mut(idx) {
                                *slot = Some(list);
                            }
                        }
                    }
                    Ok(AccessListChunkOutcome::BatchUnsupported { partial, remaining }) => {
                        for (idx, list) in partial {
                            if let Some(slot) = results.get_mut(idx) {
                                *slot = Some(list);
                            }
                        }
                        fallback_indices.extend(remaining);
                    }
                    Err(err) => {
                        drop(stream);
                        return Err(err);
                    }
                }
            }
        } else {
            fallback_indices.extend(0..requests.len());
        }

        if !fallback_indices.is_empty() && self.is_access_list_supported(header.chain) {
            // Probe the first fallback item so an unsupported upstream flips
            // `access_list_supported = false` in a single round-trip.
            let mut iter = fallback_indices.into_iter();
            if let Some(first_idx) = iter.next()
                && let Some(first_req) = requests.get(first_idx)
            {
                let first = self.create_access_list_pinned(header, first_req).await?;
                if let Some(slot) = results.get_mut(first_idx) {
                    *slot = first;
                }
            }
            if self.is_access_list_supported(header.chain) {
                let mut single_stream = stream::iter(iter)
                    .map(|idx| async move {
                        let Some(req) = requests.get(idx) else {
                            return Ok::<(usize, Option<AccessList>), RpcError>((idx, None));
                        };
                        let res = self.create_access_list_pinned(header, req).await?;
                        Ok((idx, res))
                    })
                    .buffer_unordered(PREFETCH_MAX_CONCURRENT_BATCHES);
                while let Some(item) = single_stream.next().await {
                    let (idx, opt_list) = item?;
                    if let Some(slot) = results.get_mut(idx) {
                        *slot = opt_list;
                    }
                }
            }
        }

        Ok(results)
    }

    async fn send_batch_with_permit(
        &self,
        chain: Chain,
        method: &'static str,
        batch: alloy_rpc_client::BatchRequest<'_>,
    ) -> Result<(), (RpcError, Option<u16>)> {
        let failed = |detail| RpcError::RpcCallFailed {
            chain,
            method,
            detail,
        };
        let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
            (
                failed(format!("rpc concurrency semaphore closed: {e}")),
                None,
            )
        })?;
        batch.send().await.map_err(|err| {
            let status = err
                .as_transport_err()
                .and_then(|e| e.as_http_error())
                .map(|e| e.status);
            (failed(err.to_string()), status)
        })
    }

    async fn execute_access_list_batch_chunk(
        &self,
        header: &SnapshotHeader,
        requests: &[TransactionRequest],
        range: RangeInclusive<usize>,
    ) -> Result<AccessListChunkOutcome, RpcError> {
        let chain = header.chain;
        let client = self.client_for(chain)?;
        let block_id = header.eip1898_block_id();
        let mut pending: Vec<usize> = range.collect();
        let mut collected: Vec<(usize, AccessList)> = Vec::new();

        for attempt in 1_u64..=4 {
            if pending.is_empty() || !self.is_access_list_supported(chain) {
                break;
            }
            let mut batch = client.new_batch();
            let mut waiters: Vec<(usize, Waiter<Option<AdvisoryAccessListResponse>>)> =
                Vec::with_capacity(pending.len());
            for &idx in &pending {
                let Some(tx_req) = requests.get(idx) else {
                    continue;
                };
                if let Ok(waiter) = batch.add_call::<_, Option<AdvisoryAccessListResponse>>(
                    "eth_createAccessList",
                    &(tx_req, block_id),
                ) {
                    waiters.push((idx, waiter));
                }
            }
            if waiters.is_empty() {
                break;
            }

            if let Err((rpc_err, _)) = self
                .send_batch_with_permit(chain, "eth_createAccessList", batch)
                .await
            {
                if let RpcError::RpcCallFailed { ref detail, .. } = rpc_err
                    && is_json_rpc_batch_unsupported_error(detail)
                {
                    return Ok(AccessListChunkOutcome::BatchUnsupported {
                        partial: collected,
                        remaining: pending,
                    });
                }
                let mapped = rpc_err.map_pinned_canonicality(chain, header.block_hash);
                if matches!(mapped, RpcError::ReorgDetected { .. }) {
                    return Err(mapped);
                }
                if attempt <= 3 && mapped.can_retry_pinned_read() {
                    tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
                    continue;
                }
                break;
            }

            let mut retry_next: Vec<usize> = Vec::new();
            for (pos, (idx, waiter)) in waiters.into_iter().enumerate() {
                match waiter.await {
                    Ok(Some(resp)) => collected.push((idx, resp.access_list)),
                    Ok(None) => {}
                    Err(err) => {
                        let detail = err.to_string();
                        if is_json_rpc_batch_unsupported_error(&detail) {
                            let mut remaining = retry_next;
                            if let Some(rest) = pending.get(pos..) {
                                remaining.extend_from_slice(rest);
                            }
                            return Ok(AccessListChunkOutcome::BatchUnsupported {
                                partial: collected,
                                remaining,
                            });
                        }
                        let mapped = RpcError::RpcCallFailed {
                            chain,
                            method: "eth_createAccessList",
                            detail,
                        }
                        .map_pinned_canonicality(chain, header.block_hash);
                        if matches!(mapped, RpcError::ReorgDetected { .. }) {
                            return Err(mapped);
                        }
                        if let RpcError::RpcCallFailed { ref detail, .. } = mapped
                            && is_method_unsupported_detail(detail)
                        {
                            self.disable_access_list(chain);
                            continue;
                        }
                        if attempt <= 3 && mapped.can_retry_pinned_read() {
                            retry_next.push(idx);
                        }
                    }
                }
            }

            if retry_next.is_empty() {
                break;
            }
            pending = retry_next;
            tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
        }

        Ok(AccessListChunkOutcome::Completed(collected))
    }

    /// Batch-fetches `(balance, code, nonce)` for every unique address in `accounts` and storage
    /// words for every unique `(address, slot)` in `storage`, strictly pinned to `header`'s
    /// EIP-1898 `block_hash` (`requireCanonical: true`).
    ///
    /// Packs requests into JSON-RPC array batches chunked at 256 calls with up to 8 concurrent
    /// in-flight batches and per-item partial retry for transient lagging-replica errors.
    /// Large state arrays rejected with HTTP 413 get one pass at 32 calls per array
    /// within the same attempt budget. Remaining size or compatibility failures fall back to
    /// bounded single reads. Only an array rejection disables batching for `header.chain`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`], [`RpcError::ReorgDetected`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn prefetch_accounts_and_storage_pinned(
        &self,
        header: &SnapshotHeader,
        accounts: &[Address],
        storage: &[(Address, U256)],
    ) -> Result<PrefetchedStateBatch, RpcError> {
        let _ = self.client_for(header.chain)?;
        if accounts.is_empty() && storage.is_empty() {
            return Ok(PrefetchedStateBatch::default());
        }

        let unique_accounts: BTreeSet<Address> = accounts.iter().copied().collect();
        let unique_storage: BTreeSet<(Address, U256)> = storage.iter().copied().collect();

        let mut items: Vec<PrefetchRpcItem> = Vec::with_capacity(
            unique_accounts
                .len()
                .saturating_mul(3)
                .saturating_add(unique_storage.len()),
        );
        for &addr in &unique_accounts {
            items.push(PrefetchRpcItem::Balance(addr));
            items.push(PrefetchRpcItem::Code(addr));
            items.push(PrefetchRpcItem::Nonce(addr));
        }
        for &(addr, slot) in &unique_storage {
            items.push(PrefetchRpcItem::Storage(addr, slot));
        }

        let mut acc = PrefetchChunkResults::default();
        let fallback_items = self
            .execute_prefetch_batches(header, items, &mut acc)
            .await?;
        if !fallback_items.is_empty() {
            let single_part = self
                .execute_prefetch_single_fallback(header, fallback_items)
                .await?;
            acc.merge(single_part);
        }

        let mut batch = PrefetchedStateBatch {
            accounts: BTreeMap::new(),
            storage: acc.storage,
        };
        for addr in unique_accounts {
            let (Some(bal), Some(code), Some(nonce)) = (
                acc.balances.remove(&addr),
                acc.codes.remove(&addr),
                acc.nonces.remove(&addr),
            ) else {
                return Err(RpcError::RpcCallFailed {
                    chain: header.chain,
                    method: "prefetch_accounts_and_storage_pinned",
                    detail: format!("incomplete prefetched account state for {addr}"),
                });
            };
            batch.accounts.insert(addr, (bal, code, nonce));
        }
        Ok(batch)
    }

    async fn execute_prefetch_batches(
        &self,
        header: &SnapshotHeader,
        mut items: Vec<PrefetchRpcItem>,
        acc: &mut PrefetchChunkResults,
    ) -> Result<Vec<PrefetchRpcItem>, RpcError> {
        for (width, first_attempt) in [
            (PREFETCH_JSON_RPC_BATCH_MAX_CALLS, 1),
            (PREFETCH_REDUCED_WIDTH, 2),
        ] {
            if !self.is_json_rpc_batch_supported(header.chain) {
                break;
            }
            let mut chunks = items.chunks(width).enumerate();
            let stopped = AtomicBool::new(false);
            let mut active = FuturesUnordered::new();
            let mut fallback = Vec::new();
            let mut failure = None;
            let mut unsupported = false;
            let mut reduce = true;
            loop {
                // A rejected smaller array sends the rest directly to singles. Stop
                // admitting work on failure, but check dispatched replies for reorgs.
                while failure.is_none()
                    && !unsupported
                    && (first_attempt == 1 || reduce)
                    && active.len() < PREFETCH_MAX_CONCURRENT_BATCHES
                    && let Some((idx, chunk)) = chunks.next()
                {
                    let work =
                        self.execute_prefetch_batch_chunk(header, chunk, first_attempt, &stopped);
                    active.push(async move { (idx, work.await) });
                }
                let Some((idx, result)) = active.next().await else {
                    break;
                };
                match result {
                    Ok(PrefetchChunkOutcome::Stopped) => {}
                    Ok(PrefetchChunkOutcome::Completed(part)) => acc.merge(part),
                    Ok(PrefetchChunkOutcome::Fallback {
                        reason,
                        partial,
                        remaining,
                    }) => {
                        unsupported |= matches!(reason, PrefetchFallback::BatchUnsupported);
                        reduce &= matches!(reason, PrefetchFallback::ReduceWidth);
                        acc.merge(partial);
                        fallback.push((idx, remaining));
                    }
                    Err(err @ RpcError::ReorgDetected { .. }) => return Err(err),
                    Err(err) => {
                        stopped.store(true, Ordering::Relaxed);
                        if failure.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                            failure = Some((idx, err));
                        }
                    }
                }
            }
            if let Some((_, err)) = failure {
                return Err(err);
            }
            if unsupported {
                self.disable_json_rpc_batch(header.chain);
            }
            drop(active);
            // Preserve request order across out-of-order POST completions.
            fallback.sort_unstable_by_key(|(idx, _)| *idx);
            let mut remaining = Vec::new();
            for (_, chunk) in fallback {
                remaining.extend(chunk);
            }
            for (_, chunk) in chunks {
                remaining.extend_from_slice(chunk);
            }
            items = remaining;
            if !reduce || items.is_empty() {
                break;
            }
        }
        Ok(items)
    }

    fn enqueue_prefetch_waiters(
        chain: Chain,
        block_id: BlockId,
        batch: &mut alloy_rpc_client::BatchRequest<'_>,
        pending: &[PrefetchRpcItem],
    ) -> Result<Vec<PrefetchWaiter>, RpcError> {
        let mut waiters = Vec::with_capacity(pending.len());
        for &item in pending {
            let waiter = match item {
                PrefetchRpcItem::Balance(addr) => PrefetchWaiter::Balance(
                    addr,
                    batch
                        .add_call::<_, U256>("eth_getBalance", &(addr, block_id))
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getBalance",
                            detail: err.to_string(),
                        })?,
                ),
                PrefetchRpcItem::Code(addr) => PrefetchWaiter::Code(
                    addr,
                    batch
                        .add_call::<_, AlloyBytes>("eth_getCode", &(addr, block_id))
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getCode",
                            detail: err.to_string(),
                        })?,
                ),
                PrefetchRpcItem::Nonce(addr) => PrefetchWaiter::Nonce(
                    addr,
                    batch
                        .add_call::<_, U64>("eth_getTransactionCount", &(addr, block_id))
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getTransactionCount",
                            detail: err.to_string(),
                        })?,
                ),
                PrefetchRpcItem::Storage(addr, slot) => PrefetchWaiter::Storage(
                    addr,
                    slot,
                    batch
                        .add_call::<_, B256>("eth_getStorageAt", &(addr, slot, block_id))
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getStorageAt",
                            detail: err.to_string(),
                        })?,
                ),
            };
            waiters.push(waiter);
        }
        Ok(waiters)
    }

    async fn resolve_prefetch_waiter(
        &self,
        chain: Chain,
        waiter: PrefetchWaiter,
        collected: &mut PrefetchChunkResults,
    ) -> Option<(PrefetchRpcItem, RpcError)> {
        match waiter {
            PrefetchWaiter::Balance(addr, w) => match w.await {
                Ok(bal) => {
                    collected.balances.insert(addr, bal);
                    None
                }
                Err(err) => Some((
                    PrefetchRpcItem::Balance(addr),
                    RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getBalance",
                        detail: err.to_string(),
                    },
                )),
            },
            PrefetchWaiter::Code(addr, w) => match w.await {
                Ok(code) => {
                    self.telemetry.inc_code_cache_misses();
                    collected.codes.insert(addr, code.0);
                    None
                }
                Err(err) => Some((
                    PrefetchRpcItem::Code(addr),
                    RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getCode",
                        detail: err.to_string(),
                    },
                )),
            },
            PrefetchWaiter::Nonce(addr, w) => match w.await {
                Ok(nonce) => {
                    collected.nonces.insert(addr, nonce.to::<u64>());
                    None
                }
                Err(err) => Some((
                    PrefetchRpcItem::Nonce(addr),
                    RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionCount",
                        detail: err.to_string(),
                    },
                )),
            },
            PrefetchWaiter::Storage(addr, slot, w) => match w.await {
                Ok(word) => {
                    collected.storage.insert((addr, slot), word);
                    None
                }
                Err(err) => Some((
                    PrefetchRpcItem::Storage(addr, slot),
                    RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getStorageAt",
                        detail: err.to_string(),
                    },
                )),
            },
        }
    }

    async fn execute_prefetch_batch_chunk(
        &self,
        header: &SnapshotHeader,
        initial: &[PrefetchRpcItem],
        first_attempt: u64,
        stopped: &AtomicBool,
    ) -> Result<PrefetchChunkOutcome, RpcError> {
        let chain = header.chain;
        // A reduced array replaces single reads, which bypass the gateway
        // cache for bytecode. The directive applies to the entire HTTP request.
        let reads_code = |item: &PrefetchRpcItem| matches!(item, PrefetchRpcItem::Code(_));
        let client = if first_attempt > 1 && initial.iter().any(reads_code) {
            self.uncached_client_for(chain)?
        } else {
            self.client_for(chain)?
        };
        let block_id = header.eip1898_block_id();
        let mut pending: Vec<PrefetchRpcItem> = initial.to_vec();
        let mut collected = PrefetchChunkResults::default();

        for attempt in first_attempt..=4 {
            if attempt > first_attempt && stopped.load(Ordering::Relaxed) {
                return Ok(PrefetchChunkOutcome::Stopped);
            }
            let mut batch = client.new_batch();
            let waiters = Self::enqueue_prefetch_waiters(chain, block_id, &mut batch, &pending)?;

            if let Err((err, status)) = self
                .send_batch_with_permit(chain, "prefetch_accounts_and_storage_pinned", batch)
                .await
            {
                let mapped = err.map_pinned_canonicality(chain, header.block_hash);
                let oversized = status == Some(413) && attempt == 1 && mapped.is_payload_limit();
                if let Some(mut reason) = prefetch_fallback(mapped, attempt)? {
                    // Never repack a partial response, a retry or an item-level size hint.
                    if oversized && pending.len() >= 2 * PREFETCH_REDUCED_WIDTH {
                        reason = PrefetchFallback::ReduceWidth;
                    }
                    return Ok(PrefetchChunkOutcome::Fallback {
                        reason,
                        partial: collected,
                        remaining: pending,
                    });
                }
                tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
                continue;
            }

            // Recovery is provisional until every reply has been checked. A later
            // reorg wins over the first terminal error in request order.
            let mut retry_next = Vec::new();
            let mut fallback = None;
            let mut terminal = None;
            for (waiter, &item) in waiters.into_iter().zip(&pending) {
                let Some((_, err)) = self
                    .resolve_prefetch_waiter(chain, waiter, &mut collected)
                    .await
                else {
                    // Ordinary batches historically retry the entire suffix after
                    // a hint. Reduced batches only recover unresolved items.
                    if first_attempt == 1 && fallback.is_some() {
                        retry_next.push(item);
                    }
                    continue;
                };
                let mapped = err.map_pinned_canonicality(chain, header.block_hash);
                match prefetch_fallback(mapped, attempt) {
                    Err(err @ RpcError::ReorgDetected { .. }) => return Err(err),
                    Err(err) => {
                        terminal.get_or_insert(err);
                    }
                    Ok(Some(reason)) => {
                        fallback.get_or_insert(reason);
                    }
                    Ok(None) => {}
                }
                retry_next.push(item);
            }
            if let Some(err) = terminal {
                return Err(err);
            }
            if let Some(reason) = fallback {
                return Ok(PrefetchChunkOutcome::Fallback {
                    reason,
                    partial: collected,
                    remaining: retry_next,
                });
            }
            if retry_next.is_empty() {
                return Ok(PrefetchChunkOutcome::Completed(collected));
            }
            pending = retry_next;
            tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
        }

        if pending.is_empty() {
            Ok(PrefetchChunkOutcome::Completed(collected))
        } else {
            Err(RpcError::RpcCallFailed {
                chain,
                method: "prefetch_accounts_and_storage_pinned",
                detail: format!(
                    "exhausted retries for {} pinned prefetch RPC items",
                    pending.len()
                ),
            })
        }
    }

    async fn execute_prefetch_single_fallback(
        &self,
        header: &SnapshotHeader,
        items: Vec<PrefetchRpcItem>,
    ) -> Result<PrefetchChunkResults, RpcError> {
        let mut results = PrefetchChunkResults::default();
        let mut stream = stream::iter(items)
            .map(|item| async move {
                let value = match item {
                    PrefetchRpcItem::Balance(addr) => PrefetchSingleValue::Balance(
                        addr,
                        self.get_balance_pinned(header, addr).await?,
                    ),
                    PrefetchRpcItem::Code(addr) => PrefetchSingleValue::Code(
                        addr,
                        self.get_code_pinned_uncached(header, addr).await?,
                    ),
                    PrefetchRpcItem::Nonce(addr) => PrefetchSingleValue::Nonce(
                        addr,
                        self.get_transaction_count_pinned(header, addr).await?,
                    ),
                    PrefetchRpcItem::Storage(addr, slot) => PrefetchSingleValue::Storage(
                        addr,
                        slot,
                        self.get_storage_at_pinned(header, addr, slot).await?,
                    ),
                };
                Ok::<PrefetchSingleValue, RpcError>(value)
            })
            .buffer_unordered(PREFETCH_SINGLE_FALLBACK_CONCURRENCY);

        while let Some(item_res) = stream.next().await {
            match item_res {
                Ok(PrefetchSingleValue::Balance(addr, bal)) => {
                    results.balances.insert(addr, bal);
                }
                Ok(PrefetchSingleValue::Code(addr, code)) => {
                    results.codes.insert(addr, code);
                }
                Ok(PrefetchSingleValue::Nonce(addr, nonce)) => {
                    results.nonces.insert(addr, nonce);
                }
                Ok(PrefetchSingleValue::Storage(addr, slot, word)) => {
                    results.storage.insert((addr, slot), word);
                }
                Err(err) => {
                    drop(stream);
                    return Err(err);
                }
            }
        }
        Ok(results)
    }

    /// Speculatively batch-fetches block headers for every height in `numbers` via
    /// `eth_getBlockByNumber(n, false)` using JSON-RPC array batches chunked at 256 calls (up to
    /// 8 concurrent batches). Transient send failures and per-item lagging-replica errors share
    /// one retry budget. An initial HTTP 413 retries the rejected chunk once in smaller
    /// batches. Unsupported batches fall back to bounded concurrent single reads.
    ///
    /// Missing blocks are omitted from the returned map. Callers requiring `FC-08` reorg immunity
    /// MUST verify the returned headers cryptographically along an unbroken `parent_hash` chain
    /// anchored at a pinned [`SnapshotHeader`].
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] or [`RpcError::RpcCallFailed`].
    pub async fn fetch_headers_by_range_batch(
        &self,
        chain: Chain,
        numbers: RangeInclusive<u64>,
    ) -> Result<BTreeMap<u64, SnapshotHeader>, RpcError> {
        let _ = self.client_for(chain)?;
        if numbers.is_empty() {
            return Ok(BTreeMap::new());
        }

        let heights: Vec<u64> = numbers.collect();
        let mut headers = BTreeMap::new();
        let mut fallback_heights: Vec<u64> = Vec::new();

        let mut chunks: Vec<_> = heights.chunks(BLOCK_HEADER_BATCH_MAX_CALLS).collect();
        // One extra wave after a size rejection. Both waves share the same concurrency
        // bound, including when several original chunks are rejected together.
        for wave in 0..2 {
            if !self.is_json_rpc_batch_supported(chain) {
                fallback_heights.extend(chunks.into_iter().flatten().copied());
                break;
            }
            let mut smaller = Vec::new();
            let chunks_ref = chunks.as_slice();
            let mut stream = stream::iter(0..chunks_ref.len())
                .map(|idx| async move {
                    let chunk = chunks_ref.get(idx).copied().unwrap_or_default();
                    let result = self.execute_header_batch_chunk(chain, chunk).await;
                    (chunk, result)
                })
                .buffer_unordered(PREFETCH_MAX_CONCURRENT_BATCHES);

            while let Some((chunk, result)) = stream.next().await {
                match result? {
                    HeaderChunkOutcome::Completed(part) => headers.extend(part),
                    HeaderChunkOutcome::Oversized if wave == 0 && chunk.len() > 2 => {
                        // Up to four requests. Even full chunks fit in 8 KiB at 64 calls.
                        smaller.extend(chunk.chunks(chunk.len().div_ceil(4).max(2)));
                    }
                    HeaderChunkOutcome::Oversized => fallback_heights.extend_from_slice(chunk),
                    HeaderChunkOutcome::BatchUnsupported { partial, remaining } => {
                        self.disable_json_rpc_batch(chain);
                        headers.extend(partial);
                        fallback_heights.extend(remaining);
                    }
                }
            }
            if smaller.is_empty() {
                break;
            }
            drop(stream);
            chunks = smaller;
        }

        if !fallback_heights.is_empty() {
            let mut single_stream = stream::iter(fallback_heights)
                .map(|num| async move {
                    let maybe_block: Option<Block> = retry_pinned_read(|| {
                        self.request(
                            chain,
                            "eth_getBlockByNumber",
                            (BlockNumberOrTag::Number(num), false),
                        )
                    })
                    .await?;
                    Ok::<(u64, Option<SnapshotHeader>), RpcError>((
                        num,
                        maybe_block.map(|blk| snapshot_header(chain, &blk.header)),
                    ))
                })
                .buffer_unordered(PREFETCH_SINGLE_FALLBACK_CONCURRENCY);

            while let Some(item_res) = single_stream.next().await {
                match item_res {
                    Ok((num, Some(hdr))) => {
                        headers.insert(num, hdr);
                    }
                    Ok((_, None)) => {}
                    Err(err) => {
                        drop(single_stream);
                        return Err(err);
                    }
                }
            }
        }

        Ok(headers)
    }

    async fn execute_header_batch_chunk(
        &self,
        chain: Chain,
        initial: &[u64],
    ) -> Result<HeaderChunkOutcome, RpcError> {
        const METHOD: &str = "eth_getBlockByNumber";
        let failed = |detail| RpcError::RpcCallFailed {
            chain,
            method: METHOD,
            detail,
        };
        let client = self.client_for(chain)?;
        let mut pending: Vec<u64> = initial.to_vec();
        let mut collected: BTreeMap<u64, SnapshotHeader> = BTreeMap::new();

        for attempt in 0..=MAX_TRANSIENT_READ_RETRIES {
            let lag_delay = Duration::from_millis(50 * (u64::from(attempt) + 1));
            let mut batch = client.new_batch();
            let mut waiters: Vec<(u64, Waiter<Option<Block>>)> = Vec::with_capacity(pending.len());
            for &num in &pending {
                let waiter = batch
                    .add_call::<_, Option<Block>>(METHOD, &(BlockNumberOrTag::Number(num), false))
                    .map_err(|err| failed(err.to_string()))?;
                waiters.push((num, waiter));
            }

            // Keep the Alloy error and its source chain for transport classification. Release
            // the permit before backing off, then rebuild only the still-pending calls.
            let sent = {
                let _permit = self
                    .rpc_semaphore
                    .acquire()
                    .await
                    .map_err(|e| failed(format!("rpc concurrency semaphore closed: {e}")))?;
                batch.send().await
            };
            if let Err(err) = sent {
                let rpc_err = failed(err.to_string());
                // Only split a rejected first POST, before collecting any replies or
                // spending the shared transient retry budget for this chunk.
                if attempt == 0
                    && err
                        .as_transport_err()
                        .and_then(|transport| transport.as_http_error())
                        .is_some_and(|http| http.status == 413)
                    && rpc_err.is_payload_limit()
                {
                    return Ok(HeaderChunkOutcome::Oversized);
                }
                if is_batch_fallback_error(&rpc_err) {
                    return Ok(HeaderChunkOutcome::BatchUnsupported {
                        partial: collected,
                        remaining: pending,
                    });
                }
                if attempt == MAX_TRANSIENT_READ_RETRIES {
                    return Err(rpc_err);
                }
                let delay = if rpc_err.can_retry_pinned_read() {
                    lag_delay
                } else if let Some(kind) = classify_transient_transport_detail(
                    RpcFailureLayer::from_alloy_error(&err),
                    &format_error_chain(&err),
                ) {
                    self.transient_retry_delay(kind, attempt)
                } else {
                    return Err(rpc_err);
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                continue;
            }

            let mut retry_next: Vec<u64> = Vec::new();
            for (pos, (num, waiter)) in waiters.into_iter().enumerate() {
                match waiter.await {
                    Ok(Some(blk)) => {
                        collected.insert(num, snapshot_header(chain, &blk.header));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        let rpc_err = failed(err.to_string());
                        if is_batch_fallback_error(&rpc_err) {
                            let mut remaining = retry_next;
                            remaining.extend_from_slice(pending.get(pos..).unwrap_or_default());
                            return Ok(HeaderChunkOutcome::BatchUnsupported {
                                partial: collected,
                                remaining,
                            });
                        }
                        if attempt < MAX_TRANSIENT_READ_RETRIES && rpc_err.can_retry_pinned_read() {
                            retry_next.push(num);
                        } else {
                            return Err(rpc_err);
                        }
                    }
                }
            }

            if retry_next.is_empty() {
                return Ok(HeaderChunkOutcome::Completed(collected));
            }
            pending = retry_next;
            tokio::time::sleep(lag_delay).await;
        }

        Err(failed(format!(
            "exhausted retries for {} block-header batch items",
            pending.len()
        )))
    }

    async fn dispatch_account_state_batch(
        &self,
        client: &RpcClient,
        chain: Chain,
        params: &(Address, BlockId),
    ) -> Result<AccountStateBatchOutcome, BatchAccountError> {
        let mut batch = client.new_batch();
        let bal_waiter = batch
            .add_call::<_, U256>("eth_getBalance", params)
            .map_err(|err| {
                BatchAccountError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getBalance",
                    detail: format_error_chain(&err),
                })
            })?;
        let code_waiter = batch
            .add_call::<_, AlloyBytes>("eth_getCode", params)
            .map_err(|err| {
                BatchAccountError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getCode",
                    detail: format_error_chain(&err),
                })
            })?;
        let nonce_waiter = batch
            .add_call::<_, U64>("eth_getTransactionCount", params)
            .map_err(|err| {
                BatchAccountError::Rpc(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getTransactionCount",
                    detail: format_error_chain(&err),
                })
            })?;

        let _permit = self.rpc_semaphore.acquire().await.map_err(|e| {
            BatchAccountError::Rpc(RpcError::RpcCallFailed {
                chain,
                method: "eth_getBalance+eth_getCode+eth_getTransactionCount",
                detail: format!("rpc concurrency semaphore closed: {e}"),
            })
        })?;
        match batch.send().await {
            Ok(()) => Ok(AccountStateBatchOutcome::Sent {
                bal_waiter,
                code_waiter,
                nonce_waiter,
            }),
            Err(err) => Ok(AccountStateBatchOutcome::SendFailed {
                layer: RpcFailureLayer::from_alloy_error(&err),
                detail: format_error_chain(&err),
            }),
        }
    }

    /// Executes an EIP-1898 block-hash-pinned `eth_call`. Identical in-flight calls share
    /// successes, explicit execution reverts and definite noncanonical responses. Other
    /// failures let the next waiter retry. Completed results are never cached.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`] on canonicality failure or [`RpcError::RpcCallFailed`]
    /// on upstream or execution revert error.
    pub async fn eth_call_pinned(
        &self,
        header: &SnapshotHeader,
        target: Address,
        calldata: Bytes,
    ) -> Result<Bytes, RpcError> {
        let key = CoalesceReadKey {
            chain: header.chain,
            block_hash: header.block_hash,
            target,
            calldata: Bytes::clone(&calldata),
        };

        let (cell, mut cleanup_guard) = if let Some(existing) = self
            .read_coalescer
            .read_async(&key, |_, v| Arc::clone(v))
            .await
        {
            (existing, None)
        } else {
            let fresh = Arc::new(OnceCell::new());
            if self
                .read_coalescer
                .insert_async(key.clone(), Arc::clone(&fresh))
                .await
                .is_ok()
            {
                let guard = CoalesceCleanupGuard {
                    map: &self.read_coalescer,
                    key: Some(&key),
                    cell: Arc::clone(&fresh),
                };
                (fresh, Some(guard))
            } else {
                let cell = self
                    .read_coalescer
                    .read_async(&key, |_, v| Arc::clone(v))
                    .await
                    .unwrap_or(fresh);
                (cell, None)
            }
        };

        let result = cell
            .get_or_try_init(|| async {
                let result = self.read_call_flight(header, target, calldata).await;
                // Detach before publishing to waiters. Keep the drop guard armed across
                // this await in case the initializer is cancelled during removal.
                let _ = self
                    .read_coalescer
                    .remove_if_async(&key, |v| Arc::ptr_eq(v, &cell))
                    .await;
                result
            })
            .await;

        if let Some(guard) = cleanup_guard.as_mut() {
            let _ = guard.key.take();
        }

        result
            .and_then(|outcome| {
                outcome.clone().map_err(|detail| RpcError::RpcCallFailed {
                    chain: header.chain,
                    method: "eth_call",
                    detail,
                })
            })
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))
    }

    async fn read_call_flight(
        &self,
        header: &SnapshotHeader,
        target: Address,
        calldata: Bytes,
    ) -> Result<Result<Bytes, String>, RpcError> {
        let params = (
            call_transaction(target, calldata),
            header.eip1898_block_id(),
        );
        let client = self.client_for(header.chain)?;
        retry_pinned_read(|| async {
            match self
                .request_with_client_and_permit::<_, AlloyBytes>(
                    &client,
                    header.chain,
                    "eth_call",
                    &params,
                    PermitTier::Standard,
                )
                .await
            {
                Ok(bytes) => Ok(Ok(bytes.0)),
                Err(failure) => {
                    if failure.definite_call_failure
                        && !failure.error.can_retry_pinned_read()
                        && let RpcError::RpcCallFailed { detail, .. } = failure.error
                    {
                        return Ok(Err(detail));
                    }
                    Err(failure.error)
                }
            }
        })
        .await
    }

    /// Executes a call with its full transaction context at a canonical block hash.
    ///
    /// Returns execution reverts as outcomes, with the node's revert bytes when present.
    /// Each request is sent independently so the caller, value, and other transaction fields
    /// remain part of the observation.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::UnconfiguredChain`] for an unconfigured chain,
    /// [`RpcError::ReorgDetected`] for canonicality failures, or
    /// [`RpcError::RpcCallFailed`] for transport or other upstream failures.
    pub async fn eth_call_pinned_request(
        &self,
        chain: Chain,
        block_hash: B256,
        request: TransactionRequest,
    ) -> Result<PinnedCallOutcome, RpcError> {
        let block = BlockId::Hash(RpcBlockHash::from_hash(block_hash, Some(true)));
        let client = self.client_for(chain)?;
        let params = (request, block);
        retry_pinned_read(|| async {
            for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
                let permit =
                    self.rpc_semaphore
                        .acquire()
                        .await
                        .map_err(|e| RpcError::RpcCallFailed {
                            chain,
                            method: "eth_call",
                            detail: format!("rpc concurrency semaphore closed: {e}"),
                        })?;
                let result: Result<AlloyBytes, _> = client.request("eth_call", &params).await;
                drop(permit);
                match result {
                    Ok(bytes) => return Ok(PinnedCallOutcome::Success(bytes.0)),
                    Err(error) => {
                        if let Some(response) = error.as_error_resp()
                            && (response.code == 3
                                || response
                                    .message
                                    .to_ascii_lowercase()
                                    .contains("execution reverted"))
                        {
                            let data = response
                                .try_data_as::<AlloyBytes>()
                                .and_then(Result::ok)
                                .unwrap_or_default();
                            return Ok(PinnedCallOutcome::Reverted(data.0));
                        }
                        let detail = format_error_chain(&error);
                        if attempt < MAX_TRANSIENT_READ_RETRIES
                            && let Some(kind) = classify_transient_transport_detail(
                                RpcFailureLayer::from_alloy_error(&error),
                                &detail,
                            )
                        {
                            let delay = self.transient_retry_delay(kind, attempt);
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                            continue;
                        }
                        return Err(RpcError::RpcCallFailed {
                            chain,
                            method: "eth_call",
                            detail,
                        });
                    }
                }
            }
            Err(RpcError::RpcCallFailed {
                chain,
                method: "eth_call",
                detail: String::from("transient RPC retry loop exhausted"),
            })
        })
        .await
        .map_err(|err| err.map_pinned_canonicality(chain, block_hash))
    }

    /// Executes an archive-tier `eth_call` pinned explicitly to historical `block_number`
    /// (`SPEC-08 §4.3`, routed by `erpc` to verified Tier-A archive upstreams).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] if the historical call fails.
    pub async fn eth_call_archive(
        &self,
        chain: Chain,
        block_number: u64,
        target: Address,
        calldata: Bytes,
    ) -> Result<Bytes, RpcError> {
        self.raw_eth_call(
            chain,
            target,
            calldata,
            BlockId::Number(BlockNumberOrTag::Number(block_number)),
        )
        .await
    }

    /// Executes `Multicall3.aggregate3` calls pinned to `header`'s EIP-1898 block hash.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] or [`RpcError::MulticallDecode`].
    pub async fn multicall3_pinned(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(header.chain, header.eip1898_block_id(), calls, None)
            .await
    }

    /// Tries one JSON-RPC array of identical small `Multicall3` reads, one per
    /// EIP-1898 pin. The returned slots are in header order, including errors.
    /// Returns `None` if the request cannot be batched or the gateway rejects
    /// the whole array. The caller can then use [`Self::multicall3_pinned`].
    pub async fn try_multicall3_pinned_batch(
        &self,
        headers: &[SnapshotHeader],
        calls: &[MulticallRequest],
    ) -> Option<Vec<Result<Vec<MulticallResult>, RpcError>>> {
        self.try_multicall3_pinned_batch_in(headers, calls, None)
            .await
    }

    fn pinned_batch_chain(
        &self,
        headers: &[SnapshotHeader],
        calls: &[MulticallRequest],
    ) -> Option<Chain> {
        let chain = headers.first()?.chain;
        if headers.len() < 2
            || headers.len() > MAX_JSON_RPC_BATCH_ITEMS
            || headers.iter().any(|h| h.chain != chain)
            || !self.is_json_rpc_batch_supported(chain)
            || calls.is_empty()
            || calls.len().saturating_mul(headers.len())
                > crate::multicall::MAX_MULTICALL_BATCH_SIZE
            || crate::multicall::estimated_aggregate3_calldata_bytes(calls)
                .saturating_mul(headers.len())
                > crate::multicall::MAX_MULTICALL_CALLDATA_BYTES
        {
            return None;
        }
        Some(chain)
    }

    /// Like [`Self::try_multicall3_pinned_batch`], with optional shared
    /// backpressure for the remaining batches after a successful probe.
    pub async fn try_multicall3_pinned_batch_in(
        &self,
        headers: &[SnapshotHeader],
        calls: &[MulticallRequest],
        window: Option<&PinnedBatchWindow>,
    ) -> Option<Vec<Result<Vec<MulticallResult>, RpcError>>> {
        const METHOD: &str = "eth_call";
        let chain = self.pinned_batch_chain(headers, calls)?;
        let client = self.client_for(chain).ok()?;
        let tx = call_transaction(MULTICALL3_ADDRESS, encode_with_suffix(calls, &[]));
        let reports = self.pinned_pressure.get(chain_slot(chain))?;
        let (slots, finished) = self.pinned_slots.get(chain_slot(chain))?;
        let mut attempt = 0;
        loop {
            // Admission precedes both array construction and RPC permits.
            let admission = match window {
                Some(w) => Some(w.acquire(reports, slots, attempt).await?),
                None => None,
            };

            let mut batch = client.new_batch();
            let mut waiters = Vec::with_capacity(headers.len());
            for header in headers {
                waiters.push(
                    batch
                        .add_call::<_, AlloyBytes>(METHOD, &(&tx, header.eip1898_block_id()))
                        .ok()?,
                );
            }
            let sent = {
                let _permit = self.rpc_semaphore.acquire().await.ok()?;
                batch.send().await
            };
            if let Some(permits) = admission {
                drop(permits);
                finished.notify_waiters();
            }
            let Err(error) = sent else {
                match self
                    .collect_pinned_multicalls(headers, calls, waiters, window)
                    .await
                {
                    Ok(results) => {
                        if let Some(w) = window {
                            w.answered.store(true, Ordering::Relaxed);
                        }
                        return Some(results);
                    }
                    // After a clean probe, retry an unanswered or uniformly
                    // rate-limited array once. Never replay partial results.
                    Err(BatchRefusal::Retryable) if attempt == 0 => {
                        let w = window?;
                        // Allow the wider wave time to drain before this one retry.
                        let delay = self.transient_retry_delay(TransientRetryKind::BackedOff, 1);
                        w.back_off_unanswered(delay, slots, finished).await;
                        attempt += 1;
                        continue;
                    }
                    Err(_) => {
                        if let Some(w) = window {
                            w.close();
                        }
                        return None;
                    }
                }
            };
            let detail = format_error_chain(&error);
            let layer = RpcFailureLayer::from_alloy_error(&error);
            let mapped = RpcError::RpcCallFailed {
                chain,
                method: METHOD,
                detail,
            }
            .map_pinned_canonicality(chain, headers.first()?.block_hash);
            let RpcError::RpcCallFailed { ref detail, .. } = mapped else {
                // An unassigned whole-array canonicality failure invalidates
                // every observation; never retry it as a batching failure.
                return Some(
                    headers
                        .iter()
                        .map(|h| {
                            Err(RpcError::ReorgDetected {
                                chain,
                                expected: h.block_hash,
                                observed: B256::ZERO,
                            })
                        })
                        .collect(),
                );
            };
            let Some(delay) = self.read_retry_delay(chain, METHOD, attempt, layer, detail) else {
                if let Some(w) = window {
                    w.close();
                }
                return None;
            };
            if !delay.is_zero() {
                if let Some(w) = window {
                    w.reduce(delay);
                }
                tokio::time::sleep(delay).await;
            }
            attempt += 1;
        }
    }

    async fn collect_pinned_multicalls(
        &self,
        headers: &[SnapshotHeader],
        calls: &[MulticallRequest],
        waiters: Vec<Waiter<AlloyBytes>>,
        window: Option<&PinnedBatchWindow>,
    ) -> Result<Vec<Result<Vec<MulticallResult>, RpcError>>, BatchRefusal> {
        let mut limited = 0;
        let mut all_missing = true;
        let mut results = Vec::with_capacity(headers.len());
        let mut retry = Vec::new();
        let mut all_rejected = true;
        for (header, waiter) in headers.iter().zip(waiters) {
            self.telemetry.inc_multicall_chunks();
            let result = match waiter.await {
                Ok(raw) => {
                    all_rejected = false;
                    decode_aggregate3_output_bytes(&raw.0, calls.len()).inspect(|_| {
                        self.telemetry.add_multicall_calls(calls.len());
                    })
                }
                Err(error) => {
                    let mapped = RpcError::RpcCallFailed {
                        chain: header.chain,
                        method: "eth_call",
                        detail: format_error_chain(&error),
                    }
                    .map_pinned_canonicality(header.chain, header.block_hash);
                    all_rejected &= is_batch_fallback_error(&mapped);
                    // Alloy marks missing response IDs as recoverable transport failures.
                    all_missing &= matches!(&error, alloy_json_rpc::RpcError::Transport(kind) if kind.recoverable());
                    if let RpcError::RpcCallFailed { ref detail, .. } = mapped {
                        let transient = classify_transient_transport_detail(
                            RpcFailureLayer::from_alloy_error(&error),
                            detail,
                        );
                        if transient == Some(TransientRetryKind::BackedOff)
                            && error.as_error_resp().is_some_and(|e| e.code == 429)
                            && !is_batch_fallback_error(&mapped)
                            && !mapped.is_multicall_splittable()
                        {
                            limited += 1;
                        }
                        if detail
                            .to_ascii_lowercase()
                            .contains("missing response for request")
                            || mapped.can_retry_pinned_read()
                            || mapped.is_multicall_splittable()
                            || transient.is_some()
                        {
                            retry.push((results.len(), header));
                        }
                    }
                    Err(mapped)
                }
            };
            results.push(result);
        }
        if all_rejected {
            return Err(if all_missing {
                BatchRefusal::Retryable
            } else {
                BatchRefusal::Rejected
            });
        }
        // A gateway may attach a 429 to every ID. Use the same bounded
        // recovery as an anonymous throttle instead of launching one
        // unpaced single request per pin. Probes keep their usual fallback.
        if window.is_some() && limited == headers.len() {
            return Err(BatchRefusal::Retryable);
        }
        for (idx, header) in retry {
            if let Some(slot) = results.get_mut(idx) {
                *slot = self.multicall3_pinned(header, calls).await;
            }
        }
        Ok(results)
    }

    /// Executes partitioned `Multicall3.aggregate3` sub-batches pinned to `header`'s EIP-1898
    /// block hash with bounded chunk concurrency (`max_concurrency.clamp(1, MAX_MULTICALL_CONCURRENCY)`),
    /// preserving exact 1:1 result ordering with `calls` and iterative halving on upstream gas or
    /// payload limits.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::ReorgDetected`], [`RpcError::RpcCallFailed`], or
    /// [`RpcError::MulticallDecode`].
    pub async fn multicall3_pinned_concurrent(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
        max_concurrency: usize,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id_concurrent(
            header.chain,
            header.eip1898_block_id(),
            calls,
            None,
            max_concurrency,
        )
        .await
    }

    /// Checks the block number, timestamp and parent hash returned by every pinned sub-batch.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::BlockContextMismatch`] if a context probe reverts or disagrees with
    /// the header, or a transport or decoding error if the aggregate fails.
    pub async fn multicall3_pinned_checked(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(header.chain, header.eip1898_block_id(), calls, Some(header))
            .await
    }

    /// Executes partitioned `Multicall3.aggregate3` sub-batches with per-chunk block context
    /// verification and bounded chunk concurrency (`max_concurrency.clamp(1, MAX_MULTICALL_CONCURRENCY)`),
    /// preserving exact 1:1 result ordering with `calls`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::BlockContextMismatch`] if any sub-batch's context probe reverts or
    /// disagrees with `header`, or [`RpcError::ReorgDetected`] / [`RpcError::RpcCallFailed`] /
    /// [`RpcError::MulticallDecode`] on upstream or decoding failure.
    pub async fn multicall3_pinned_checked_concurrent(
        &self,
        header: &SnapshotHeader,
        calls: &[MulticallRequest],
        max_concurrency: usize,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id_concurrent(
            header.chain,
            header.eip1898_block_id(),
            calls,
            Some(header),
            max_concurrency,
        )
        .await
    }

    /// Executes batched `Multicall3.aggregate3` calls at an archive historical `block_number`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::RpcCallFailed`] or [`RpcError::MulticallDecode`].
    pub async fn multicall3_archive(
        &self,
        chain: Chain,
        block_number: u64,
        calls: &[MulticallRequest],
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id(
            chain,
            BlockId::Number(BlockNumberOrTag::Number(block_number)),
            calls,
            None,
        )
        .await
    }

    async fn multicall3_at_block_id(
        &self,
        chain: Chain,
        block_id: BlockId,
        calls: &[MulticallRequest],
        context: Option<&SnapshotHeader>,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        self.multicall3_at_block_id_concurrent(
            chain,
            block_id,
            calls,
            context,
            DEFAULT_MULTICALL_CONCURRENCY,
        )
        .await
    }

    async fn multicall3_at_block_id_concurrent(
        &self,
        chain: Chain,
        block_id: BlockId,
        calls: &[MulticallRequest],
        context: Option<&SnapshotHeader>,
        max_concurrency: usize,
    ) -> Result<Vec<MulticallResult>, RpcError> {
        if calls.is_empty() {
            return Ok(Vec::new());
        }
        let checks = context.map(block_context_calls);
        let suffix = checks.as_ref().map_or(&[][..], |probes| probes.as_slice());
        let batches = partition_with_suffix(calls, suffix);
        let concurrency = max_concurrency.clamp(1, MAX_MULTICALL_CONCURRENCY);

        let mut current_wave: Vec<(usize, usize)> = Vec::with_capacity(batches.len());
        let mut cursor = 0_usize;
        for batch in batches {
            current_wave.push((cursor, batch.len()));
            cursor = cursor.saturating_add(batch.len());
        }

        let learned_max_calls = AtomicUsize::new(usize::MAX);
        let mut completed: Vec<(usize, Vec<MulticallResult>)> =
            Vec::with_capacity(current_wave.len());

        // Breadth-first concurrent wave executor (zero recursion, zero `Box::pin`):
        // every split wave dispatches `(offset, len)` ranges concurrently via `buffer_unordered`,
        // shares a learned safe chunk ceiling across sibling slices so later chunks pre-split
        // without repeating doomed RPCs, and restores exact 1:1 input ordering via slice offsets.
        while !current_wave.is_empty() {
            let cap = learned_max_calls.load(Ordering::Acquire);
            let mut dispatch_wave: Vec<(usize, usize)> = Vec::with_capacity(current_wave.len());
            for (offset, len) in current_wave {
                if len == 0 {
                    continue;
                }
                if len > cap {
                    push_balanced_multicall_splits(offset, len, cap, &mut dispatch_wave);
                } else {
                    dispatch_wave.push((offset, len));
                }
            }

            let mut next_wave: Vec<(usize, usize)> = Vec::new();
            let learned_ref = &learned_max_calls;
            let mut wave_stream = stream::iter(dispatch_wave)
                .map(|(offset, len)| async move {
                    let observed_cap = learned_ref.load(Ordering::Acquire);
                    if len > observed_cap {
                        return Ok::<MulticallWaveOutcome, RpcError>(
                            MulticallWaveOutcome::PreSplit { offset, len },
                        );
                    }
                    let slice = calls
                        .get(offset..offset.saturating_add(len))
                        .unwrap_or_default();
                    self.execute_multicall_wave_item(
                        chain,
                        block_id,
                        offset,
                        slice,
                        context,
                        suffix,
                        learned_ref,
                    )
                    .await
                })
                .buffer_unordered(concurrency);

            while let Some(item) = wave_stream.next().await {
                match item {
                    Ok(MulticallWaveOutcome::Completed { offset, results }) => {
                        completed.push((offset, results));
                    }
                    Ok(MulticallWaveOutcome::Split { offset, len }) => {
                        let mid = len / 2;
                        let right_len = len.saturating_sub(mid);
                        if mid > 0 {
                            next_wave.push((offset, mid));
                        }
                        if right_len > 0 {
                            next_wave.push((offset.saturating_add(mid), right_len));
                        }
                    }
                    Ok(MulticallWaveOutcome::PreSplit { offset, len }) => {
                        next_wave.push((offset, len));
                    }
                    Err(err) => {
                        drop(wave_stream);
                        return Err(err);
                    }
                }
            }

            next_wave.sort_unstable_by_key(|&(offset, _)| offset);
            current_wave = next_wave;
        }

        if completed.len() == 1
            && let Some((_, single)) = completed.pop()
        {
            return Ok(single);
        }
        completed.sort_unstable_by_key(|&(offset, _)| offset);
        let mut all_results = Vec::with_capacity(calls.len());
        for (_, mut batch_res) in completed {
            all_results.append(&mut batch_res);
        }
        Ok(all_results)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal Multicall3 wave executor threading borrowed slice, context probes, and shared learned cap"
    )]
    async fn execute_multicall_wave_item(
        &self,
        chain: Chain,
        block_id: BlockId,
        offset: usize,
        slice: &[MulticallRequest],
        context: Option<&SnapshotHeader>,
        suffix: &[MulticallRequest],
        learned_max_calls: &AtomicUsize,
    ) -> Result<MulticallWaveOutcome, RpcError> {
        let calldata = encode_with_suffix(slice, suffix);
        self.telemetry.inc_multicall_chunks();
        match self
            .raw_eth_call(chain, MULTICALL3_ADDRESS, calldata, block_id)
            .await
        {
            Ok(raw) => {
                let mut decoded = decode_aggregate3_output_bytes(&raw, slice.len() + suffix.len())?;
                if let Some(header) = context {
                    verify_block_context(header, decoded.get(slice.len()..).unwrap_or_default())?;
                    decoded.truncate(slice.len());
                }
                self.telemetry.add_multicall_calls(slice.len());
                Ok(MulticallWaveOutcome::Completed {
                    offset,
                    results: decoded,
                })
            }
            Err(err) if slice.len() > 1 && err.is_multicall_splittable() => {
                self.telemetry.inc_multicall_splits();
                let next_cap = slice.len().div_ceil(2).max(1);
                learned_max_calls.fetch_min(next_cap, Ordering::AcqRel);
                tracing::debug!(
                    %chain,
                    split_from = slice.len(),
                    learned_cap = next_cap,
                    reason = %err,
                    "splitting Multicall3 batch after upstream size limit"
                );
                Ok(MulticallWaveOutcome::Split {
                    offset,
                    len: slice.len(),
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Scans `eth_getLogs` across `[req.from_block, req.to_block]` using pipelined dynamic-AIMD
    /// chunk sizing and bounded JSON-RPC array batching with automatic single-request fallback,
    /// isolating local dense bursts without freezing the global chunk size.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`], [`RpcError::ChunkLimitExhausted`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_logs_adaptive(&self, req: &LogScanRequest) -> Result<Vec<Log>, RpcError> {
        let max_chunk = req.effective_max_chunk_size()?;
        let cursor = AdaptiveRangeCursor::with_max_chunk_size(
            req.from_block,
            req.to_block,
            req.initial_chunk_size,
            max_chunk,
        )?;
        // Build Alloy's filter sets directly, without temporary vectors.
        let filter = Filter {
            address: req.addresses.iter().copied().collect(),
            topics: req.topics.each_ref().map(|topic| {
                let values = topic.as_deref().unwrap_or_default();
                values.iter().copied().collect()
            }),
            ..Filter::default()
        };
        self.get_logs_with_filter(req.chain, filter, cursor).await
    }

    /// Scans the filter's emitters and topics through the pinned header and rechecks its hash.
    ///
    /// The explicit range replaces any block selection in the filter.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`] if the range is reversed, a read error when querying
    /// logs fails, or [`RpcError::ReorgDetected`] if the pinned header has changed.
    pub async fn get_logs_range_checked(
        &self,
        header: &SnapshotHeader,
        mut filter: Filter,
        from_block: u64,
    ) -> Result<Vec<Log>, RpcError> {
        if from_block > header.block_number {
            return Err(RpcError::InvalidRange(format!(
                "from_block ({from_block}) > header.block_number ({})",
                header.block_number
            )));
        }
        let logs = if from_block == header.block_number {
            filter.block_option = FilterBlockOption::AtBlockHash(header.block_hash);
            retry_pinned_read(|| {
                self.request::<_, Vec<Log>>(header.chain, "eth_getLogs", (&filter,))
            })
            .await
            .map_err(|err| err.map_pinned_canonicality(header.chain, header.block_hash))?
        } else {
            let cursor = AdaptiveRangeCursor::new(
                from_block,
                header.block_number,
                DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS,
            )?;
            self.get_logs_with_filter(header.chain, filter, cursor)
                .await?
        };
        let invalid_log = || RpcError::BlockContextMismatch {
            chain: header.chain,
            block: header.block_number,
            detail: "log has missing or out-of-range block identity",
        };
        let mut observed_blocks: BTreeMap<u64, B256> = BTreeMap::new();
        for log in &logs {
            let number = log.block_number.ok_or_else(invalid_log)?;
            let hash = log
                .block_hash
                .filter(|hash| !hash.is_zero())
                .ok_or_else(invalid_log)?;
            if log.removed || !(from_block..=header.block_number).contains(&number) {
                return Err(invalid_log());
            }
            if number == header.block_number && hash != header.block_hash {
                return Err(RpcError::ReorgDetected {
                    chain: header.chain,
                    expected: header.block_hash,
                    observed: hash,
                });
            }
            if header.block_number > 0
                && number == header.block_number - 1
                && hash != header.parent_hash
            {
                return Err(RpcError::ReorgDetected {
                    chain: header.chain,
                    expected: header.parent_hash,
                    observed: hash,
                });
            }
            if let Some(&prev_hash) = observed_blocks.get(&number) {
                if prev_hash != hash {
                    return Err(RpcError::ReorgDetected {
                        chain: header.chain,
                        expected: prev_hash,
                        observed: hash,
                    });
                }
            } else {
                observed_blocks.insert(number, hash);
            }
        }
        self.verify_header_canonical(header).await?;
        let parent_checked_floor = header.block_number.saturating_sub(1);
        let chain = header.chain;
        let mut checks = stream::iter(
            observed_blocks
                .into_iter()
                .take_while(move |&(number, _)| number < parent_checked_floor),
        )
        .map(|(number, hash)| async move {
            let canonical = self
                .fetch_snapshot_header_uncached(chain, BlockNumberOrTag::Number(number))
                .await?;
            if canonical.block_hash != hash {
                return Err(RpcError::ReorgDetected {
                    chain,
                    expected: canonical.block_hash,
                    observed: hash,
                });
            }
            Ok(())
        })
        .buffer_unordered(DEFAULT_CODE_BATCH_CONCURRENCY);

        while let Some(result) = checks.next().await {
            if let Err(err) = result {
                drop(checks);
                return Err(err);
            }
        }
        Ok(logs)
    }

    async fn request_eth_logs_once(
        &self,
        chain: Chain,
        filter: &Filter,
    ) -> Result<Vec<Log>, RpcError> {
        self.request_with_permit::<_, Vec<Log>>(
            chain,
            "eth_getLogs",
            (filter,),
            PermitTier::LogScan,
        )
        .await
    }

    async fn request_eth_logs(&self, chain: Chain, filter: &Filter) -> Result<Vec<Log>, RpcError> {
        let mut attempt = 0_u32;
        loop {
            let backoff_ms = match self.request_eth_logs_once(chain, filter).await {
                Err(RpcError::RpcCallFailed { ref detail, .. })
                    if is_log_rate_limit_error(detail) && attempt < 3 =>
                {
                    200_u64.saturating_mul(1_u64 << attempt)
                }
                Err(RpcError::RpcCallFailed { ref detail, .. })
                    if is_log_transient_timeout_error(detail) && attempt < 3 =>
                {
                    150_u64.saturating_mul(u64::from(attempt.saturating_add(1)))
                }
                other => return other,
            };
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            attempt = attempt.saturating_add(1);
        }
    }

    async fn get_logs_with_filter(
        &self,
        chain: Chain,
        mut filter: Filter,
        mut cursor: AdaptiveRangeCursor,
    ) -> Result<Vec<Log>, RpcError> {
        let mut logs = Vec::new();
        let mut initial_limit = None;
        let mut pipeline = cursor.needs_pipeline_at(cursor.current_chunk_size());
        while !pipeline {
            let Some((from, to)) = cursor.next_window() else {
                return Ok(logs);
            };
            filter.block_option = FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(from)),
                to_block: Some(BlockNumberOrTag::Number(to)),
            };
            match self.request_eth_logs(chain, &filter).await {
                Ok(mut page) => {
                    logs.append(&mut page);
                    cursor.on_success(to);
                }
                Err(RpcError::RpcCallFailed { detail, .. }) if is_log_limit_error(&detail) => {
                    // A hard range cap applies everywhere, so try the halved width first.
                    // For a possible density burst, seed the pipeline with the failed window
                    // so its lookahead starts past the burst without repeating this request.
                    let mut reduced = cursor;
                    let detail = reduced.reduce_after_limit(detail)?;
                    pipeline = cursor.needs_pipeline_at(reduced.current_chunk_size());
                    if pipeline && !is_block_range_hard_cap_error(&detail) {
                        initial_limit = Some(detail);
                        break;
                    }
                    cursor = reduced;
                }
                Err(error) => return Err(error),
            }
        }
        let scheduler = LogScanScheduler::from_cursor(
            cursor,
            initial_limit,
            LOG_SCAN_WINDOW_CONCURRENCY,
            LOG_SCAN_MAX_BATCH_SIZE,
        )?;
        self.get_logs_pipelined_aimd(chain, &filter, scheduler, logs)
            .await
    }

    async fn get_logs_pipelined_aimd(
        &self,
        chain: Chain,
        filter: &Filter,
        mut scheduler: LogScanScheduler,
        mut logs: Vec<Log>,
    ) -> Result<Vec<Log>, RpcError> {
        let mut completed_pages: Vec<(u64, Vec<Log>)> = Vec::new();
        let mut in_flight = FuturesUnordered::new();
        let mut backoff_until: Option<tokio::time::Instant> = None;

        let mut replayed = false;
        while !scheduler.is_done() {
            if let Some(deadline) = backoff_until {
                if tokio::time::Instant::now() >= deadline {
                    backoff_until = None;
                } else if in_flight.is_empty() {
                    tokio::time::sleep_until(deadline).await;
                    backoff_until = None;
                }
            }

            if backoff_until.is_none() {
                let batch_support = if self.is_json_rpc_batch_supported(chain) {
                    BatchSupport::Enabled
                } else {
                    BatchSupport::Disabled
                };
                while let Some(unit) = scheduler.next_work_unit(batch_support) {
                    in_flight.push(self.execute_log_work_unit(chain, filter, unit));
                }
            }

            let Some(outcome) = in_flight.next().await else {
                break;
            };
            // A lost reply is not evidence that the chain rejects arrays. Replay one
            // idempotent POST per scan, keeping the same in-flight scheduler slot.
            if !replayed
                && backoff_until.is_none()
                && self.is_json_rpc_batch_supported(chain)
                && let LogUnitOutcome::BatchDisconnected { windows } = outcome
            {
                replayed = true;
                in_flight.push(self.execute_log_work_unit(chain, filter, LogWorkUnit { windows }));
                continue;
            }
            let backoff_ms =
                self.apply_log_unit_outcome(chain, &mut scheduler, &mut completed_pages, outcome)?;
            if backoff_ms > 0 {
                let target = tokio::time::Instant::now() + Duration::from_millis(backoff_ms);
                backoff_until = Some(match backoff_until {
                    Some(existing) if existing > target => existing,
                    _ => target,
                });
            }
        }

        // Reassemble strictly in ascending block-window order so output is 100% bit-for-bit
        // identical to the sequential scanner regardless of response completion order.
        completed_pages.sort_unstable_by_key(|(from, _)| *from);
        let total_logs: usize = completed_pages.iter().map(|(_, page)| page.len()).sum();
        logs.reserve(total_logs);
        for (_, mut page) in completed_pages {
            logs.append(&mut page);
        }
        Ok(logs)
    }

    async fn execute_log_work_unit(
        &self,
        chain: Chain,
        template: &Filter,
        unit: LogWorkUnit,
    ) -> LogUnitOutcome {
        if unit.windows.len() <= 1 {
            let Some(window) = unit.windows.into_iter().next() else {
                return LogUnitOutcome::Items {
                    was_batch: LogUnitBatchKind::Single,
                    results: Vec::new(),
                };
            };
            let mut filter = copy_filter_criteria(template);
            filter.block_option = FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(window.from)),
                to_block: Some(BlockNumberOrTag::Number(window.to)),
            };
            let res = self.request_eth_logs_once(chain, &filter).await;
            return LogUnitOutcome::Items {
                was_batch: LogUnitBatchKind::Single,
                results: vec![(window, res)],
            };
        }

        let client = match self.client_for(chain) {
            Ok(client) => client,
            Err(err) => return LogUnitOutcome::Fatal(err),
        };
        let mut filter = copy_filter_criteria(template);
        let mut batch = client.new_batch();
        let mut waiters = Vec::with_capacity(unit.windows.len());
        for &w in &unit.windows {
            filter.block_option = FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(w.from)),
                to_block: Some(BlockNumberOrTag::Number(w.to)),
            };
            match batch.add_call::<_, Vec<Log>>("eth_getLogs", &(&filter,)) {
                Ok(waiter) => waiters.push((w, waiter)),
                Err(err) => {
                    return LogUnitOutcome::Fatal(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getLogs",
                        detail: err.to_string(),
                    });
                }
            }
        }

        let send_res = {
            let _log_permit = match self.log_scan_semaphore.acquire().await {
                Ok(permit) => permit,
                Err(err) => {
                    return LogUnitOutcome::Fatal(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getLogs",
                        detail: format!("log scan semaphore closed: {err}"),
                    });
                }
            };
            let _rpc_permit = match self.rpc_semaphore.acquire().await {
                Ok(permit) => permit,
                Err(err) => {
                    return LogUnitOutcome::Fatal(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getLogs",
                        detail: format!("rpc concurrency semaphore closed: {err}"),
                    });
                }
            };
            batch.send().await
        };

        if let Err(err) = send_res {
            if let alloy_json_rpc::RpcError::Transport(transport) = &err
                && !transport.is_http_error()
                && !transport.is_non_retryable()
                && matches!(
                    classify_transient_transport_detail(
                        RpcFailureLayer::Transport,
                        &format_error_chain(&err),
                    ),
                    Some(TransientRetryKind::ImmediateFirstEof)
                )
            {
                return LogUnitOutcome::BatchDisconnected {
                    windows: unit.windows,
                };
            }
            let detail = err.to_string();
            return classify_log_batch_send_error(chain, unit.windows, detail);
        }

        Self::collect_log_batch_waiters(chain, unit.windows, waiters).await
    }

    async fn collect_log_batch_waiters(
        chain: Chain,
        windows: Vec<BlockWindow>,
        waiters: Vec<(BlockWindow, Waiter<Vec<Log>>)>,
    ) -> LogUnitOutcome {
        let mut missing_id = false;
        let mut results = Vec::with_capacity(waiters.len());
        for (w, waiter) in waiters {
            let item_res = waiter.await.map_err(|err| {
                // Only a missing waiter qualifies. A node can return the same
                // text in an ordinary JSON-RPC error.
                let detail = err.to_string();
                if let Some(transport) = err.as_transport_err()
                    && transport.recoverable()
                    && detail.starts_with("missing response for request with ID ")
                {
                    missing_id = true;
                }
                RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getLogs",
                    detail,
                }
            });
            results.push((w, item_res));
        }
        // Require two matched IDs to rule out a single-object reply. Mixed errors
        // keep the existing batch rejection and item error precedence.
        if missing_id
            && results.len() >= 3
            && results.iter().filter(|(_, res)| res.is_err()).count() == 1
        {
            return LogUnitOutcome::BatchIncomplete { windows };
        }
        LogUnitOutcome::Items {
            was_batch: LogUnitBatchKind::Batch,
            results,
        }
    }

    fn apply_log_unit_outcome(
        &self,
        chain: Chain,
        scheduler: &mut LogScanScheduler,
        completed_pages: &mut Vec<(u64, Vec<Log>)>,
        outcome: LogUnitOutcome,
    ) -> Result<u64, RpcError> {
        match outcome {
            LogUnitOutcome::Fatal(err) => {
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                Err(err)
            }
            LogUnitOutcome::BatchDisconnected { windows }
            | LogUnitOutcome::BatchUnsupported { windows } => {
                self.disable_json_rpc_batch(chain);
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                scheduler.on_batch_unsupported(windows);
                Ok(0)
            }
            LogUnitOutcome::BatchPayloadLimit { windows } => {
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                scheduler.on_batch_payload_limit(windows);
                Ok(0)
            }
            LogUnitOutcome::BatchRateLimited { windows, detail } => {
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                scheduler.on_rate_limit(chain, windows, detail)
            }
            LogUnitOutcome::BatchTransientTimeout { windows, detail } => {
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                scheduler.on_transient_timeout(chain, windows, detail)
            }
            LogUnitOutcome::BatchIncomplete { windows } => {
                scheduler.on_unit_finished(UnitErrorFlag::HadError);
                if !scheduler.retry_incomplete_batch(&windows) {
                    self.disable_json_rpc_batch(chain);
                    scheduler.on_batch_unsupported(windows);
                }
                Ok(0)
            }
            LogUnitOutcome::Items { was_batch, results } => {
                self.apply_log_item_results(chain, scheduler, completed_pages, was_batch, results)
            }
        }
    }

    fn apply_log_item_results(
        &self,
        chain: Chain,
        scheduler: &mut LogScanScheduler,
        completed_pages: &mut Vec<(u64, Vec<Log>)>,
        was_batch: LogUnitBatchKind,
        results: Vec<(BlockWindow, Result<Vec<Log>, RpcError>)>,
    ) -> Result<u64, RpcError> {
        // Inspect all batch waiters before failing on an individual slot error: servers that parse
        // a JSON-RPC batch array as a single object with `id: 1` return `-32601` to waiter 0 while
        // sibling waiters receive `missing response for request with id N`.
        if matches!(was_batch, LogUnitBatchKind::Batch)
            && results.iter().any(|(_, res)| {
                matches!(
                    res,
                    Err(RpcError::RpcCallFailed { detail, .. })
                        if is_json_rpc_batch_unsupported_error(detail)
                )
            })
        {
            self.disable_json_rpc_batch(chain);
            scheduler.on_unit_finished(UnitErrorFlag::HadError);
            scheduler.on_batch_unsupported(results.into_iter().map(|(w, _)| w).collect());
            return Ok(0);
        }

        let mut unit_err = UnitErrorFlag::Clean;
        let mut rate_limited = Vec::new();
        let mut rate_detail = String::new();
        let mut timed_out = Vec::new();
        let mut timeout_detail = String::new();

        for (w, res) in results {
            match res {
                Ok(page) => {
                    let count = page.len();
                    if !page.is_empty() {
                        completed_pages.push((w.from, page));
                    }
                    scheduler.on_window_ok(w, count);
                }
                Err(RpcError::RpcCallFailed { detail, .. }) if is_log_rate_limit_error(&detail) => {
                    unit_err = UnitErrorFlag::HadError;
                    rate_detail = detail;
                    rate_limited.push(w);
                }
                Err(RpcError::RpcCallFailed { detail, .. }) if is_log_limit_error(&detail) => {
                    unit_err = UnitErrorFlag::HadError;
                    scheduler.on_window_limit_exceeded(w, detail)?;
                }
                Err(RpcError::RpcCallFailed { detail, .. })
                    if is_log_transient_timeout_error(&detail) =>
                {
                    unit_err = UnitErrorFlag::HadError;
                    timeout_detail = detail;
                    timed_out.push(w);
                }
                Err(err) => {
                    scheduler.on_unit_finished(UnitErrorFlag::HadError);
                    return Err(err);
                }
            }
        }

        scheduler.on_unit_finished(unit_err);
        let mut backoff_ms = 0_u64;
        if !rate_limited.is_empty() {
            backoff_ms =
                backoff_ms.max(scheduler.on_rate_limit(chain, rate_limited, rate_detail)?);
        }
        if !timed_out.is_empty() {
            backoff_ms =
                backoff_ms.max(scheduler.on_transient_timeout(chain, timed_out, timeout_detail)?);
        }
        Ok(backoff_ms)
    }

    /// Bounded pure-integer secant/interpolation search with midpoint fallback resolving the
    /// latest block header in `[low_block, high_block]` whose timestamp is `<= target_unix_secs`
    /// (`SPEC-08 §4.1`).
    ///
    /// Guarantees `O(log log N)` average RPC probes on steady block times and `O(log N)`
    /// worst-case probes on skewed or flat-timestamp plateaus while preserving exact tie-breaking
    /// (returning the highest block number on an equal-timestamp plateau).
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`], [`RpcError::BlockNotFound`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn resolve_block_by_timestamp(
        &self,
        chain: Chain,
        target_unix_secs: u64,
        mut low_block: u64,
        mut high_block: u64,
    ) -> Result<SnapshotHeader, RpcError> {
        if low_block > high_block {
            return Err(RpcError::InvalidRange(format!(
                "low_block ({low_block}) > high_block ({high_block})"
            )));
        }

        let (mut best, hi_hdr) = if low_block == high_block {
            let single = self
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(low_block))
                .await?;
            (single, single)
        } else {
            tokio::try_join!(
                self.fetch_snapshot_header(chain, BlockNumberOrTag::Number(low_block)),
                self.fetch_snapshot_header(chain, BlockNumberOrTag::Number(high_block)),
            )?
        };
        if best.timestamp > target_unix_secs {
            return Err(RpcError::BlockNotFound {
                chain,
                selector: format!(
                    "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                    best.timestamp
                ),
            });
        }
        if hi_hdr.timestamp <= target_unix_secs {
            return Ok(hi_hdr);
        }

        let mut low_ts = best.timestamp;
        let mut high_ts = hi_hdr.timestamp;
        let mut strategy = TimestampProbeStrategy::Secant;

        while high_block - low_block > 1 {
            let old_span = high_block - low_block;
            let old_low_ts = low_ts;
            if matches!(strategy, TimestampProbeStrategy::Midpoint) && old_span >= 4 {
                let probe_count = if old_span > TIMESTAMP_WIDE_SPAN_THRESHOLD {
                    TIMESTAMP_WIDE_MIDPOINT_PROBES
                } else {
                    TIMESTAMP_NARROW_MIDPOINT_PROBES
                };
                let probes = k_ary_midpoint_timestamp_probes(low_block, high_block, probe_count);
                let results = self
                    .fetch_snapshot_headers_by_number(chain, &probes)
                    .await?;

                for (probe, res) in probes.into_iter().zip(results) {
                    let hdr = res?.ok_or_else(|| RpcError::BlockNotFound {
                        chain,
                        selector: format!("{:?}", BlockNumberOrTag::Number(probe)),
                    })?;
                    if hdr.timestamp <= target_unix_secs {
                        low_ts = hdr.timestamp;
                        best = hdr;
                        low_block = probe;
                    } else {
                        high_ts = hdr.timestamp;
                        high_block = probe;
                        break;
                    }
                }
            } else {
                let probe = next_timestamp_probe(
                    low_block,
                    high_block,
                    low_ts,
                    high_ts,
                    target_unix_secs,
                    strategy,
                );
                let hdr = self
                    .fetch_snapshot_header(chain, BlockNumberOrTag::Number(probe))
                    .await?;
                if hdr.timestamp <= target_unix_secs {
                    low_ts = hdr.timestamp;
                    best = hdr;
                    low_block = probe;
                } else {
                    high_ts = hdr.timestamp;
                    high_block = probe;
                }
            }
            // A first exact secant hit may leave most of the interval above it.
            // Keep secant for one more step to check its successor. If the timestamp
            // repeats, the ordinary midpoint fallback still handles the plateau.
            if strategy == TimestampProbeStrategy::Secant
                && old_low_ts < target_unix_secs
                && low_ts == target_unix_secs
            {
                continue;
            }
            let new_span = high_block - low_block;
            // Fall back to midpoint whenever a probe shrinks the interval by less than 25%, and
            // remain in Midpoint while pinned on a confirmed equal-timestamp plateau.
            strategy = if u128::from(new_span) * 4 > u128::from(old_span) * 3
                || (matches!(strategy, TimestampProbeStrategy::Midpoint)
                    && low_ts == target_unix_secs)
            {
                TimestampProbeStrategy::Midpoint
            } else {
                TimestampProbeStrategy::Secant
            };
        }

        Ok(best)
    }

    async fn raw_eth_call(
        &self,
        chain: Chain,
        target: Address,
        calldata: Bytes,
        block_id: BlockId,
    ) -> Result<Bytes, RpcError> {
        let params = (call_transaction(target, calldata), block_id);
        let read = async || {
            self.request::<_, AlloyBytes>(chain, "eth_call", &params)
                .await
        };
        let bytes = if let BlockId::Hash(rpc_hash) = block_id {
            retry_pinned_read(read)
                .await
                .map_err(|err| err.map_pinned_canonicality(chain, rpc_hash.block_hash))?
        } else {
            read().await?
        };
        Ok(bytes.0)
    }
}

fn call_transaction(target: Address, calldata: Bytes) -> TransactionRequest {
    TransactionRequest::default()
        .to(target)
        .input(TransactionInput::new(AlloyBytes::from(calldata)))
}

#[derive(Clone, Copy)]
enum HeaderLookupKey {
    ByHash(B256),
    ByNumber(u64),
}

enum BatchCallError {
    BatchUnsupported,
    Rpc(RpcError),
}

/// A wide batch reserves bulk capacity after its last probe is admitted.
/// A failed probe rules out widening even while an earlier probe is pending.
/// A batch still waiting for a probe must not block the queue it needs to enter.
struct ReceiptRetryBatch<'a> {
    client: &'a ErpcClient,
    chain: Chain,
    probes_remaining: Option<AtomicUsize>,
}

impl<'a> ReceiptRetryBatch<'a> {
    fn new(client: &'a ErpcClient, chain: Chain, len: usize) -> Self {
        Self {
            client,
            chain,
            probes_remaining: (len > RECEIPT_RETRY_PROBES)
                .then(|| AtomicUsize::new(RECEIPT_RETRY_PROBES)),
        }
    }

    async fn probe_slot(
        &self,
    ) -> Result<tokio::sync::SemaphorePermit<'_>, tokio::sync::AcquireError> {
        let probes = &self.client.receipt_probe_semaphore;
        loop {
            let slot = probes.acquire().await?;
            // Subscribe before checking demand so a concurrent drop cannot be missed.
            let idle = self.client.receipt_bulk_idle.notified();
            if self.client.receipt_wide_batches.load(Ordering::SeqCst) == 0 {
                return Ok(slot);
            }
            drop(slot);
            // Leave two slots for bulk work, but only while that demand lasts.
            tokio::select! {
                biased;
                result = probes.acquire_many(1 + u32::from(RECEIPT_BULK_RESERVE)) => {
                    let mut permits = result?;
                    drop(permits.split(usize::from(RECEIPT_BULK_RESERVE)));
                    return Ok(permits);
                }
                () = idle => {}
            }
        }
    }

    async fn read(&self, hash: B256, idx: usize) -> Result<SnapshotHeader, RpcError> {
        let closed = |err| RpcError::RpcCallFailed {
            chain: self.chain,
            method: "eth_getBlockByHash",
            detail: format!("receipt header retry semaphore closed: {err}"),
        };
        let _phase = if idx >= RECEIPT_RETRY_PROBES {
            self.client
                .receipt_bulk_semaphore
                .acquire()
                .await
                .map_err(closed)?
        } else {
            let slot = self.probe_slot().await.map_err(closed)?;
            // Protect the handoff before the last probe can return its slot.
            if let Some(remaining) = &self.probes_remaining
                && remaining.fetch_sub(1, Ordering::Relaxed) == 1
            {
                self.client
                    .receipt_wide_batches
                    .fetch_add(1, Ordering::SeqCst);
            }
            slot
        };
        let _permit = self
            .client
            .receipt_retry_semaphore
            .acquire()
            .await
            .map_err(closed)?;
        let result = self.client.fetch_block_by_hash(self.chain, hash).await;
        // Undo admission when a probe fails. Only the transition from zero
        // releases the reserve, even if both probes fail before Drop.
        if idx < RECEIPT_RETRY_PROBES
            && result.is_err()
            && let Some(remaining) = &self.probes_remaining
            && remaining.fetch_add(1, Ordering::Relaxed) == 0
        {
            self.release_bulk_reserve();
        }
        result
    }

    fn release_bulk_reserve(&self) {
        if self
            .client
            .receipt_wide_batches
            .fetch_sub(1, Ordering::SeqCst)
            == 1
        {
            self.client.receipt_bulk_idle.notify_waiters();
        }
    }
}

impl Drop for ReceiptRetryBatch<'_> {
    fn drop(&mut self) {
        if let Some(remaining) = &mut self.probes_remaining
            && *remaining.get_mut() == 0
        {
            self.release_bulk_reserve();
        }
    }
}

type ValidatedReceiptBatch = (
    BTreeMap<B256, Option<CanonicalReceipt>>,
    Vec<(B256, TransactionReceipt, B256, u64)>,
    Vec<B256>,
    Vec<u64>,
);

fn validate_raw_receipt_batch(
    chain: Chain,
    raw_receipts: Vec<(B256, Option<TransactionReceipt>)>,
) -> Result<ValidatedReceiptBatch, RpcError> {
    let mut results: BTreeMap<B256, Option<CanonicalReceipt>> = BTreeMap::new();
    let mut found_receipts: Vec<(B256, TransactionReceipt, B256, u64)> = Vec::new();
    let mut unique_block_hashes: BTreeSet<B256> = BTreeSet::new();
    let mut unique_block_numbers: BTreeSet<u64> = BTreeSet::new();

    for (tx_hash, maybe_receipt) in raw_receipts {
        let Some(receipt) = maybe_receipt else {
            results.insert(tx_hash, None);
            continue;
        };
        let invalid = |detail| RpcError::InvalidReceipt {
            chain,
            tx_hash,
            detail,
        };
        if receipt.transaction_hash != tx_hash {
            return Err(invalid("returned transaction hash differs from request"));
        }
        let block_hash = receipt
            .block_hash
            .filter(|hash| !hash.is_zero())
            .ok_or_else(|| invalid("missing block hash"))?;
        let block_number = receipt
            .block_number
            .ok_or_else(|| invalid("missing block number"))?;
        unique_block_hashes.insert(block_hash);
        unique_block_numbers.insert(block_number);
        found_receipts.push((tx_hash, receipt, block_hash, block_number));
    }

    Ok((
        results,
        found_receipts,
        unique_block_hashes.into_iter().collect(),
        unique_block_numbers.into_iter().collect(),
    ))
}

fn record_header_lookup_response<E: fmt::Display>(
    chain: Chain,
    key: HeaderLookupKey,
    response: Result<Option<Block>, E>,
    headers_by_hash: &mut BTreeMap<B256, SnapshotHeader>,
    live_by_number: &mut BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
    retry_hashes: &mut Vec<B256>,
) -> Result<(), BatchCallError> {
    match (key, response) {
        (HeaderLookupKey::ByHash(hash), Ok(Some(blk))) => {
            if blk.header.hash != hash {
                return Err(BatchCallError::Rpc(RpcError::ReorgDetected {
                    chain,
                    expected: hash,
                    observed: blk.header.hash,
                }));
            }
            headers_by_hash.insert(hash, snapshot_header(chain, &blk.header));
        }
        (HeaderLookupKey::ByHash(hash), Ok(None)) => {
            return Err(BatchCallError::Rpc(RpcError::BlockNotFound {
                chain,
                selector: format!("{hash}"),
            }));
        }
        (HeaderLookupKey::ByHash(hash), Err(err)) => {
            let detail = err.to_string();
            if is_json_rpc_batch_unsupported_error(&detail) {
                return Err(BatchCallError::BatchUnsupported);
            }
            let rpc_err = RpcError::RpcCallFailed {
                chain,
                method: "eth_getBlockByHash",
                detail,
            };
            if rpc_err.can_retry_pinned_read() {
                retry_hashes.push(hash);
            } else {
                return Err(BatchCallError::Rpc(
                    rpc_err.map_pinned_canonicality(chain, hash),
                ));
            }
        }
        (HeaderLookupKey::ByNumber(num), Ok(Some(blk))) => {
            live_by_number.insert(num, Ok(snapshot_header(chain, &blk.header)));
        }
        (HeaderLookupKey::ByNumber(num), Ok(None)) => {
            live_by_number.insert(
                num,
                Err(RpcError::BlockNotFound {
                    chain,
                    selector: format!("{:?}", BlockNumberOrTag::Number(num)),
                }),
            );
        }
        (HeaderLookupKey::ByNumber(num), Err(err)) => {
            let detail = err.to_string();
            if is_json_rpc_batch_unsupported_error(&detail) {
                return Err(BatchCallError::BatchUnsupported);
            }
            live_by_number.insert(
                num,
                Err(RpcError::RpcCallFailed {
                    chain,
                    method: "eth_getBlockByNumber",
                    detail,
                }),
            );
        }
    }
    Ok(())
}

enum BatchAccountError {
    BatchUnsupported,
    Rpc(RpcError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogUnitBatchKind {
    Single,
    Batch,
}

enum LogUnitOutcome {
    Items {
        was_batch: LogUnitBatchKind,
        results: Vec<(BlockWindow, Result<Vec<Log>, RpcError>)>,
    },
    BatchDisconnected {
        windows: Vec<BlockWindow>,
    },
    BatchUnsupported {
        windows: Vec<BlockWindow>,
    },
    BatchPayloadLimit {
        windows: Vec<BlockWindow>,
    },
    BatchRateLimited {
        windows: Vec<BlockWindow>,
        detail: String,
    },
    BatchTransientTimeout {
        windows: Vec<BlockWindow>,
        detail: String,
    },
    BatchIncomplete {
        windows: Vec<BlockWindow>,
    },
    Fatal(RpcError),
}

enum AccountStateBatchOutcome {
    Sent {
        bal_waiter: Waiter<U256>,
        code_waiter: Waiter<AlloyBytes>,
        nonce_waiter: Waiter<U64>,
    },
    SendFailed {
        layer: RpcFailureLayer,
        detail: String,
    },
}

enum BatchChunkError {
    BatchUnsupported,
    PayloadTooLarge,
    Rpc(RpcError),
}

async fn ready_code(rx: &mut watch::Receiver<CodeFlightState>) -> Option<Bytes> {
    let state = rx
        .wait_for(|state| !matches!(state, CodeFlightState::Pending))
        .await
        .ok()?;
    match &*state {
        CodeFlightState::Ready(bytes) => Some(Bytes::clone(bytes)),
        _ => None,
    }
}

enum CodeBatchOutcome {
    Single(Address, Bytes),
    Resolved(Vec<(Address, Bytes)>),
    Split(Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>),
    Stopped,
}

struct CodeBatchBudget {
    permits: Semaphore,
    stopped: Notify,
}

impl CodeBatchBudget {
    fn new(concurrency: usize) -> Self {
        Self {
            permits: Semaphore::new(concurrency),
            stopped: Notify::new(),
        }
    }

    fn is_closed(&self) -> bool {
        self.permits.is_closed()
    }

    fn close(&self) {
        self.permits.close();
        self.stopped.notify_waiters();
    }

    async fn rpc_permit<'a>(
        &self,
        slots: &'a Semaphore,
        chain: Chain,
    ) -> Result<Option<tokio::sync::SemaphorePermit<'a>>, RpcError> {
        self.while_open(slots.acquire())
            .await
            .transpose()
            .map_err(|err| RpcError::RpcCallFailed {
                chain,
                method: "eth_getCode",
                detail: format!("rpc concurrency semaphore closed: {err}"),
            })
    }

    async fn wait_to_retry(&self, delay: Duration) -> bool {
        if delay.is_zero() {
            return !self.is_closed();
        }
        self.while_open(tokio::time::sleep(delay)).await.is_some()
    }

    // A permit wait or retry delay cannot reveal a reorg. Only race those waits
    // against shutdown, never the request or its response once dispatched.
    async fn while_open<F: Future>(&self, wait: F) -> Option<F::Output> {
        let stopped = self.stopped.notified();
        if self.permits.is_closed() {
            return None;
        }
        tokio::select! {
            biased;
            () = stopped => None,
            value = wait => Some(value),
        }
    }
}

// Stop admission on the first failure. Only a reorg can end the drain early.
// Disjoint chunks are sorted by address, so their first keys give a stable order
// even when the corresponding HTTP requests finish in the opposite order.
fn record_code_failure(
    budget: &CodeBatchBudget,
    failure: &mut Option<(Address, RpcError)>,
    first: Address,
    err: RpcError,
) -> Result<(), RpcError> {
    if matches!(err, RpcError::ReorgDetected { .. }) {
        return Err(err);
    }
    budget.close();
    if failure.as_ref().is_none_or(|(prev, _)| first < *prev) {
        *failure = Some((first, err));
    }
    Ok(())
}

enum MulticallWaveOutcome {
    Completed {
        offset: usize,
        results: Vec<MulticallResult>,
    },
    Split {
        offset: usize,
        len: usize,
    },
    PreSplit {
        offset: usize,
        len: usize,
    },
}

fn split_owned_chunks<T>(items: Vec<T>, chunk_size: usize) -> Vec<Vec<T>> {
    let cap = chunk_size.max(1);
    let chunk_count = items.len().div_ceil(cap);
    if chunk_count == 1 {
        return vec![items];
    }

    // Move each leader once. Splitting off the remaining tail repeatedly would
    // copy it and leave each preceding chunk holding the entire old allocation.
    let mut items = items.into_iter();
    (0..chunk_count)
        .map(|_| items.by_ref().take(cap).collect())
        .collect()
}

fn push_balanced_multicall_splits(
    mut offset: usize,
    len: usize,
    max_calls: usize,
    out: &mut Vec<(usize, usize)>,
) {
    if len == 0 {
        return;
    }
    let cap = max_calls.max(1);
    let parts = len.div_ceil(cap).max(1);
    let base = len / parts;
    let extra = len % parts;
    for idx in 0..parts {
        let take = base.saturating_add(usize::from(idx < extra));
        if take > 0 {
            out.push((offset, take));
            offset = offset.saturating_add(take);
        }
    }
}

fn is_batch_payload_limit(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    [
        "batch too large",
        "max batch size",
        "too many requests in batch",
        "-32005",
        "payload too large",
        "entity too large",
        "request too large",
        "response size exceeded",
        "response too large",
        "http error 413",
        "status code 413",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn classify_log_batch_send_error(
    chain: Chain,
    windows: Vec<BlockWindow>,
    detail: String,
) -> LogUnitOutcome {
    if is_log_rate_limit_error(&detail) {
        return LogUnitOutcome::BatchRateLimited { windows, detail };
    }
    if is_json_rpc_batch_unsupported_error(&detail) {
        return LogUnitOutcome::BatchUnsupported { windows };
    }
    if is_log_limit_error(&detail) {
        return LogUnitOutcome::BatchPayloadLimit { windows };
    }
    if is_log_transient_timeout_error(&detail) {
        return LogUnitOutcome::BatchTransientTimeout { windows, detail };
    }
    let lower = detail.to_ascii_lowercase();
    if lower.contains("401")
        || lower.contains("403")
        || lower.contains("connection refused")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
    {
        return LogUnitOutcome::Fatal(RpcError::RpcCallFailed {
            chain,
            method: "eth_getLogs",
            detail,
        });
    }
    // Any other batch-transport rejection (e.g. abrupt connection reset on JSON array payload)
    // falls back cleanly to single requests; if the upstream is genuinely down, the single
    // request fails closed immediately.
    LogUnitOutcome::BatchUnsupported { windows }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PrefetchRpcItem {
    Balance(Address),
    Code(Address),
    Nonce(Address),
    Storage(Address, U256),
}

enum PrefetchWaiter {
    Balance(Address, Waiter<U256>),
    Code(Address, Waiter<AlloyBytes>),
    Nonce(Address, Waiter<U64>),
    Storage(Address, U256, Waiter<B256>),
}

#[derive(Default)]
struct PrefetchChunkResults {
    balances: BTreeMap<Address, U256>,
    codes: BTreeMap<Address, Bytes>,
    nonces: BTreeMap<Address, u64>,
    storage: BTreeMap<(Address, U256), B256>,
}

impl PrefetchChunkResults {
    fn merge(&mut self, other: Self) {
        self.balances.extend(other.balances);
        self.codes.extend(other.codes);
        self.nonces.extend(other.nonces);
        self.storage.extend(other.storage);
    }
}

enum PrefetchChunkOutcome {
    Stopped,
    Completed(PrefetchChunkResults),
    Fallback {
        reason: PrefetchFallback,
        partial: PrefetchChunkResults,
        remaining: Vec<PrefetchRpcItem>,
    },
}

enum PrefetchFallback {
    ReduceWidth,
    PayloadLimit,
    BatchUnsupported,
}

// Only replica lag can retry within the current batch (Ok(None)). Check for terminal
// failures before interpreting the broad batch and size markers in an error message.
fn prefetch_fallback(err: RpcError, attempt: u64) -> Result<Option<PrefetchFallback>, RpcError> {
    let RpcError::RpcCallFailed { ref detail, .. } = err else {
        return Err(err);
    };
    if detail.to_ascii_lowercase().contains("revert") {
        return Err(err);
    }
    if is_batch_fallback_error(&err) {
        // The unsupported-array heuristic also matches "batch too large" and "max batch size".
        return Ok(Some(
            if err.is_payload_limit() || is_batch_payload_limit(detail) {
                PrefetchFallback::PayloadLimit
            } else {
                PrefetchFallback::BatchUnsupported
            },
        ));
    }
    if attempt < 4 && err.can_retry_pinned_read() {
        return Ok(None);
    }
    Err(err)
}

enum PrefetchSingleValue {
    Balance(Address, U256),
    Code(Address, Bytes),
    Nonce(Address, u64),
    Storage(Address, U256, B256),
}

enum AccessListChunkOutcome {
    Completed(Vec<(usize, AccessList)>),
    BatchUnsupported {
        partial: Vec<(usize, AccessList)>,
        remaining: Vec<usize>,
    },
}

enum HeaderChunkOutcome {
    Oversized,
    Completed(BTreeMap<u64, SnapshotHeader>),
    BatchUnsupported {
        partial: BTreeMap<u64, SnapshotHeader>,
        remaining: Vec<u64>,
    },
}

fn is_batch_fallback_error(err: &RpcError) -> bool {
    if err.is_payload_limit() {
        return true;
    }
    matches!(
        err,
        RpcError::RpcCallFailed { detail, .. } if is_json_rpc_batch_unsupported_error(detail)
    )
}

fn is_method_unsupported_detail(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    [
        "-32601",
        "-32004",
        "method not found",
        "method not supported",
        "method is not supported",
        "method not available",
        "method is not available",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn classify_batch_send_error(
    chain: Chain,
    method: &'static str,
    detail: String,
) -> BatchChunkError {
    classify_batch_error(RpcError::RpcCallFailed {
        chain,
        method,
        detail,
    })
}

fn classify_batch_error(rpc_err: RpcError) -> BatchChunkError {
    if let RpcError::RpcCallFailed { ref detail, .. } = rpc_err {
        if is_batch_payload_limit(detail) || rpc_err.is_payload_limit() {
            return BatchChunkError::PayloadTooLarge;
        }
        if is_json_rpc_batch_unsupported_error(detail) {
            return BatchChunkError::BatchUnsupported;
        }
    }
    BatchChunkError::Rpc(rpc_err)
}

fn is_json_rpc_batch_unsupported_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    // Includes `-32601` / `method not found`: single-request-only proxies/servers that parse a
    // JSON-RPC array `[...]` as an object with empty `method` and default `id: 1` return `-32601`
    // for the first waiter. Falling back to single calls recovers seamlessly on such endpoints,
    // while genuinely unsupported methods still fail closed with the same `-32601` on fallback.
    [
        "expected a sequence",
        "invalid type: map",
        "missing response for request with id",
        "batch",
        "deserialization",
        "missing field",
        "incorrect call context",
        "invalid request",
        "-32600",
        "-32601",
        "-32602",
        "method not found",
        "http error 400",
        "http error 405",
        "400 bad request",
        "status code 400",
        "405 method not allowed",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn copy_filter_criteria(template: &Filter) -> Filter {
    let mut filter = Filter::new();
    let addresses: Vec<Address> = template.address.iter().copied().collect();
    if !addresses.is_empty() {
        filter = filter.address(addresses);
    }
    let t0: Vec<B256> = template.topics[0].iter().copied().collect();
    if !t0.is_empty() {
        filter = filter.event_signature(t0);
    }
    let t1: Vec<B256> = template.topics[1].iter().copied().collect();
    if !t1.is_empty() {
        filter = filter.topic1(t1);
    }
    let t2: Vec<B256> = template.topics[2].iter().copied().collect();
    if !t2.is_empty() {
        filter = filter.topic2(t2);
    }
    let t3: Vec<B256> = template.topics[3].iter().copied().collect();
    if !t3.is_empty() {
        filter = filter.topic3(t3);
    }
    filter
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceSearchOutcome {
    Candidate(u64),
    FallbackLinear,
    NonMonotonic,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimestampProbeStrategy {
    Secant,
    Midpoint,
}

fn k_ary_nonce_probes(lo: u64, hi: u64, probe_count: usize) -> Vec<u64> {
    let span = hi.saturating_sub(lo);
    if span == 0 || probe_count == 0 {
        return Vec::new();
    }
    let max_probes = u64::try_from(probe_count).unwrap_or(u64::MAX);
    if span <= max_probes {
        return (lo..hi).collect();
    }
    let partitions = u128::from(max_probes).saturating_add(1);
    let span_u128 = u128::from(span);
    let upper = hi.saturating_sub(1);
    let mut probes = Vec::with_capacity(probe_count);
    for idx in 1..=max_probes {
        let offset = u64::try_from((span_u128 * u128::from(idx)) / partitions).unwrap_or(0);
        let candidate = lo.saturating_add(offset).clamp(lo, upper);
        if probes.last() != Some(&candidate) {
            probes.push(candidate);
        }
    }
    probes
}

fn k_ary_midpoint_timestamp_probes(
    low_block: u64,
    high_block: u64,
    probe_count: usize,
) -> Vec<u64> {
    let span = high_block.saturating_sub(low_block);
    if span <= 1 || probe_count == 0 {
        return Vec::new();
    }
    let inner_lo = low_block.saturating_add(1);
    let inner_hi = high_block.saturating_sub(1);
    let max_probes = u64::try_from(probe_count).unwrap_or(1);
    let partitions = u128::from(max_probes).saturating_add(1);
    let span_u128 = u128::from(span);
    let mut probes = Vec::with_capacity(probe_count);
    for idx in 1..=max_probes {
        let offset = u64::try_from((span_u128 * u128::from(idx)) / partitions).unwrap_or(span / 2);
        let candidate = low_block.saturating_add(offset).clamp(inner_lo, inner_hi);
        if probes.last() != Some(&candidate) {
            probes.push(candidate);
        }
    }
    probes
}

fn next_timestamp_probe(
    low_block: u64,
    high_block: u64,
    low_ts: u64,
    high_ts: u64,
    target_unix_secs: u64,
    strategy: TimestampProbeStrategy,
) -> u64 {
    let span = high_block.saturating_sub(low_block);
    let mid = low_block.saturating_add(span / 2);
    if span <= 2 || matches!(strategy, TimestampProbeStrategy::Midpoint) {
        return mid;
    }
    if high_ts <= low_ts || target_unix_secs < low_ts || target_unix_secs > high_ts {
        return mid;
    }
    let ts_span = u128::from(high_ts - low_ts);
    let ts_offset = u128::from(target_unix_secs - low_ts);
    let block_span = u128::from(span);
    // `block_span * ts_offset <= (u64::MAX)^2 < u128::MAX`, so pure-integer multiplication never overflows.
    let offset = u64::try_from((block_span * ts_offset) / ts_span).unwrap_or(span / 2);
    low_block
        .saturating_add(offset)
        .clamp(low_block.saturating_add(1), high_block.saturating_sub(1))
}

fn scan_block_for_nonce(
    chain: Chain,
    height: u64,
    transactions: &[TransactionIdentity],
    from: Address,
    nonce: u64,
) -> Result<Option<B256>, RpcError> {
    let mut found = None;
    for tx in transactions {
        if tx.from != from || is_non_eoa_nonce_tx(chain, tx.kind) {
            continue;
        }
        let observed_nonce = tx.nonce.ok_or(RpcError::BlockContextMismatch {
            chain,
            block: height,
            detail: "missing sender transaction nonce",
        })?;
        if observed_nonce != U64::from(nonce) {
            continue;
        }
        if tx.hash.is_zero() || found.is_some() {
            return Err(RpcError::BlockContextMismatch {
                chain,
                block: height,
                detail: "invalid sender transaction identity",
            });
        }
        found = Some(tx.hash);
    }
    Ok(found)
}

fn is_tx_count_fallback_error(err: &RpcError) -> bool {
    let RpcError::RpcCallFailed {
        method: "eth_getTransactionCount",
        detail,
        ..
    } = err
    else {
        return false;
    };
    let lower = detail.to_ascii_lowercase();
    [
        "-32601",
        "-32602",
        "-32004",
        "method not found",
        "method not supported",
        "method is not supported",
        "method not available",
        "method is not available",
        "missing trie node",
        "pruned",
        "state not available",
        "historical state",
        "archive",
        "missing eip-1898",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_non_eoa_nonce_tx(chain: Chain, kind: U64) -> bool {
    match chain {
        Chain::Base | Chain::Optimism => kind == U64::from(0x7e_u8),
        // Arbitrum Nitro non-EOA-nonce system/deposit/contract/retryable tx types
        // (`core/types/arb_types.go`):
        // - 0x64: ArbitrumDepositTx (no Nonce field)
        // - 0x66: ArbitrumContractTx (RequestId, no Nonce field; aliased L1 contract)
        // - 0x68: ArbitrumRetryTx (ticket retry counter, not sender EOA nonce)
        // - 0x69: ArbitrumSubmitRetryableTx (RequestId, no Nonce field)
        // - 0x6a: ArbitrumInternalTx (ArbOS system tx, no Nonce field)
        // Notably 0x65 (ArbitrumUnsignedTx) carries & checks the sender's sequential EOA nonce
        // (`SkipNonceChecks = false`) and MUST NOT be excluded!
        Chain::ArbitrumOne => matches!(kind.to::<u64>(), 0x64 | 0x66 | 0x68 | 0x69 | 0x6a),
        Chain::EthereumMainnet => false,
    }
}

#[cfg(test)]
mod nonce_batch_concurrent_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use alloy_primitives::{Address, B256};
    use hpm_domain::Chain;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Barrier;
    use url::Url;

    use super::ErpcClient;
    use crate::guard::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use crate::types::{RpcError, SnapshotHeader};

    #[derive(Clone, Copy)]
    enum NonceMockMode {
        Normal,
        FailBatchUnsupported,
        FailNonRetryableOnAddr(Address),
        FailReorgOnAddr(Address),
        FailRetryPersistentlyOnAddr(Address),
    }

    struct NonceMockServer {
        nonces: BTreeMap<Address, u64>,
        transient_in_batch: BTreeSet<Address>,
        mode: NonceMockMode,
        batch_barrier: Option<Arc<Barrier>>,
        retry_barrier: Option<Arc<Barrier>>,
        slow_first_chunk: bool,
        batch_http_reqs: AtomicUsize,
        single_http_reqs: AtomicUsize,
    }

    impl NonceMockServer {
        fn new(nonces: BTreeMap<Address, u64>, mode: NonceMockMode) -> Self {
            Self {
                nonces,
                transient_in_batch: BTreeSet::new(),
                mode,
                batch_barrier: None,
                retry_barrier: None,
                slow_first_chunk: false,
                batch_http_reqs: AtomicUsize::new(0),
                single_http_reqs: AtomicUsize::new(0),
            }
        }
    }

    fn make_addr(idx: u16) -> Address {
        let mut raw = [0u8; 20];
        let bytes = idx.to_be_bytes();
        raw[0] = 0xAA;
        raw[18] = bytes[0];
        raw[19] = bytes[1];
        Address::from(raw)
    }

    fn sample_header() -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::Base,
            block_number: 25_000_000,
            block_hash: B256::repeat_byte(0x42),
            parent_hash: B256::repeat_byte(0x41),
            state_root: B256::repeat_byte(0x43),
            timestamp: 1_764_370_000,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: Some(0),
            prevrandao: Some(B256::repeat_byte(0x44)),
        }
    }

    async fn read_http_body(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = socket.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(tmp.get(..n)?);
            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos.saturating_add(4);
                header_end = Some(end);
                let headers = String::from_utf8_lossy(buf.get(..pos)?);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            if let Some(end) = header_end {
                let body_end = end.saturating_add(content_length);
                if buf.len() >= body_end {
                    return Some(buf.get(end..body_end)?.to_vec());
                }
            }
        }
        None
    }

    #[derive(Clone, Copy)]
    enum RequestShape {
        BatchItem,
        SingleCall,
    }

    fn respond_item(item: &Value, state: &NonceMockServer, shape: RequestShape) -> Value {
        let id = item.get("id").cloned().unwrap_or_else(|| json!(1));
        let addr = item
            .get("params")
            .and_then(Value::as_array)
            .and_then(|p| p.first())
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Address>().ok())
            .unwrap_or(Address::ZERO);
        if matches!(shape, RequestShape::BatchItem) {
            match state.mode {
                NonceMockMode::FailNonRetryableOnAddr(target) if target == addr => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "execution reverted" }
                    });
                }
                NonceMockMode::FailReorgOnAddr(target) if target == addr => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "block is not canonical" }
                    });
                }
                _ => {}
            }
            if state.transient_in_batch.contains(&addr) {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": "header not found" }
                });
            }
        } else if let NonceMockMode::FailRetryPersistentlyOnAddr(target) = state.mode
            && target == addr
        {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32000, "message": "internal archive failure" }
            });
        }
        let nonce = state.nonces.get(&addr).copied().unwrap_or(0);
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": format!("0x{nonce:x}")
        })
    }

    async fn spawn_nonce_mock(state: Arc<NonceMockServer>) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    while let Some(body) = read_http_body(&mut socket).await {
                        let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let resp = if let Value::Array(items) = &parsed {
                            let req_idx = st.batch_http_reqs.fetch_add(1, Ordering::Relaxed);
                            if matches!(st.mode, NonceMockMode::FailBatchUnsupported) {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": Value::Null,
                                    "error": {
                                        "code": -32600,
                                        "message": "batch requests are not supported"
                                    }
                                })
                            } else {
                                if let Some(barrier) = &st.batch_barrier {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        barrier.wait(),
                                    )
                                    .await;
                                }
                                if st.slow_first_chunk && req_idx == 0 {
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                                Value::Array(
                                    items
                                        .iter()
                                        .map(|item| {
                                            respond_item(item, &st, RequestShape::BatchItem)
                                        })
                                        .collect(),
                                )
                            }
                        } else {
                            st.single_http_reqs.fetch_add(1, Ordering::Relaxed);
                            if let Some(barrier) = &st.retry_barrier {
                                let _ =
                                    tokio::time::timeout(Duration::from_secs(5), barrier.wait())
                                        .await;
                            }
                            respond_item(&parsed, &st, RequestShape::SingleCall)
                        };
                        let payload = resp.to_string();
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        if socket.write_all(http_resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).expect("valid url");
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("erpc config");
        ErpcClient::new(cfg).expect("erpc client")
    }

    #[tokio::test]
    async fn multi_chunk_250_addrs_run_concurrently_and_merge_deterministically() {
        let mut expected = BTreeMap::new();
        let mut addrs = Vec::with_capacity(250);
        for idx in 1_u16..=250 {
            let addr = make_addr(idx);
            let nonce = u64::from(idx).saturating_mul(7);
            expected.insert(addr, nonce);
            addrs.push(addr);
        }
        let mut state = NonceMockServer::new(expected.clone(), NonceMockMode::Normal);
        state.batch_barrier = Some(Arc::new(Barrier::new(3)));
        state.slow_first_chunk = true;
        let state = Arc::new(state);
        let client = spawn_nonce_mock(Arc::clone(&state)).await;

        let got = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_transaction_counts_pinned_batch(&sample_header(), &addrs),
        )
        .await
        .expect("all 3 batch chunks must execute concurrently without barrier timeout")
        .expect("250-addr batch succeeds");

        assert_eq!(got, expected);
        assert_eq!(state.batch_http_reqs.load(Ordering::Relaxed), 3);
        assert_eq!(state.single_http_reqs.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn transient_retry_storm_24_addrs_pipelines_concurrently() {
        let mut expected = BTreeMap::new();
        let mut addrs = Vec::with_capacity(30);
        let mut transient = BTreeSet::new();
        for idx in 1_u16..=30 {
            let addr = make_addr(idx);
            expected.insert(addr, u64::from(idx).saturating_add(100));
            addrs.push(addr);
            if idx <= 24 {
                transient.insert(addr);
            }
        }
        let mut state = NonceMockServer::new(expected.clone(), NonceMockMode::Normal);
        state.transient_in_batch = transient;
        state.retry_barrier = Some(Arc::new(Barrier::new(24)));
        let state = Arc::new(state);
        let client = spawn_nonce_mock(Arc::clone(&state)).await;

        let got = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_transaction_counts_pinned_batch(&sample_header(), &addrs),
        )
        .await
        .expect("all 24 transient retries must run concurrently without barrier timeout")
        .expect("retry storm succeeds");

        assert_eq!(got, expected);
        assert_eq!(state.batch_http_reqs.load(Ordering::Relaxed), 1);
        assert_eq!(state.single_http_reqs.load(Ordering::Relaxed), 24);
    }

    #[tokio::test]
    async fn single_chunk_single_retry_and_duplicates_behave_identically() {
        // 1. Single-chunk direct fast path + single direct retry (<= 100 addrs, 1 retry).
        let mut expected_small = BTreeMap::new();
        let mut small_addrs = Vec::with_capacity(8);
        for idx in 1_u16..=8 {
            let addr = make_addr(idx);
            expected_small.insert(addr, u64::from(idx));
            small_addrs.push(addr);
        }
        let mut small_state = NonceMockServer::new(expected_small.clone(), NonceMockMode::Normal);
        small_state.transient_in_batch.insert(make_addr(4));
        let small_state = Arc::new(small_state);
        let small_client = spawn_nonce_mock(Arc::clone(&small_state)).await;
        let got_small = small_client
            .get_transaction_counts_pinned_batch(&sample_header(), &small_addrs)
            .await
            .expect("single-chunk single-retry succeeds");
        assert_eq!(got_small, expected_small);
        assert_eq!(small_state.batch_http_reqs.load(Ordering::Relaxed), 1);
        assert_eq!(small_state.single_http_reqs.load(Ordering::Relaxed), 1);

        // 2. Duplicate addresses across multi-chunk boundaries behave identically on public & internal paths.
        let mut expected_dup = BTreeMap::new();
        let mut dup_inputs = Vec::with_capacity(260);
        for idx in 1_u16..=120 {
            let addr = make_addr(idx);
            expected_dup.insert(addr, u64::from(idx).saturating_mul(3));
            dup_inputs.push(addr);
        }
        for idx in (1_u16..=120).rev() {
            dup_inputs.push(make_addr(idx));
        }
        for idx in 1_u16..=20 {
            dup_inputs.push(make_addr(idx));
        }
        let dup_state = Arc::new(NonceMockServer::new(
            expected_dup.clone(),
            NonceMockMode::Normal,
        ));
        let dup_client = spawn_nonce_mock(dup_state).await;
        let header = sample_header();
        let via_public = dup_client
            .get_transaction_counts_pinned_batch(&header, &dup_inputs)
            .await
            .expect("public batch deduplicates");
        let via_internal = dup_client
            .get_transaction_counts_pinned_batched(&header, &dup_inputs)
            .await
            .ok()
            .expect("internal batched multi-chunk handles duplicates identically");
        assert_eq!(via_public, expected_dup);
        assert_eq!(via_internal, expected_dup);
    }

    #[tokio::test]
    async fn fail_closed_error_propagation_and_batch_unsupported_fallback() {
        let mut expected = BTreeMap::new();
        let mut addrs = Vec::with_capacity(250);
        for idx in 1_u16..=250 {
            let addr = make_addr(idx);
            expected.insert(addr, u64::from(idx));
            addrs.push(addr);
        }
        let header = sample_header();

        // Non-retryable RPC error in chunk #2 propagates fail-closed.
        let err_rpc_client = spawn_nonce_mock(Arc::new(NonceMockServer::new(
            expected.clone(),
            NonceMockMode::FailNonRetryableOnAddr(make_addr(150)),
        )))
        .await;
        let err_rpc = err_rpc_client
            .get_transaction_counts_pinned_batch(&header, &addrs)
            .await
            .expect_err("non-retryable error must fail closed");
        assert!(
            matches!(err_rpc, RpcError::RpcCallFailed { .. }),
            "expected RpcCallFailed, got {err_rpc:?}"
        );

        // Canonicality error in chunk #3 maps to ReorgDetected fail-closed.
        let err_reorg_client = spawn_nonce_mock(Arc::new(NonceMockServer::new(
            expected.clone(),
            NonceMockMode::FailReorgOnAddr(make_addr(230)),
        )))
        .await;
        let err_reorg = err_reorg_client
            .get_transaction_counts_pinned_batch(&header, &addrs)
            .await
            .expect_err("canonicality error must fail closed");
        assert!(
            matches!(err_reorg, RpcError::ReorgDetected { .. }),
            "expected ReorgDetected, got {err_reorg:?}"
        );

        // Persistent error during concurrent retry storm fails closed.
        let mut retry_fail_state = NonceMockServer::new(
            expected.clone(),
            NonceMockMode::FailRetryPersistentlyOnAddr(make_addr(7)),
        );
        for idx in 1_u16..=10 {
            retry_fail_state.transient_in_batch.insert(make_addr(idx));
        }
        let retry_fail_client = spawn_nonce_mock(Arc::new(retry_fail_state)).await;
        let retry_slice = addrs.get(..20).expect("20 addrs");
        let err_retry = retry_fail_client
            .get_transaction_counts_pinned_batch(&header, retry_slice)
            .await
            .expect_err("failed concurrent retry must fail closed");
        assert!(
            matches!(err_retry, RpcError::RpcCallFailed { .. }),
            "expected RpcCallFailed from retry storm, got {err_retry:?}"
        );

        // Batch-unsupported response cleanly falls back to concurrent single calls.
        let fallback_state = Arc::new(NonceMockServer::new(
            expected.clone(),
            NonceMockMode::FailBatchUnsupported,
        ));
        let fallback_client = spawn_nonce_mock(Arc::clone(&fallback_state)).await;
        let small_slice = addrs.get(..12).expect("12 addrs");
        let got_fallback = fallback_client
            .get_transaction_counts_pinned_batch(&header, small_slice)
            .await
            .expect("batch-unsupported must fall back cleanly");
        assert_eq!(got_fallback.len(), 12);
        assert_eq!(fallback_state.single_http_reqs.load(Ordering::Relaxed), 12);
    }
}

fn snapshot_header(chain: Chain, header: &Header) -> SnapshotHeader {
    SnapshotHeader {
        chain,
        block_number: header.number,
        block_hash: header.hash,
        parent_hash: header.parent_hash,
        state_root: header.state_root,
        timestamp: header.timestamp,
        base_fee_per_gas: u128::from(header.base_fee_per_gas.unwrap_or(0)),
        excess_blob_gas: header.excess_blob_gas,
        prevrandao: Some(header.mix_hash),
    }
}

fn pinned_read_delays() -> impl Iterator<Item = Duration> {
    (1_u64..=3).map(|attempt| Duration::from_millis(250 * attempt))
}

async fn retry_pinned_read<T, Read>(mut read: impl FnMut() -> Read) -> Result<T, RpcError>
where
    Read: Future<Output = Result<T, RpcError>> + Send,
{
    for delay in pinned_read_delays() {
        match read().await {
            Err(error) if error.can_retry_pinned_read() => {
                tokio::time::sleep(delay).await;
            }
            result => return result,
        }
    }
    read().await
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use alloy_primitives::{Address, B256};
    use bytes::Bytes;
    use hpm_domain::Chain;
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use url::Url;

    use super::{
        CodeCacheKey, ErpcClient, MAX_CODE_JSON_RPC_BATCH_SIZE, NONCE_CONCURRENT_PROBE_COUNT,
        TIMESTAMP_NARROW_MIDPOINT_PROBES, TIMESTAMP_WIDE_MIDPOINT_PROBES, TimestampProbeStrategy,
        k_ary_midpoint_timestamp_probes, k_ary_nonce_probes, next_timestamp_probe,
        push_balanced_multicall_splits, split_owned_chunks,
    };
    use crate::guard::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};
    use crate::types::RpcError;

    fn unit_hash(height: u64) -> B256 {
        let mut raw = [0_u8; 32];
        raw[0] = 0xa5;
        let bytes = height.to_be_bytes();
        let mut i = 0_usize;
        while i < bytes.len() {
            if let (Some(dst), Some(src)) = (raw.get_mut(24 + i), bytes.get(i)) {
                *dst = *src;
            }
            i += 1;
        }
        B256::from(raw)
    }

    fn parse_hex_block(val: Option<&Value>) -> Option<u64> {
        let s = val.and_then(Value::as_str)?;
        u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
    }

    fn unit_rpc_result(id: &Value, result: &Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "result": result })
    }

    fn unit_rpc_error(id: &Value, code: i64, message: &str) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
    }

    fn unit_block_result(
        id: &Value,
        number: u64,
        timestamp: u64,
        hash: B256,
        parent_hash: B256,
        transactions: &Value,
    ) -> Value {
        unit_rpc_result(
            id,
            &json!({
                "number": format!("0x{number:x}"),
                "hash": hash,
                "parentHash": parent_hash,
                "nonce": "0x0000000000000000",
                "sha3Uncles": B256::ZERO,
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionsRoot": B256::ZERO,
                "stateRoot": B256::repeat_byte(0x22),
                "receiptsRoot": B256::ZERO,
                "miner": Address::ZERO,
                "difficulty": "0x0",
                "extraData": "0x",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x0",
                "timestamp": format!("0x{timestamp:x}"),
                "baseFeePerGas": "0x3b9aca00",
                "mixHash": B256::repeat_byte(0x33),
                "transactions": transactions,
                "uncles": []
            }),
        )
    }

    async fn spawn_unit_erpc<F, Fut>(chain: Chain, respond: F) -> (Url, Arc<AtomicUsize>)
    where
        F: Fn(Value, String, Vec<Value>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Value> + Send + 'static,
    {
        spawn_unit_erpc_post(chain, move |request| {
            let id = request.get("id").cloned().unwrap_or(Value::Null);
            let method = request
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let params = request
                .get("params")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let response = respond(id, method, params);
            async move { PostResponse::Json(response.await) }
        })
        .await
    }

    enum PostResponse {
        Json(Value),
        DropSocket,
        BatchTooLarge,
        TooManyRequests,
        ThrottledJson(Value),
    }

    // Respond to an entire POST, including JSON-RPC arrays and HTTP-level faults.
    async fn spawn_unit_erpc_post<F, Fut>(chain: Chain, respond: F) -> (Url, Arc<AtomicUsize>)
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = PostResponse> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let call_counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&call_counter);
        let respond = Arc::new(respond);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let counter = Arc::clone(&counter_clone);
                let respond = Arc::clone(&respond);
                tokio::spawn(async move {
                    let mut read = BufReader::new(&mut stream);
                    let mut line = String::new();
                    let mut content_length = None;
                    while let Ok(size) = read.read_line(&mut line).await {
                        if size == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse::<usize>().ok();
                        }
                        line.clear();
                    }
                    let Some(length) = content_length else {
                        return;
                    };
                    let mut body = vec![0_u8; length];
                    if read.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };
                    counter.fetch_add(1, Ordering::SeqCst);
                    let (status, response) = match respond(request).await {
                        PostResponse::Json(value) => ("200 OK", value.to_string()),
                        PostResponse::DropSocket => return,
                        PostResponse::BatchTooLarge => {
                            ("413 Payload Too Large", String::from("batch too large"))
                        }
                        PostResponse::TooManyRequests => ("429 Too Many Requests", String::new()),
                        PostResponse::ThrottledJson(value) => {
                            ("429 Too Many Requests", value.to_string())
                        }
                    };
                    let http_response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                        response.len()
                    );
                    let _ = stream.write_all(http_response.as_bytes()).await;
                });
            }
        });

        let url = Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            chain.chain_id().0
        ))
        .unwrap();
        (url, call_counter)
    }

    fn unit_client(chain: Chain, url: Url) -> ErpcClient {
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(chain, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        ErpcClient::new(config).unwrap()
    }

    #[test]
    fn k_ary_probe_helpers_are_strictly_ascending_unique_and_bounded() {
        for (lo, hi) in [
            (0_u64, 4_u64),
            (10, 14),
            (10, 25),
            (10, 26),
            (100, 5_100),
            (0, 1_000_000),
            (0, u64::MAX),
            (u64::MAX - 20, u64::MAX),
        ] {
            let probes = k_ary_nonce_probes(lo, hi, NONCE_CONCURRENT_PROBE_COUNT);
            assert!(!probes.is_empty(), "nonce probes must be non-empty");
            assert!(
                probes.len() <= NONCE_CONCURRENT_PROBE_COUNT,
                "nonce probes exceeded K"
            );
            for w in probes.windows(2) {
                if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                    assert!(a < b, "nonce probes must be strictly ascending: {a} >= {b}");
                }
            }
            for &p in &probes {
                assert!(p >= lo && p < hi, "nonce probe {p} outside {lo}..{hi}");
            }
        }

        for (lo, hi, k) in [
            (0_u64, 4_u64, TIMESTAMP_NARROW_MIDPOINT_PROBES),
            (10, 15, TIMESTAMP_NARROW_MIDPOINT_PROBES),
            (0, 50_000, TIMESTAMP_NARROW_MIDPOINT_PROBES),
            (0, 1_000_000, TIMESTAMP_WIDE_MIDPOINT_PROBES),
            (0, u64::MAX, TIMESTAMP_WIDE_MIDPOINT_PROBES),
        ] {
            let probes = k_ary_midpoint_timestamp_probes(lo, hi, k);
            assert!(!probes.is_empty(), "timestamp probes must be non-empty");
            assert!(probes.len() <= k, "timestamp probes exceeded K");
            for w in probes.windows(2) {
                if let (Some(a), Some(b)) = (w.first(), w.get(1)) {
                    assert!(
                        a < b,
                        "timestamp probes must be strictly ascending: {a} >= {b}"
                    );
                }
            }
            for &p in &probes {
                assert!(
                    p > lo && p < hi,
                    "timestamp probe {p} must be strictly interior to ({lo}, {hi})"
                );
            }
        }

        // Exhaustive parity of 16-ary narrowing vs 2-way binary search for every step threshold.
        for &(start, end) in &[(0_u64, 64_u64), (100, 140), (1_000, 6_000)] {
            let sample_targets: Vec<u64> = if end - start <= 64 {
                (start..=end).collect()
            } else {
                vec![
                    start,
                    start + 1,
                    start + 15,
                    start + 16,
                    start + 312,
                    start + 2_499,
                    end - 16,
                    end - 1,
                    end,
                ]
            };
            for target in sample_targets {
                let mut lo = start;
                let mut hi = end;
                while lo < hi {
                    let span = hi - lo;
                    if span >= 4 {
                        let probes = k_ary_nonce_probes(lo, hi, NONCE_CONCURRENT_PROBE_COUNT);
                        let mut next_lo = lo;
                        let mut next_hi = hi;
                        for p in probes {
                            if p >= target {
                                next_hi = p;
                                break;
                            }
                            next_lo = p + 1;
                        }
                        assert!(
                            next_hi - next_lo < span,
                            "16-ary step must strictly shrink interval"
                        );
                        lo = next_lo;
                        hi = next_hi;
                    } else {
                        let mid = lo + span / 2;
                        if mid >= target {
                            hi = mid;
                        } else {
                            lo = mid + 1;
                        }
                    }
                }
                assert_eq!(lo, target);
            }
        }
    }

    #[tokio::test]
    async fn find_tx_by_nonce_rechecks_the_anchor_without_waiting_for_older_blocks() {
        let chain = Chain::Base;
        let from = Address::repeat_byte(0x42);
        let hash = B256::repeat_byte(0xc1);
        let (url, requests) = spawn_unit_erpc(chain, {
            let older_started = Arc::new(tokio::sync::Notify::new());
            move |id, method, params| {
                let older_started = Arc::clone(&older_started);
                async move {
                    assert_eq!(method, "eth_getBlockByNumber");
                    let height = parse_hex_block(params.first()).unwrap();
                    let full = params.get(1).and_then(Value::as_bool).unwrap();
                    let transactions = match (height, full) {
                        (138, true) => {
                            older_started.notify_one();
                            std::future::pending().await
                        }
                        (139, true) => {
                            older_started.notified().await;
                            json!([{"hash": hash, "type": "0x2", "from": from, "nonce": "0x5"}])
                        }
                        (139, false) => json!([]),
                        _ => return unit_rpc_error(&id, -32000, "unexpected block request"),
                    };
                    unit_block_result(
                        &id,
                        height,
                        1_700_000_000 + height * 2,
                        unit_hash(height),
                        unit_hash(height - 1),
                        &transactions,
                    )
                }
            }
        })
        .await;
        let client = unit_client(chain, url);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            client.find_tx_by_nonce(chain, from, 5, 138..=139),
        )
        .await
        .expect("the older block cannot change the outcome");
        assert_eq!(result.unwrap(), Some(hash));
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "unit test exercising multi-chunk linear concurrency, reorg, and exact descending error precedence"
    )]
    async fn find_tx_by_nonce_linear_multi_chunk_concurrency_reorg_and_error_precedence() {
        let chain = Chain::Base;
        let from = Address::repeat_byte(0x42);
        let tx_chunk3 = B256::repeat_byte(0xc3);
        let tx_chunk1 = B256::repeat_byte(0xc1);

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let fail_block = Arc::new(AtomicUsize::new(usize::MAX));
        let wrong_number_block = Arc::new(AtomicUsize::new(usize::MAX));
        let reorg_parent_block = Arc::new(AtomicUsize::new(usize::MAX));
        let delay_full_blocks = Arc::new(AtomicBool::new(true));

        let (url, _) = spawn_unit_erpc(chain, {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let fail_block = Arc::clone(&fail_block);
            let wrong_number_block = Arc::clone(&wrong_number_block);
            let reorg_parent_block = Arc::clone(&reorg_parent_block);
            let delay_full_blocks = Arc::clone(&delay_full_blocks);
            move |id, method, params| {
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                let fail_block = Arc::clone(&fail_block);
                let wrong_number_block = Arc::clone(&wrong_number_block);
                let reorg_parent_block = Arc::clone(&reorg_parent_block);
                let delay_full_blocks = Arc::clone(&delay_full_blocks);
                async move {
                    if method == "eth_getTransactionCount" {
                        return unit_rpc_error(&id, -32601, "method not found");
                    }
                    if method == "eth_getBlockByNumber" {
                        let height = parse_hex_block(params.first()).unwrap();
                        let full_txs = params.get(1).and_then(Value::as_bool) == Some(true);
                        if full_txs && delay_full_blocks.load(Ordering::SeqCst) {
                            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            max_in_flight.fetch_max(active, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(8)).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                        }
                        if full_txs && usize::try_from(height).ok() == Some(fail_block.load(Ordering::SeqCst))
                        {
                            return unit_rpc_error(&id, -32000, "simulated older/newer block error");
                        }
                        let reported_num = if full_txs
                            && usize::try_from(height).ok()
                                == Some(wrong_number_block.load(Ordering::SeqCst))
                        {
                            height + 999
                        } else {
                            height
                        };
                        let parent = if full_txs
                            && usize::try_from(height).ok()
                                == Some(reorg_parent_block.load(Ordering::SeqCst))
                        {
                            B256::repeat_byte(0xee)
                        } else {
                            unit_hash(height.saturating_sub(1))
                        };
                        let txs = if full_txs {
                            match height {
                                103 => json!([{"hash": tx_chunk3, "type": "0x2", "from": from, "nonce": "0x3"}]),
                                135 => json!([{"hash": tx_chunk1, "type": "0x2", "from": from, "nonce": "0x5"}]),
                                _ => json!([]),
                            }
                        } else {
                            json!([])
                        };
                        return unit_block_result(
                            &id,
                            reported_num,
                            1_700_000_000 + height * 2,
                            unit_hash(height),
                            parent,
                            &txs,
                        );
                    }
                    unit_rpc_error(&id, -32601, &method)
                }
            }
        })
        .await;

        let client = unit_client(chain, url);

        // 1. Multi-chunk scan across 40 blocks (3 chunks: 139..=124, 123..=108, 107..=100) hits 103.
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 3, 100..=139)
                .await
                .unwrap(),
            Some(tx_chunk3)
        );
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "expected concurrent full-block fetches >= 2, observed {}",
            max_in_flight.load(Ordering::SeqCst)
        );
        delay_full_blocks.store(false, Ordering::SeqCst);

        // 2. Miss across all 3 chunks returns Ok(None).
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 99, 100..=139)
                .await
                .unwrap(),
            None
        );

        // 3. Serial-parity error precedence: error on OLDER block 128 in the SAME chunk (139..=124)
        //    must NOT clobber match at newer block 135!
        fail_block.store(128, Ordering::SeqCst);
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 5, 100..=139)
                .await
                .unwrap(),
            Some(tx_chunk1)
        );

        // 4. Serial-parity error precedence: error on NEWER block 137 must NOT be swallowed by
        //    match at older block 135!
        fail_block.store(137, Ordering::SeqCst);
        assert!(
            matches!(
                client.find_tx_by_nonce(chain, from, 5, 100..=139).await,
                Err(RpcError::RpcCallFailed { .. })
            ),
            "error on block strictly newer than match must fail closed"
        );

        // 5. BlockContextMismatch on block 135 takes precedence over RPC error on older block 128.
        fail_block.store(128, Ordering::SeqCst);
        wrong_number_block.store(135, Ordering::SeqCst);
        assert!(
            matches!(
                client.find_tx_by_nonce(chain, from, 5, 100..=139).await,
                Err(RpcError::BlockContextMismatch { block: 135, .. })
            ),
            "BlockContextMismatch on newer block must precede older block error"
        );
        wrong_number_block.store(usize::MAX, Ordering::SeqCst);
        fail_block.store(usize::MAX, Ordering::SeqCst);

        // 6. Parent-hash reorg across chunk boundary (block 124 -> 123) fails closed with ReorgDetected.
        reorg_parent_block.store(124, Ordering::SeqCst);
        assert!(
            matches!(
                client.find_tx_by_nonce(chain, from, 3, 100..=139).await,
                Err(RpcError::ReorgDetected { .. })
            ),
            "broken parentHash across chunk boundary must trigger ReorgDetected"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "unit test verifying 16-ary concurrent nonce search parity, boundaries, and fallback"
    )]
    async fn find_tx_by_nonce_indexed_large_span_16ary_parity_edges_and_fallback() {
        let chain = Chain::Base;
        let from = Address::repeat_byte(0x55);
        let tx_start = B256::repeat_byte(0x10);
        let tx_start_plus_1 = B256::repeat_byte(0x11);
        let tx_interior = B256::repeat_byte(0x12);
        let tx_end_minus_1 = B256::repeat_byte(0x13);
        let tx_end = B256::repeat_byte(0x14);

        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let full_block_fetches = Arc::new(AtomicUsize::new(0));
        let fail_pruned_below = Arc::new(AtomicUsize::new(0));
        let inject_non_monotonic_block = Arc::new(AtomicUsize::new(usize::MAX));
        let delay_tx_count = Arc::new(AtomicBool::new(true));

        let (url, _) = spawn_unit_erpc(chain, {
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let full_block_fetches = Arc::clone(&full_block_fetches);
            let fail_pruned_below = Arc::clone(&fail_pruned_below);
            let inject_non_monotonic_block = Arc::clone(&inject_non_monotonic_block);
            let delay_tx_count = Arc::clone(&delay_tx_count);
            move |id, method, params| {
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                let full_block_fetches = Arc::clone(&full_block_fetches);
                let fail_pruned_below = Arc::clone(&fail_pruned_below);
                let inject_non_monotonic_block = Arc::clone(&inject_non_monotonic_block);
                let delay_tx_count = Arc::clone(&delay_tx_count);
                async move {
                    if method == "eth_getTransactionCount" {
                        let block = parse_hex_block(params.get(1)).unwrap();
                        if delay_tx_count.load(Ordering::SeqCst) {
                            let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            max_in_flight.fetch_max(active, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(6)).await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                        }
                        if usize::try_from(block).is_ok_and(|b| b < fail_pruned_below.load(Ordering::SeqCst))
                        {
                            return unit_rpc_error(&id, -32000, "missing trie node");
                        }
                        if usize::try_from(block).ok()
                            == Some(inject_non_monotonic_block.load(Ordering::SeqCst))
                        {
                            // Return a count outside [start_prev_count=10, end_count=15] to trigger NonMonotonic.
                            return unit_rpc_result(&id, &json!("0x1"));
                        }
                        // Nonces in 100..=5_100:
                        // <100 => 10, 100 => 11, 101..2345 => 12, 2345..5099 => 13, 5099 => 14, >=5100 => 15
                        let count: u64 = if block < 100 {
                            10
                        } else if block < 101 {
                            11
                        } else if block < 2_345 {
                            12
                        } else if block < 5_099 {
                            13
                        } else if block < 5_100 {
                            14
                        } else {
                            15
                        };
                        return unit_rpc_result(&id, &json!(format!("0x{count:x}")));
                    }
                    if method == "eth_getBlockByNumber" {
                        let height = parse_hex_block(params.first()).unwrap();
                        let full_txs = params.get(1).and_then(Value::as_bool) == Some(true);
                        if full_txs {
                            full_block_fetches.fetch_add(1, Ordering::SeqCst);
                        }
                        let txs = if full_txs {
                            match height {
                                100 => json!([{"hash": tx_start, "type": "0x2", "from": from, "nonce": "0xa"}]),
                                101 => json!([{"hash": tx_start_plus_1, "type": "0x2", "from": from, "nonce": "0xb"}]),
                                2_345 => json!([{"hash": tx_interior, "type": "0x2", "from": from, "nonce": "0xc"}]),
                                5_099 => json!([{"hash": tx_end_minus_1, "type": "0x2", "from": from, "nonce": "0xd"}]),
                                5_100 => json!([{"hash": tx_end, "type": "0x2", "from": from, "nonce": "0xe"}]),
                                _ => json!([]),
                            }
                        } else {
                            json!([])
                        };
                        return unit_block_result(
                            &id,
                            height,
                            1_700_000_000 + height * 2,
                            unit_hash(height),
                            unit_hash(height.saturating_sub(1)),
                            &txs,
                        );
                    }
                    unit_rpc_error(&id, -32601, &method)
                }
            }
        })
        .await;

        let client = unit_client(chain, url);

        // Interior + exact boundary hits on span = 5_000 (> 2_048): 1 full block each, 16-ary concurrent!
        for (nonce, expected) in [
            (12_u64, tx_interior),
            (10, tx_start),
            (11, tx_start_plus_1),
            (13, tx_end_minus_1),
            (14, tx_end),
        ] {
            full_block_fetches.store(0, Ordering::SeqCst);
            assert_eq!(
                client
                    .find_tx_by_nonce(chain, from, nonce, 100..=5_100)
                    .await
                    .unwrap(),
                Some(expected)
            );
            assert_eq!(full_block_fetches.load(Ordering::SeqCst), 1);
            delay_tx_count.store(false, Ordering::SeqCst);
        }
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 4,
            "expected 16-ary concurrent tx_count fan-out >= 4, observed {}",
            max_in_flight.load(Ordering::SeqCst)
        );

        // Out-of-range misses fetch zero full blocks.
        full_block_fetches.store(0, Ordering::SeqCst);
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 9, 100..=5_100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 15, 100..=5_100)
                .await
                .unwrap(),
            None
        );
        assert_eq!(full_block_fetches.load(Ordering::SeqCst), 0);

        // Mid-wave pruned state error falls back to linear scan and still finds tx_end at 5_100.
        fail_pruned_below.store(4_000, Ordering::SeqCst);
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 14, 100..=5_100)
                .await
                .unwrap(),
            Some(tx_end)
        );
        fail_pruned_below.store(0, Ordering::SeqCst);

        // Mid-wave non-monotonic count falls back cleanly to linear scan and still finds tx_end.
        // First 16-ary probe of 100..=5_100 is 100 + 5000 / 16 = 412.
        inject_non_monotonic_block.store(412, Ordering::SeqCst);
        assert_eq!(
            client
                .find_tx_by_nonce(chain, from, 14, 100..=5_100)
                .await
                .unwrap(),
            Some(tx_end)
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "unit test verifying steady, plateau, wide K=7, non-linear, and degenerate timestamp search parity"
    )]
    async fn resolve_block_by_timestamp_plateau_nonlinear_and_budget_parity() {
        let chain = Chain::EthereumMainnet;
        let mode = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let delay_headers = Arc::new(AtomicBool::new(false));

        let ts_for = |cur_mode: usize, num: u64| -> u64 {
            match cur_mode {
                // Mode 0: steady 12s blocks over 1M range.
                0 => 1_700_000_000 + num * 12,
                // Mode 1: 50K flat plateau ending at 49_900.
                1 => {
                    if num <= 49_900 {
                        1_700_000_000
                    } else {
                        1_700_000_000 + (num - 49_900) * 100
                    }
                }
                // Mode 2: 1M flat plateau ending at 712_345 (exercises K=7 wide midpoint).
                2 => {
                    if num <= 712_345 {
                        1_700_000_000
                    } else {
                        1_700_000_000 + (num - 712_345) * 60
                    }
                }
                // Mode 4: exact early hit followed by 100 more matching blocks.
                4 => {
                    1_700_000_000
                        + if (123_456..=123_556).contains(&num) {
                            123_456
                        } else {
                            num
                        } * 12
                }
                // Mode 3: non-linear piecewise curve with flat step + steep jump.
                _ => {
                    if num < 10_000 {
                        1_700_000_000 + num
                    } else if num <= 150_000 {
                        1_700_010_000
                    } else {
                        1_700_010_000 + (num - 150_000) * 500
                    }
                }
            }
        };

        let (url, requests) = spawn_unit_erpc(chain, {
            let mode = Arc::clone(&mode);
            let in_flight = Arc::clone(&in_flight);
            let max_in_flight = Arc::clone(&max_in_flight);
            let delay_headers = Arc::clone(&delay_headers);
            move |id, method, params| {
                let mode = Arc::clone(&mode);
                let in_flight = Arc::clone(&in_flight);
                let max_in_flight = Arc::clone(&max_in_flight);
                let delay_headers = Arc::clone(&delay_headers);
                async move {
                    if method != "eth_getBlockByNumber" {
                        return unit_rpc_error(&id, -32601, &method);
                    }
                    let num = parse_hex_block(params.first()).unwrap();
                    if delay_headers.load(Ordering::SeqCst) {
                        let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(active, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(6)).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                    }
                    let ts = ts_for(mode.load(Ordering::SeqCst), num);
                    unit_block_result(
                        &id,
                        num,
                        ts,
                        unit_hash(num),
                        unit_hash(num.saturating_sub(1)),
                        &json!([]),
                    )
                }
            }
        })
        .await;

        let client = unit_client(chain, url);

        // 1. Steady 1M curve stays in single-probe Secant with <= 5 calls.
        mode.store(0, Ordering::SeqCst);
        requests.store(0, Ordering::SeqCst);
        let steady = client
            .resolve_block_by_timestamp(chain, 1_700_000_000 + 654_321 * 12, 0, 1_000_000)
            .await
            .unwrap();
        assert_eq!(steady.block_number, 654_321);
        assert!(
            requests.load(Ordering::SeqCst) <= 5,
            "steady 1M curve exceeded 5 calls: {}",
            requests.load(Ordering::SeqCst)
        );

        // An exact hit in the first quarter still needs only its immediate successor.
        requests.store(0, Ordering::SeqCst);
        let early = client
            .resolve_block_by_timestamp(chain, 1_700_000_000 + 123_456 * 12, 0, 1_000_000)
            .await
            .unwrap();
        assert_eq!(early.block_number, 123_456);
        assert!(requests.load(Ordering::SeqCst) <= 5);

        mode.store(4, Ordering::SeqCst);
        requests.store(0, Ordering::SeqCst);
        let tied = client
            .resolve_block_by_timestamp(chain, 1_700_000_000 + 123_456 * 12, 0, 1_000_000)
            .await
            .unwrap();
        assert_eq!(tied.block_number, 123_556);
        assert!(requests.load(Ordering::SeqCst) <= 48);

        // 2. 50K equal-timestamp plateau resolves exact last plateau block in <= 36 calls with K=3 concurrency.
        mode.store(1, Ordering::SeqCst);
        delay_headers.store(true, Ordering::SeqCst);
        max_in_flight.store(0, Ordering::SeqCst);
        requests.store(0, Ordering::SeqCst);
        let plateau_50k = client
            .resolve_block_by_timestamp(chain, 1_700_000_000, 0, 50_000)
            .await
            .unwrap();
        assert_eq!(plateau_50k.block_number, 49_900);
        assert!(
            requests.load(Ordering::SeqCst) <= 36,
            "50K plateau exceeded 36 calls: {}",
            requests.load(Ordering::SeqCst)
        );
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "expected concurrent midpoint probes >= 2 on 50K plateau, observed {}",
            max_in_flight.load(Ordering::SeqCst)
        );

        // 3. 1M equal-timestamp plateau exercises K=7 wide midpoint fan-out and exact tie-breaking.
        mode.store(2, Ordering::SeqCst);
        max_in_flight.store(0, Ordering::SeqCst);
        requests.store(0, Ordering::SeqCst);
        let plateau_1m = client
            .resolve_block_by_timestamp(chain, 1_700_000_000, 0, 1_000_000)
            .await
            .unwrap();
        assert_eq!(plateau_1m.block_number, 712_345);
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 4,
            "expected K=7 concurrent midpoint fan-out >= 4 on 1M plateau, observed {}",
            max_in_flight.load(Ordering::SeqCst)
        );
        assert!(
            requests.load(Ordering::SeqCst) <= 48,
            "1M plateau call count unexpectedly high: {}",
            requests.load(Ordering::SeqCst)
        );
        delay_headers.store(false, Ordering::SeqCst);

        // 4. Non-linear piecewise step curve: verify exact parity on flat shelf, pre-step, post-step, and bounds.
        mode.store(3, Ordering::SeqCst);
        for (target, expected_block) in [
            (1_700_000_000_u64, 0_u64),
            (1_700_005_432, 5_432),
            (1_700_010_000, 150_000),
            (1_700_010_499, 150_000),
            (1_700_010_500, 150_001),
            (1_700_010_000 + 50_000 * 500, 200_000),
        ] {
            let hdr = client
                .resolve_block_by_timestamp(chain, target, 0, 200_000)
                .await
                .unwrap();
            assert_eq!(hdr.block_number, expected_block);
        }

        // 5. Degenerate single-block range (low == high): 1 RPC on hit and BlockNotFound on miss.
        requests.store(0, Ordering::SeqCst);
        let single = client
            .resolve_block_by_timestamp(chain, 1_700_010_000, 150_000, 150_000)
            .await
            .unwrap();
        assert_eq!(single.block_number, 150_000);
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let err = client
            .resolve_block_by_timestamp(chain, 1_699_999_999, 150_000, 150_000)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::BlockNotFound { .. }),
            "single-block range above target must return BlockNotFound"
        );
    }

    #[test]
    fn split_owned_chunks_preserves_batch_boundaries_and_reuses_a_single_chunk() {
        assert_eq!(split_owned_chunks::<u8>(Vec::new(), 0).len(), 0);
        assert_eq!(split_owned_chunks(vec![1, 2], 0), [vec![1], vec![2]]);
        assert_eq!(
            split_owned_chunks(vec![1, 2, 3, 4], 2),
            [vec![1, 2], vec![3, 4]]
        );
        assert_eq!(split_owned_chunks(vec![1, 2, 3], 2), [vec![1, 2], vec![3]]);

        for cap in [3, usize::MAX] {
            let items = vec![1, 2, 3];
            let ptr = items.as_ptr();
            let chunks = split_owned_chunks(items, cap);
            assert_eq!(chunks, [vec![1, 2, 3]]);
            assert_eq!(chunks.first().map(Vec::as_ptr), Some(ptr));
        }
    }

    #[test]
    fn split_owned_chunks_keeps_move_only_leaders_in_order_with_linear_capacity() {
        struct Leader(usize);

        let count = 16_384;
        let leaders = (0..count).map(Leader).collect();
        let chunks = split_owned_chunks(leaders, MAX_CODE_JSON_RPC_BATCH_SIZE);
        assert_eq!(chunks.len(), count.div_ceil(MAX_CODE_JSON_RPC_BATCH_SIZE));
        let capacity = chunks.iter().map(Vec::capacity).sum::<usize>();
        assert!(
            capacity <= 2 * count,
            "retained {capacity} slots for {count} leaders"
        );
        assert!(
            chunks
                .into_iter()
                .flatten()
                .map(|leader| leader.0)
                .eq(0..count)
        );
    }

    #[test]
    fn balanced_multicall_splits_preserve_contiguous_ranges_and_bound_chunk_len() {
        let mut out = Vec::new();
        push_balanced_multicall_splits(100, 250, 63, &mut out);
        assert_eq!(out, vec![(100, 63), (163, 63), (226, 62), (288, 62)]);

        out.clear();
        push_balanced_multicall_splits(0, 0, 10, &mut out);
        assert_eq!(out, Vec::new());

        out.clear();
        push_balanced_multicall_splits(5, 3, 0, &mut out);
        assert_eq!(out, vec![(5, 1), (6, 1), (7, 1)]);
    }

    #[tokio::test(start_paused = true)]
    async fn first_unanswered_pinned_retry_waits_for_space_without_reserving_peer_slots() {
        use futures_util::FutureExt as _;

        let slots = super::Semaphore::new(super::DEFAULT_MAX_IN_FLIGHT_RPCS);
        let finished = super::Notify::new();
        let window = super::PinnedBatchWindow::default();
        let mut active = slots.acquire_many(17).await.unwrap();
        let delay = Duration::from_millis(80);
        let retry = window.back_off_unanswered(delay, &slots, &finished);
        tokio::pin!(retry);
        assert!(retry.as_mut().now_or_never().is_none());
        tokio::time::advance(delay).await;
        assert!(retry.as_mut().now_or_never().is_none());
        assert_eq!(
            slots.available_permits(),
            super::DEFAULT_MAX_IN_FLIGHT_RPCS - 17
        );
        assert!(slots.try_acquire().is_ok());
        assert_eq!(window.recovery.available_permits(), 4);

        // One reply still leaves a full recovery wave. The next makes room.
        drop(active.split(1).unwrap());
        finished.notify_waiters();
        assert!(retry.as_mut().now_or_never().is_none());
        drop(active.split(1).unwrap());
        finished.notify_waiters();
        assert_eq!(retry.now_or_never(), Some(()));
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_pinned_retry_is_bounded_and_stops_on_rejection() {
        use futures_util::FutureExt as _;

        let slots = super::Semaphore::new(super::DEFAULT_MAX_IN_FLIGHT_RPCS);
        let _active = slots.acquire_many(16).await.unwrap();
        let finished = super::Notify::new();
        let delay = Duration::from_millis(80);
        let window = super::PinnedBatchWindow::default();
        let start = tokio::time::Instant::now();
        window.back_off_unanswered(delay, &slots, &finished).await;
        assert_eq!(
            start.elapsed(),
            Duration::from_millis(super::MAX_TRANSIENT_BACKOFF_MS)
        );

        // Repeated refusals already queue on admission.
        let start = tokio::time::Instant::now();
        window.back_off_unanswered(delay, &slots, &finished).await;
        assert_eq!(start.elapsed(), delay);

        let late = super::PinnedBatchWindow::default();
        late.answered.store(true, Ordering::Relaxed);
        let start = tokio::time::Instant::now();
        late.back_off_unanswered(delay, &slots, &finished).await;
        assert_eq!(start.elapsed(), delay);

        let rejected = super::PinnedBatchWindow::default();
        let retry = rejected.back_off_unanswered(delay, &slots, &finished);
        tokio::pin!(retry);
        assert!(retry.as_mut().now_or_never().is_none());
        tokio::time::advance(delay).await;
        assert!(retry.as_mut().now_or_never().is_none());
        rejected.close();
        assert_eq!(retry.now_or_never(), Some(()));
    }

    #[tokio::test(start_paused = true)]
    async fn rejection_during_backoff_preserves_room_for_an_overlapping_peer() {
        use futures_util::FutureExt as _;

        let reports = super::AtomicU64::new(0);
        let slots = super::Semaphore::new(super::DEFAULT_MAX_IN_FLIGHT_RPCS);
        let rejected = super::PinnedBatchWindow::default();
        let retrying = super::PinnedBatchWindow::default();
        let slow = super::PinnedBatchWindow::default();
        let peer = super::PinnedBatchWindow::default();
        for window in [&rejected, &retrying, &slow, &peer] {
            drop(window.acquire(&reports, &slots, 0).await.unwrap());
        }
        for window in [&rejected, &retrying] {
            window.reduce(Duration::from_millis(80));
            window.reduce(Duration::from_millis(80));
        }

        let (stopped, ()) = tokio::join!(
            biased;
            rejected.acquire(&reports, &slots, 0),
            async { rejected.close() },
        );
        assert!(stopped.is_none());
        drop(retrying.acquire(&reports, &slots, 1).await.unwrap());

        // Fill a slow history's window. The next peer must not be sent as
        // a seventeenth array while the first sixteen are still in flight.
        let mut active = Vec::new();
        for _ in 0..16 {
            let Some(read) = slow.acquire(&reports, &slots, 0).now_or_never() else {
                break;
            };
            active.push(read.unwrap());
        }
        assert!(!active.is_empty());
        if let Some(read) = peer.acquire(&reports, &slots, 0).now_or_never() {
            assert!(read.is_some());
            assert!(active.len() < 16, "peer would exceed the recovery wave");
        }
        drop(active);
        assert!(
            peer.acquire(&reports, &slots, 0)
                .now_or_never()
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_pinned_history_releases_queued_retries_before_healthy_reads_finish() {
        let reports = super::AtomicU64::new(0);
        let slots = super::Semaphore::new(super::DEFAULT_MAX_IN_FLIGHT_RPCS);
        let healthy = super::PinnedBatchWindow::default();
        let busy = super::PinnedBatchWindow::default();
        let mut active = Vec::new();
        for _ in 0..16 {
            active.push(healthy.acquire(&reports, &slots, 0).await.unwrap());
        }
        let sibling = busy.acquire(&reports, &slots, 0).await.unwrap();
        busy.reduce(Duration::ZERO);
        busy.reduce(Duration::ZERO);

        // The retry is first in the FIFO and needs more than the free slots.
        // A sibling then confirms rejection while all 16 healthy reads remain active.
        let reject = async {
            assert_eq!(slots.available_permits(), 0);
            drop(sibling);
            busy.close();
        };
        let waits = async {
            tokio::join!(
                biased;
                busy.acquire(&reports, &slots, 1),
                healthy.acquire(&reports, &slots, 0),
                reject,
            )
        };
        let (retry, peer, ()) = tokio::time::timeout(Duration::from_secs(1), waits)
            .await
            .expect("a refused retry must not block the healthy history");
        assert!(retry.is_none());
        let peer = peer.unwrap();
        assert!(peer.1.is_none());
        assert_eq!(busy.recovery.available_permits(), 4);
        drop((active, peer));
        assert_eq!(slots.available_permits(), super::DEFAULT_MAX_IN_FLIGHT_RPCS);
    }

    #[tokio::test]
    async fn two_throttled_histories_narrow_peers_only_when_resuming() {
        use futures_util::FutureExt as _;

        let reports = super::AtomicU64::new(0);
        let slots = super::Semaphore::new(super::DEFAULT_MAX_IN_FLIGHT_RPCS);
        let healthy = super::PinnedBatchWindow::default();
        let busy = super::PinnedBatchWindow::default();
        let second = super::PinnedBatchWindow::default();
        let read = || healthy.acquire(&reports, &slots, 0);
        let mut active = Vec::new();
        for _ in 0..16 {
            active.push(read().await.unwrap());
        }

        for window in [&busy, &second] {
            window.reduce(Duration::ZERO);
            window.reduce(Duration::ZERO);
        }
        assert!(read().now_or_never().unwrap().unwrap().1.is_none());
        for _ in 0..2 {
            assert!(busy.acquire(&reports, &slots, 1).now_or_never().is_none());
        }
        assert_eq!(busy.recovery.available_permits(), 4);
        assert!(read().now_or_never().unwrap().unwrap().1.is_none());
        busy.close();

        assert!(second.acquire(&reports, &slots, 1).now_or_never().is_none());
        assert!(read().now_or_never().is_none());
        drop(active.pop());
        let resumed = read().now_or_never().unwrap().unwrap();
        assert!(resumed.1.is_some());
        assert!(healthy.reduced.get().is_none());
        let later = super::PinnedBatchWindow::default();
        assert!(
            later
                .acquire(&reports, &slots, 0)
                .now_or_never()
                .unwrap()
                .unwrap()
                .1
                .is_none()
        );
        drop((active, resumed));
        assert_eq!(slots.available_permits(), super::DEFAULT_MAX_IN_FLIGHT_RPCS);
    }

    #[tokio::test(start_paused = true)]
    async fn isolated_pinned_throttle_keeps_recovery_local_after_a_successful_retry() {
        use alloy_sol_types::SolCall as _;
        use futures_util::FutureExt as _;

        let chain = Chain::EthereumMainnet;
        let mut client = unit_client(
            chain,
            Url::parse("http://127.0.0.1:4000/main/evm/1").unwrap(),
        );
        let replies = <_>::default();
        client
            .clients
            .insert(chain, super::RpcClient::mocked(Clone::clone(&replies)));
        let headers = (1_u64..=16)
            .map(|n| super::SnapshotHeader {
                block_hash: B256::left_padding_from(&n.to_be_bytes()),
                block_number: n,
                ..super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default())
            })
            .collect::<Vec<_>>();
        let calls = [super::MulticallRequest::allow_failure(
            Address::repeat_byte(7),
            Bytes::new(),
        )];
        let result =
            alloy_primitives::Bytes::from(crate::multicall::aggregate3Call::abi_encode_returns(
                &vec![crate::multicall::Result3 {
                    success: true,
                    returnData: alloy_primitives::Bytes::new(),
                }],
            ));
        // A clean probe, one full array of assigned throttles, then a clean retry.
        for _ in &headers {
            replies.push_success(&result);
        }
        for _ in &headers {
            replies.push_failure(alloy_json_rpc::ErrorPayload {
                code: 429,
                message: "rate limited".into(),
                data: None,
            });
        }
        for _ in &headers {
            replies.push_success(&result);
        }
        let read = |window| client.try_multicall3_pinned_batch_in(&headers, &calls, window);
        assert!(read(None).await.unwrap().iter().all(Result::is_ok));
        let window = super::PinnedBatchWindow::default();
        let peer = super::PinnedBatchWindow::default();
        let (slots, _) = client.pinned_slots.get(super::chain_slot(chain)).unwrap();
        let reports = client
            .pinned_pressure
            .get(super::chain_slot(chain))
            .unwrap();
        drop(peer.acquire(reports, slots, 0).await.unwrap());
        assert!(read(Some(&window)).await.unwrap().iter().all(Result::is_ok));
        assert!(replies.read_q().is_empty());

        // One successful retry does not prove the gateway can handle a
        // fifth 16-pin array. Idle chain slots must not widen this history.
        let mut active = Vec::new();
        for _ in 0..4 {
            active.push(
                window
                    .acquire(reports, slots, 0)
                    .now_or_never()
                    .unwrap()
                    .unwrap(),
            );
        }
        let fifth = window.acquire(reports, slots, 0);
        tokio::pin!(fifth);
        assert!(fifth.as_mut().now_or_never().is_none());
        let mut healthy = Vec::new();
        for _ in 0..16 {
            healthy.push(
                peer.acquire(reports, slots, 0)
                    .now_or_never()
                    .unwrap()
                    .unwrap(),
            );
        }
        drop(active.pop());
        drop(fifth.now_or_never().unwrap().unwrap());
        drop((active, healthy));
        assert_eq!(slots.available_permits(), super::DEFAULT_MAX_IN_FLIGHT_RPCS);
    }

    #[tokio::test]
    async fn pinned_rate_limit_needs_every_id_and_a_successful_probe() {
        let chain = Chain::Base;
        let count = AtomicUsize::new(0);
        let (url, posts) = spawn_unit_erpc_post(chain, move |request| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            async move {
                if let Some(batch) = request.as_array() {
                    assert_eq!(batch.len(), 2);
                    return PostResponse::Json(Value::Array(
                        batch
                            .iter()
                            .rev()
                            .map(|q| {
                                let id = q.get("id").unwrap();
                                let block = parse_hex_block(q.pointer("/params/1/blockHash"));
                                if n == 4 && block == Some(2) {
                                    unit_rpc_error(id, -32000, "not canonical")
                                } else {
                                    unit_rpc_error(id, 429, "rate limited")
                                }
                            })
                            .collect(),
                    ));
                }
                if n == 5 {
                    assert_eq!(
                        parse_hex_block(request.pointer("/params/1/blockHash")),
                        Some(1)
                    );
                }
                PostResponse::Json(unit_rpc_error(
                    request.get("id").unwrap(),
                    3,
                    "execution reverted",
                ))
            }
        })
        .await;
        let client = unit_client(chain, url);
        let headers = [1_u64, 2].map(|n| super::SnapshotHeader {
            block_hash: B256::left_padding_from(&n.to_be_bytes()),
            block_number: n,
            ..super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default())
        });
        let calls = [super::MulticallRequest::allow_failure(
            Address::repeat_byte(7),
            Bytes::new(),
        )];
        let read = |window| client.try_multicall3_pinned_batch_in(&headers, &calls, window);

        // Probes still retry the individual pins.
        assert!(read(None).await.is_some());
        assert_eq!(posts.load(Ordering::SeqCst), 3);
        // Confirm a uniform refusal once. The second response has a
        // canonicality error, so only its rate-limited sibling can retry.
        let window = super::PinnedBatchWindow::default();
        let results = read(Some(&window)).await.unwrap();
        assert!(window.reduced.get().is_some());
        assert!(matches!(
            results.as_slice(),
            [Err(RpcError::RpcCallFailed { .. }), Err(RpcError::ReorgDetected { expected, .. })]
            if *expected == B256::left_padding_from(&2_u64.to_be_bytes())
        ));
        assert_eq!(posts.load(Ordering::SeqCst), 6);

        let exhausted = super::PinnedBatchWindow::default();
        assert!(read(Some(&exhausted)).await.is_none());
        assert!(read(Some(&exhausted)).await.is_none());
        assert_eq!(posts.load(Ordering::SeqCst), 8);
    }

    #[tokio::test]
    async fn repeated_json_429_stops_only_the_current_pinned_history() {
        let chain = Chain::Base;
        let count = AtomicUsize::new(0);
        let (url, posts) = spawn_unit_erpc_post(chain, move |request| {
            let n = count.fetch_add(1, Ordering::SeqCst);
            async move {
                let batch = request.as_array().unwrap();
                assert_eq!(batch.len(), 2);
                if matches!(n, 0 | 2 | 3) {
                    return PostResponse::ThrottledJson(unit_rpc_error(
                        &Value::Null,
                        -32005,
                        "overloaded",
                    ));
                }
                // Assigned failures still demonstrate support for arrays.
                PostResponse::Json(Value::Array(
                    batch
                        .iter()
                        .rev()
                        .map(|q| unit_rpc_error(q.get("id").unwrap(), 3, "execution reverted"))
                        .collect(),
                ))
            }
        })
        .await;
        let client = unit_client(chain, url);
        let headers = [1_u64, 2].map(|n| super::SnapshotHeader {
            block_hash: B256::left_padding_from(&n.to_be_bytes()),
            block_number: n,
            ..super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default())
        });
        let calls = [super::MulticallRequest::allow_failure(
            Address::repeat_byte(7),
            Bytes::new(),
        )];
        let read = |window| client.try_multicall3_pinned_batch_in(&headers, &calls, window);
        assert!(
            read(None).await.is_none(),
            "an unanswered probe goes straight to singles"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 1);
        assert!(
            read(None).await.is_some(),
            "next probe can establish array support"
        );

        let window = super::PinnedBatchWindow::default();
        assert!(
            read(Some(&window)).await.is_none(),
            "repeated refusal falls back to singles"
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            4,
            "one confirmation after a successful probe"
        );
        assert!(
            read(Some(&window)).await.is_none(),
            "stop further arrays in this history"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 4);
        assert!(
            read(None).await.is_some(),
            "a new history can still probe the same client"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn pinned_batch_recovery_is_local_and_keeps_per_pin_errors() {
        let chain = Chain::Base;
        for anonymous in [false, true] {
            let count = AtomicUsize::new(0);
            let (url, posts) = spawn_unit_erpc_post(chain, move |request| {
                let n = count.fetch_add(1, Ordering::SeqCst);
                async move {
                    let batch = request.as_array().unwrap();
                    assert_eq!(batch.len(), 2);
                    for (height, q) in (1..=2).zip(batch) {
                        assert_eq!(q.pointer("/params/1/requireCanonical"), Some(&json!(true)));
                        assert_eq!(
                            parse_hex_block(q.pointer("/params/1/blockHash")),
                            Some(height)
                        );
                    }
                    if n == 1 {
                        return if anonymous {
                            PostResponse::Json(unit_rpc_error(&Value::Null, -32005, "overloaded"))
                        } else {
                            PostResponse::TooManyRequests
                        };
                    }
                    PostResponse::Json(Value::Array(
                        batch
                            .iter()
                            .rev()
                            .map(|q| {
                                let id = q.get("id").unwrap();
                                if parse_hex_block(q.pointer("/params/1/blockHash")) == Some(2) {
                                    unit_rpc_error(id, -32000, "not canonical")
                                } else {
                                    unit_rpc_error(id, 3, "execution reverted")
                                }
                            })
                            .collect(),
                    ))
                }
            })
            .await;
            let client = unit_client(chain, url);
            let headers = [1_u64, 2].map(|n| super::SnapshotHeader {
                block_hash: B256::left_padding_from(&n.to_be_bytes()),
                block_number: n,
                ..super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default())
            });
            let calls = [super::MulticallRequest::allow_failure(
                Address::repeat_byte(7),
                Bytes::new(),
            )];
            let window = super::PinnedBatchWindow::default();
            for w in [None, Some(&window)] {
                let results = client
                    .try_multicall3_pinned_batch_in(&headers, &calls, w)
                    .await
                    .unwrap();
                assert!(
                    matches!(results.as_slice(), [Err(RpcError::RpcCallFailed{..}), Err(RpcError::ReorgDetected { expected, .. })]
                    if *expected == B256::left_padding_from(&2_u64.to_be_bytes())),
                    "a recovered batch must preserve per-pin errors"
                );
            }
            assert_eq!(posts.load(Ordering::SeqCst), 3);
            assert!(
                window.reduced.get().is_some(),
                "the remaining reads in this window must narrow"
            );
            assert_eq!(window.recovery.available_permits(), 4);
            assert!(
                super::PinnedBatchWindow::default().reduced.get().is_none(),
                "later histories start at full width"
            );
        }
    }

    #[tokio::test]
    async fn pinned_multicall_batch_orders_replies_and_retains_reorgs_after_a_drop() {
        let chain = Chain::Base;
        let dropped = AtomicBool::new(false);
        let (url, posts) = spawn_unit_erpc_post(chain, move |request| {
            let first = !dropped.swap(true, Ordering::SeqCst);
            async move {
                let batch = request.as_array().unwrap();
                assert_eq!(batch.len(), 4);
                if first {
                    return PostResponse::DropSocket;
                }
                let replies = batch.iter().rev().map(|q| {
                    assert_eq!(q.get("method"), Some(&json!("eth_call")));
                    assert_eq!(q.pointer("/params/1/requireCanonical"), Some(&json!(true)));
                    let block = parse_hex_block(q.pointer("/params/1/blockHash")).unwrap();
                    let id = q.get("id").unwrap();
                    match block {
                        2 => unit_rpc_error(id, 3, "execution reverted"),
                        3 => unit_rpc_error(id, -32000, "block is not canonical"),
                        _ => {
                            let mut encoded = String::from("0x");
                            for value in [32, 1, 32, 1, 64, 32, block] {
                                use core::fmt::Write as _;
                                write!(encoded, "{value:064x}").unwrap();
                            }
                            unit_rpc_result(id, &Value::String(encoded))
                        }
                    }
                });
                PostResponse::Json(Value::Array(replies.collect()))
            }
        })
        .await;
        let client = unit_client(chain, url);
        let headers = (1_u64..=4)
            .map(|height| super::SnapshotHeader {
                block_hash: B256::left_padding_from(&height.to_be_bytes()),
                block_number: height,
                ..super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default())
            })
            .collect::<Vec<_>>();
        let calls = [super::MulticallRequest::allow_failure(
            Address::repeat_byte(7),
            Bytes::new(),
        )];
        let batch = client
            .try_multicall3_pinned_batch(&headers, &calls)
            .await
            .unwrap();
        let mut results = batch.into_iter();
        assert_eq!(
            results
                .next()
                .unwrap()
                .unwrap()
                .first()
                .unwrap()
                .return_data
                .as_ref(),
            B256::left_padding_from(&1_u64.to_be_bytes()).as_slice()
        );
        assert!(
            matches!(results.next(), Some(Err(RpcError::RpcCallFailed { .. }))),
            "revert is isolated"
        );
        assert!(
            matches!(results.next(), Some(Err(RpcError::ReorgDetected { expected, .. })) if expected == B256::left_padding_from(&3_u64.to_be_bytes())),
            "reorg belongs to its own pin"
        );
        assert_eq!(
            results
                .next()
                .unwrap()
                .unwrap()
                .first()
                .unwrap()
                .return_data
                .as_ref(),
            B256::left_padding_from(&4_u64.to_be_bytes()).as_slice()
        );
        assert_eq!(posts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn internal_request_never_retries_non_idempotent_writes_on_5xx_429_or_eof() {
        let faults: &[(&str, Option<&'static str>)] = &[
            (
                "http_502",
                Some(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 15\r\nConnection: close\r\n\r\n502 Bad Gateway",
                ),
            ),
            (
                "http_503",
                Some(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nunavailable",
                ),
            ),
            (
                "http_504",
                Some(
                    "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntimeout",
                ),
            ),
            (
                "http_429",
                Some(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 10\r\nConnection: close\r\n\r\nrate limit",
                ),
            ),
            ("tcp_eof", None),
        ];

        for &(fault_name, wire_resp) in faults {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let attempts = Arc::new(AtomicUsize::new(0));
            let attempts_srv = Arc::clone(&attempts);
            tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let counter = Arc::clone(&attempts_srv);
                    tokio::spawn(async move {
                        let mut buf = vec![0_u8; 4_096];
                        let _ = stream.read(&mut buf).await;
                        counter.fetch_add(1, Ordering::SeqCst);
                        if let Some(resp) = wire_resp {
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    });
                }
            });

            let url = Url::parse(&format!("http://127.0.0.1:{port}/main/evm/1")).unwrap();
            let config = ErpcConfig::from_endpoints(
                BTreeMap::from([(Chain::EthereumMainnet, url)]),
                ErpcEndpointPolicy::LoopbackOrClusterInternal,
                PathValidationMode::RequireErpcChainPath,
            )
            .unwrap();
            let client = ErpcClient::new(config).unwrap();

            for write_method in [
                "eth_sendRawTransaction",
                "eth_sendBundle",
                "eth_cancelBundle",
                "mev_sendBundle",
            ] {
                attempts.store(0, Ordering::SeqCst);
                let res = client
                    .request::<_, B256>(
                        Chain::EthereumMainnet,
                        write_method,
                        (alloy_primitives::Bytes::from_static(&[0x02, 0xc0]),),
                    )
                    .await;
                assert!(
                    res.is_err(),
                    "{write_method} under {fault_name} must fail closed"
                );
                assert_eq!(
                    attempts.load(Ordering::SeqCst),
                    1,
                    "{write_method} under {fault_name} MUST NEVER be retried inside ErpcClient::request"
                );
            }
        }
    }

    #[test]
    fn secant_timestamp_probe_interpolates_clamps_and_handles_edge_cases() {
        // Exact linear interpolation over a 1_000_000-block range with 12s blocks.
        let low = 20_000_000_u64;
        let high = 21_000_000_u64;
        let low_ts = 1_700_000_000_u64;
        let high_ts = low_ts + 1_000_000 * 12;
        let target_block = 20_345_678_u64;
        let target_ts = low_ts + (target_block - low) * 12;
        assert_eq!(
            next_timestamp_probe(
                low,
                high,
                low_ts,
                high_ts,
                target_ts,
                TimestampProbeStrategy::Secant
            ),
            target_block
        );

        // Equal-timestamp clamping strictly stays inside [low + 1, high - 1].
        assert_eq!(
            next_timestamp_probe(10, 20, 1_000, 1_005, 1_000, TimestampProbeStrategy::Secant),
            11
        );
        assert_eq!(
            next_timestamp_probe(10, 20, 1_000, 1_005, 1_005, TimestampProbeStrategy::Secant),
            19
        );

        // Midpoint fallback and degenerate/non-monotonic timestamps always pick midpoint.
        assert_eq!(
            next_timestamp_probe(
                10,
                20,
                1_000,
                2_000,
                1_100,
                TimestampProbeStrategy::Midpoint
            ),
            15
        );
        assert_eq!(
            next_timestamp_probe(10, 20, 2_000, 1_000, 1_500, TimestampProbeStrategy::Secant),
            15
        );

        // Large u64 ranges never overflow u128 intermediate multiplication.
        let huge = next_timestamp_probe(
            0,
            u64::MAX - 1,
            0,
            u64::MAX - 1,
            (u64::MAX - 1) / 4,
            TimestampProbeStrategy::Secant,
        );
        assert_eq!(huge, (u64::MAX - 1) / 4);
    }

    #[tokio::test(start_paused = true)]
    async fn code_batch_single_gets_fresh_transport_attempts_after_header_lag() {
        let chain = Chain::EthereumMainnet;
        let attempt = AtomicUsize::new(0);
        let (url, count) = spawn_unit_erpc(chain, move |id, method, _| {
            let n = attempt.fetch_add(1, Ordering::SeqCst);
            async move {
                assert_eq!(method, "eth_getCode");
                match n {
                    0..=2 | 4..=6 => unit_rpc_error(&id, -32000, "rate limit"),
                    3 => unit_rpc_error(&id, -32000, "header not found"),
                    _ => unit_rpc_result(&id, &json!("0x6001")),
                }
            }
        })
        .await;
        let client = unit_client(chain, url);
        let header = super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default());
        let budget = super::CodeBatchBudget::new(1);
        let code = client
            .read_code_batch_single(&header, Address::ZERO, &budget)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(code.as_ref(), &[0x60, 0x01]);
        assert_eq!(count.load(Ordering::SeqCst), 8);
        assert_eq!(client.telemetry().code_cache_misses, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn code_batch_single_does_not_replay_a_revert_mentioning_header_lag() {
        let chain = Chain::EthereumMainnet;
        let attempt = AtomicUsize::new(0);
        let (url, count) = spawn_unit_erpc(chain, move |id, _, _| {
            let first = attempt.fetch_add(1, Ordering::SeqCst) == 0;
            async move {
                if first {
                    unit_rpc_error(&id, 3, "execution reverted: header not found")
                } else {
                    unit_rpc_result(&id, &json!("0x6001"))
                }
            }
        })
        .await;
        let client = unit_client(chain, url);
        let header = super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default());
        let err = client
            .read_code_batch_single(&header, Address::ZERO, &super::CodeBatchBudget::new(1))
            .await
            .unwrap_err();
        assert!(
            matches!(err, RpcError::RpcCallFailed { detail, .. } if detail.contains("execution reverted"))
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn code_batch_failure_wakes_retry_and_rpc_permit_waiters() {
        let chain = Chain::EthereumMainnet;
        let url = Url::parse("http://127.0.0.1:4000/main/evm/1").unwrap();
        let mut client = unit_client(chain, url);
        client.rpc_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let busy = client.rpc_semaphore.acquire().await.unwrap();
        let header = super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default());
        let mut chunk = Vec::new();
        for address in [Address::repeat_byte(1), Address::repeat_byte(2)] {
            let key = CodeCacheKey {
                chain,
                block_hash: header.block_hash,
                address,
            };
            let claim = client.claim_code_flight(key).await;
            if let super::CodeFlightClaim::Leader(guard) = claim {
                chunk.push((key, guard));
            }
        }
        assert_eq!(chunk.len(), 2);

        let budget = super::CodeBatchBudget::new(2);
        let start = tokio::time::Instant::now();
        let mut failure = None;
        let stop = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let err = RpcError::RpcCallFailed {
                chain: Chain::EthereumMainnet,
                method: "eth_getCode",
                detail: "terminal sibling error".to_owned(),
            };
            super::record_code_failure(&budget, &mut failure, Address::ZERO, err).unwrap();
        };
        let waits = async {
            tokio::join!(
                budget.wait_to_retry(Duration::from_millis(200)),
                client.fetch_code_batch_chunk(&header, chunk, 2, &budget),
                client.read_code_batch_single(&header, Address::ZERO, &budget),
                stop,
            )
        };
        let (retry, outcome, single, ()) = tokio::time::timeout(Duration::from_secs(1), waits)
            .await
            .unwrap();
        assert!(!retry);
        assert!(single.unwrap().is_none());
        assert!(matches!(outcome, Ok(super::CodeBatchOutcome::Stopped)));
        assert!(client.code_coalescer.is_empty());
        assert_eq!(start.elapsed(), Duration::from_millis(5));
        drop(busy);
        assert!(
            budget
                .while_open(client.rpc_semaphore.acquire())
                .await
                .is_none()
        );
        assert_eq!(client.rpc_semaphore.available_permits(), 1);
        assert!(failure.is_some());
    }

    #[tokio::test]
    async fn code_batch_replacement_obeys_saturation_and_releases_flights_on_abort() {
        let chain = Chain::EthereumMainnet;
        let url = Url::parse("http://127.0.0.1:4000/main/evm/1").unwrap();
        let mut client = unit_client(chain, url);
        client.rpc_semaphore = Arc::new(tokio::sync::Semaphore::new(0));
        let header = super::snapshot_header(chain, &alloy_rpc_types_eth::Header::default());
        let local = CodeCacheKey {
            chain,
            block_hash: header.block_hash,
            address: Address::repeat_byte(1),
        };
        let shared = CodeCacheKey {
            address: Address::repeat_byte(2),
            ..local
        };
        let owner = client.claim_code_flight(shared).await;
        let mut leaders = Vec::new();
        let mut followers = Vec::new();
        if let super::CodeFlightClaim::Leader(guard) = client.claim_code_flight(local).await {
            leaders.push((local, guard));
        }
        if let super::CodeFlightClaim::Follower(rx) = client.claim_code_flight(shared).await {
            followers.push((shared, rx));
        }
        let mut batch = Box::pin(client.fetch_code_flights(&header, leaders, followers, 1));
        assert!(futures_util::poll!(&mut batch).is_pending());
        drop(owner);
        assert!(futures_util::poll!(&mut batch).is_pending());
        // Both guards are owned, but only one read can wait for a client permit.
        assert_eq!(client.code_coalescer.len(), 2);
        assert_eq!(client.telemetry().code_cache_misses, 1);
        drop(batch);
        assert!(client.code_coalescer.is_empty());
        client.rpc_semaphore.add_permits(1);
        assert_eq!(client.rpc_semaphore.available_permits(), 1);
    }

    #[tokio::test]
    async fn code_batch_late_reorg_wins_from_either_owner_or_replacement() {
        use tokio::sync::Semaphore;

        let chain = Chain::EthereumMainnet;
        let local = Address::repeat_byte(1);
        let shared = Address::repeat_byte(2);
        for late in [local, shared] {
            let arrived = Arc::new(Semaphore::new(0));
            let release = Arc::new((Semaphore::new(0), Semaphore::new(0)));
            let (url, requests) = spawn_unit_erpc(chain, {
                let arrived = Arc::clone(&arrived);
                let release = Arc::clone(&release);
                move |id, method, params| {
                    let arrived = Arc::clone(&arrived);
                    let release = Arc::clone(&release);
                    async move {
                        if method == "eth_getBlockByNumber" {
                            return unit_block_result(
                                &id,
                                100,
                                1000,
                                unit_hash(100),
                                unit_hash(99),
                                &json!([]),
                            );
                        }
                        assert_eq!(method, "eth_getCode");
                        arrived.add_permits(1);
                        if params.first() == Some(&json!(late)) {
                            release.1.acquire().await.unwrap().forget();
                            return unit_rpc_error(&id, -32000, "block is not canonical");
                        }
                        release.0.acquire().await.unwrap().forget();
                        unit_rpc_error(&id, -32000, "ordinary failure")
                    }
                }
            })
            .await;
            let client = unit_client(chain, url);
            let header = client
                .fetch_snapshot_header(chain, alloy_eips::BlockNumberOrTag::Latest)
                .await
                .unwrap();
            let key = CodeCacheKey {
                chain,
                block_hash: header.block_hash,
                address: shared,
            };
            let owner = client.claim_code_flight(key).await;
            let addresses = [local, shared];
            let control = async {
                // Drop the outside owner once the local read is in flight. Let
                // the ordinary failure finish before returning the reorg.
                arrived.acquire().await.unwrap().forget();
                drop(owner);
                arrived.acquire().await.unwrap().forget();
                release.0.add_permits(1);
                while client.code_coalescer.len() == 2 {
                    tokio::task::yield_now().await;
                }
                release.1.add_permits(1);
            };
            let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    client.get_codes_pinned_batch(&header, &addresses, 2),
                    control
                )
            })
            .await
            .unwrap();
            assert!(
                matches!(result, Err(RpcError::ReorgDetected { expected, .. }) if expected == header.block_hash)
            );
            assert!(client.code_coalescer.is_empty());
            assert_eq!(requests.load(Ordering::SeqCst), 4);
        }
    }

    #[test]
    fn cancelling_code_flight_during_removal_releases_its_key_and_wakes_followers() {
        use std::task::{Context, Waker};

        let key = CodeCacheKey {
            chain: Chain::EthereumMainnet,
            block_hash: B256::repeat_byte(0x11),
            address: Address::repeat_byte(1),
        };
        let map = Arc::new(scc::HashMap::new());
        let (tx, rx) = tokio::sync::watch::channel(super::CodeFlightState::Pending);
        let tx = Arc::new(tx);
        assert!(map.insert_sync(key, Arc::clone(&tx)).is_ok());
        let guard = super::CodeCoalesceCleanupGuard {
            map: Arc::clone(&map),
            key: Some(key),
            tx,
        };
        let mut finish = Box::pin(guard.finish(super::CodeFlightState::Failed));

        // Suspend removal on the occupied entry. Cancel before polling it a second time.
        let locked = map.get_sync(&key).unwrap();
        let pending = finish
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        drop(locked);
        assert!(pending.is_pending());
        drop(finish);
        assert!(map.is_empty());
        assert!(matches!(*rx.borrow(), super::CodeFlightState::Failed));
    }

    #[tokio::test]
    async fn code_cache_evicts_oldest_quarter_without_wiping_hot_entries() {
        let url = Url::parse("http://127.0.0.1:4000/main/evm/1").unwrap();
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::EthereumMainnet, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        let mut client = ErpcClient::new(config).unwrap();
        client.max_code_cache_entries = 16;

        let block_hash = B256::repeat_byte(0x11);
        let key_for = |idx: u8| CodeCacheKey {
            chain: Chain::EthereumMainnet,
            block_hash,
            address: Address::repeat_byte(idx),
        };

        // Fill cache to capacity (16 entries: 1..=16).
        for idx in 1_u8..=16 {
            client
                .insert_cached_code(key_for(idx), Bytes::from(vec![idx]))
                .await;
        }
        assert_eq!(client.code_cache.len(), 16);

        // Touch entries 1 and 2 so they become hot (LRU-promoted) before triggering eviction.
        assert_eq!(
            client.read_cached_code(&key_for(1)).await,
            Some(Bytes::from(vec![1]))
        );
        assert_eq!(
            client.read_cached_code(&key_for(2)).await,
            Some(Bytes::from(vec![2]))
        );

        // Inserting the 17th entry triggers bounded 25% eviction (4 oldest entries: 3, 4, 5, 6),
        // leaving 12 warm entries + 1 new entry = 13 entries total!
        client
            .insert_cached_code(key_for(17), Bytes::from(vec![17]))
            .await;
        assert_eq!(client.code_cache.len(), 13);

        // Coldest 4 untouched entries (3..=6) were evicted.
        for cold in 3_u8..=6 {
            assert!(
                client.read_cached_code(&key_for(cold)).await.is_none(),
                "cold entry {cold} should have been evicted"
            );
        }
        // Hot touched entries (1, 2), newer entries (7..=16), and freshly inserted entry (17) remain!
        for hot in [1_u8, 2, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17] {
            assert_eq!(
                client.read_cached_code(&key_for(hot)).await,
                Some(Bytes::from(vec![hot])),
                "hot entry {hot} must survive bounded 25% partial eviction"
            );
        }
    }

    type RecordedRequests = Arc<tokio::sync::Mutex<Vec<(String, Option<String>)>>>;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockBatchMode {
        Accept,
        Reject,
    }

    fn mock_block_json(header: &crate::types::SnapshotHeader) -> Value {
        serde_json::json!({
            "number": format!("{:#x}", header.block_number),
            "hash": format!("{:#x}", header.block_hash),
            "parentHash": format!("{:#x}", header.parent_hash),
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": format!("{:#x}", header.state_root),
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x0000000000000000000000000000000000000000",
            "mixHash": format!("{:#x}", header.prevrandao.unwrap_or(B256::ZERO)),
            "difficulty": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": format!("{:#x}", header.timestamp),
            "baseFeePerGas": format!("{:#x}", header.base_fee_per_gas),
            "transactions": [],
            "uncles": []
        })
    }

    fn build_mock_rpc_reply(
        payload: &Value,
        blk_val: &Value,
        batch_mode: MockBatchMode,
    ) -> (String, Value) {
        let reply_one = |item: &Value| -> Value {
            let id = item
                .get("id")
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));
            let method = item.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let result = match method {
                "eth_getBlockByNumber" | "eth_getBlockByHash" => blk_val.clone(),
                "eth_getCode" | "eth_call" => serde_json::json!("0x60006000f3"),
                "eth_getBalance" => serde_json::json!("0x10"),
                "eth_getTransactionCount" => serde_json::json!("0x3"),
                "eth_getStorageAt" => serde_json::json!(format!("0x{:064x}", 42_u64)),
                _ => serde_json::json!("0x0"),
            };
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result })
        };

        payload.as_array().map_or_else(
            || {
                let method = payload
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                (method, reply_one(payload))
            },
            |arr| {
                let methods = arr
                    .iter()
                    .filter_map(|x| x.get("method").and_then(|m| m.as_str()))
                    .collect::<Vec<_>>()
                    .join("+");
                let resp = if batch_mode == MockBatchMode::Reject {
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32600,
                            "message": "batch requests are not supported"
                        }
                    })
                } else {
                    Value::Array(arr.iter().map(reply_one).collect())
                };
                (format!("batch:{methods}"), resp)
            },
        )
    }

    async fn serve_header_recording_conn(
        mut stream: tokio::net::TcpStream,
        recorded: RecordedRequests,
        reject_batches: Arc<AtomicBool>,
        blk_val: Value,
        drop_after: usize,
    ) {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::guard::ERPC_SKIP_CACHE_READ_HEADER;

        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        loop {
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let Ok(n) = stream.read(&mut tmp).await else {
                    return;
                };
                let Some(chunk) = tmp.get(..n).filter(|c| !c.is_empty()) else {
                    return;
                };
                buf.extend_from_slice(chunk);
            };
            let Some(head_bytes) = buf.get(..header_end) else {
                return;
            };
            let head_str = String::from_utf8_lossy(head_bytes).into_owned();
            let mut content_len = 0usize;
            let mut skip_hdr: Option<String> = None;
            for line in head_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if kl == ERPC_SKIP_CACHE_READ_HEADER {
                        skip_hdr = Some(v.trim().to_owned());
                    }
                }
            }
            while buf.len() < header_end + content_len {
                let Ok(n) = stream.read(&mut tmp).await else {
                    return;
                };
                let Some(chunk) = tmp.get(..n).filter(|c| !c.is_empty()) else {
                    return;
                };
                buf.extend_from_slice(chunk);
            }
            let Some(body_slice) = buf.get(header_end..header_end + content_len) else {
                return;
            };
            let payload: Value = serde_json::from_slice(body_slice).unwrap();
            buf.drain(..header_end + content_len);

            let batch_mode = if reject_batches.load(Ordering::SeqCst) {
                MockBatchMode::Reject
            } else {
                MockBatchMode::Accept
            };
            let (method_summary, resp_json) = build_mock_rpc_reply(&payload, &blk_val, batch_mode);
            {
                let mut log = recorded.lock().await;
                log.push((method_summary, skip_hdr));
                if log.len() > drop_after {
                    return;
                }
            }

            let out = serde_json::to_vec(&resp_json).unwrap();
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                out.len()
            );
            if stream.write_all(resp_head.as_bytes()).await.is_err()
                || stream.write_all(&out).await.is_err()
            {
                return;
            }
        }
    }

    async fn spawn_header_recording_mock(
        header: &crate::types::SnapshotHeader,
        drop_after: usize,
    ) -> (
        ErpcClient,
        RecordedRequests,
        Arc<AtomicBool>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let recorded: RecordedRequests = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let reject_batches = Arc::new(AtomicBool::new(false));
        let reject_batches_srv = Arc::clone(&reject_batches);
        let block_json = mock_block_json(header);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_header_recording_conn(
                    stream,
                    Arc::clone(&recorded_srv),
                    Arc::clone(&reject_batches_srv),
                    block_json.clone(),
                    drop_after,
                ));
            }
        });

        let url = Url::parse(&format!("http://{addr}/main/evm/1")).unwrap();
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::EthereumMainnet, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        (
            ErpcClient::new(config).unwrap(),
            recorded,
            reject_batches,
            srv_handle,
        )
    }

    #[tokio::test]
    async fn skip_cache_read_directive_wired_for_live_canonicality_paths_only() {
        use std::sync::atomic::Ordering;

        use alloy_primitives::U256;

        use crate::guard::ERPC_SKIP_CACHE_READ_HEADER;

        let header = live_test_header();
        let (client, recorded, reject_batches, srv_handle) =
            spawn_header_recording_mock(&header, usize::MAX).await;
        let target = Address::repeat_byte(0x22);
        let cached_target = Address::repeat_byte(0x33);

        // 1. Live-canonicality & uncached paths MUST send `x-erpc-skip-cache-read: true`.
        let code = client
            .get_code_pinned_uncached(&header, target)
            .await
            .unwrap();
        assert_eq!(code.as_ref(), &[0x60, 0x00, 0x60, 0x00, 0xf3]);
        client.verify_header_canonical(&header).await.unwrap();
        // Cold miss + warm hit revalidation both prove live canonicality uncached.
        assert_eq!(
            client
                .get_code_pinned(&header, cached_target)
                .await
                .unwrap()
                .len(),
            5
        );
        assert_eq!(
            client
                .get_code_pinned(&header, cached_target)
                .await
                .unwrap()
                .len(),
            5
        );
        let state_batched = client
            .get_account_state_pinned(&header, target)
            .await
            .unwrap();
        assert_eq!(
            (state_batched.0, state_batched.1.len(), state_batched.2),
            (U256::from(0x10_u64), 5, 3)
        );
        reject_batches.store(true, Ordering::SeqCst);
        let state_fallback = client
            .get_account_state_pinned(&header, target)
            .await
            .unwrap();
        assert_eq!(
            (state_fallback.0, state_fallback.1.len(), state_fallback.2),
            (U256::from(0x10_u64), 5, 3)
        );

        // 2. Normal cached EIP-1898 paths MUST NOT send `x-erpc-skip-cache-read`.
        let _ = client
            .eth_call_pinned(&header, target, Bytes::from_static(&[1, 2, 3, 4]))
            .await
            .unwrap();
        let _ = client
            .get_storage_at_pinned(&header, target, U256::from(1_u64))
            .await
            .unwrap();
        let _ = client.get_balance_pinned(&header, target).await.unwrap();
        let _ = client
            .get_transaction_count_pinned(&header, target)
            .await
            .unwrap();
        let _ = client
            .fetch_block_by_hash(Chain::EthereumMainnet, header.block_hash)
            .await
            .unwrap();

        let log = recorded.lock().await.clone();
        srv_handle.abort();

        assert_eq!(log.len(), 14, "unexpected request log: {log:?}");
        for (idx, (method, hdr)) in log.iter().take(9).enumerate() {
            assert_eq!(
                hdr.as_deref(),
                Some("true"),
                "live/uncached request #{idx} ({method}) MUST send {ERPC_SKIP_CACHE_READ_HEADER}: true"
            );
        }
        for (idx, (method, hdr)) in log.iter().skip(9).enumerate() {
            assert_eq!(
                hdr.as_deref(),
                None,
                "normal pinned request #{} ({method}) must NOT send {ERPC_SKIP_CACHE_READ_HEADER}",
                idx + 9
            );
        }
    }

    fn live_test_header() -> crate::types::SnapshotHeader {
        crate::types::SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number: 21_600_000_u64,
            block_hash: B256::repeat_byte(0xAB),
            parent_hash: B256::repeat_byte(0xCD),
            state_root: B256::repeat_byte(0x11),
            timestamp: 1_735_000_000_u64,
            base_fee_per_gas: 1_000_000_000_u128,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x44)),
        }
    }

    #[tokio::test]
    async fn late_wave_disconnect_stops_after_one_slot_and_releases_rpc_permits() {
        let header = live_test_header();
        // Serve the initial probe and four full batches, then drop every request.
        let (client, recorded, _, server) = spawn_header_recording_mock(&header, 5).await;
        let capacity = client.rpc_semaphore.available_permits();
        let schedule = vec![header; 512];
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.verify_headers_canonical(&schedule),
        )
        .await
        .expect("a failed recovery must terminate");
        assert!(matches!(result, Err(RpcError::RpcCallFailed { .. })));
        assert_eq!(client.rpc_semaphore.available_permits(), capacity);
        assert!(client.is_json_rpc_batch_supported(header.chain));
        assert_eq!(client.telemetry().canonical_checks, 416);
        let log = recorded.lock().await;
        assert_eq!(
            log.len(),
            12,
            "five successes, four drops and three single attempts"
        );
        assert!(
            log.iter()
                .all(|(_, bypass)| bypass.as_deref() == Some("true"))
        );

        drop(log);

        // Cancelling a subsequent in-flight read must also free the shared permit.
        let mut pending = Box::pin(client.verify_headers_canonical(&schedule));
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert_eq!(client.rpc_semaphore.available_permits(), capacity - 1);
        drop(pending);
        assert_eq!(client.rpc_semaphore.available_permits(), capacity);
        server.abort();
    }

    #[tokio::test]
    async fn skip_cache_read_directive_wired_for_batched_canonical_header_checks() {
        use std::sync::atomic::Ordering;

        use crate::guard::ERPC_SKIP_CACHE_READ_HEADER;

        let header = live_test_header();
        let (client, recorded, reject_batches, srv_handle) =
            spawn_header_recording_mock(&header, usize::MAX).await;

        // Single-height, batched multi-height, and non-batch fallback canonicality checks must
        // all send `X-ERPC-Skip-Cache-Read: true`.
        let single = client
            .fetch_headers_by_number_batch(Chain::EthereumMainnet, &[header.block_number])
            .await
            .unwrap();
        assert_eq!(single.len(), 1);
        let batched = client
            .fetch_headers_by_number_batch(
                Chain::EthereumMainnet,
                &[header.block_number, header.block_number + 1],
            )
            .await
            .unwrap();
        assert_eq!(batched.len(), 2);
        reject_batches.store(true, Ordering::SeqCst);
        let fallback = client
            .fetch_headers_by_number_batch(
                Chain::EthereumMainnet,
                &[header.block_number, header.block_number + 2],
            )
            .await
            .unwrap();
        assert_eq!(fallback.len(), 2);

        let log = recorded.lock().await.clone();
        srv_handle.abort();
        assert_eq!(log.len(), 5, "unexpected request log: {log:?}");
        for (idx, (method, hdr)) in log.iter().enumerate() {
            assert_eq!(
                hdr.as_deref(),
                Some("true"),
                "batched canonical header request #{idx} ({method}) MUST send {ERPC_SKIP_CACHE_READ_HEADER}: true"
            );
        }
    }

    async fn spawn_single_object_error_mock(
        blk_val: Value,
    ) -> (u16, RecordedRequests, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::guard::ERPC_SKIP_CACHE_READ_HEADER;

        let recorded: RecordedRequests = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let recorded_conn = Arc::clone(&recorded_srv);
                let blk_conn = blk_val.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0_u8; 65_536];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let mut parts = req.splitn(2, "\r\n\r\n");
                    let head = parts.next().unwrap_or("");
                    let body = parts.next().unwrap_or("");
                    let skip_hdr = head.lines().find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case(ERPC_SKIP_CACHE_READ_HEADER)
                            .then(|| v.trim().to_owned())
                    });
                    let payload: Value =
                        serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
                    let id = payload
                        .get("id")
                        .cloned()
                        .unwrap_or_else(|| serde_json::json!(1));
                    let method = payload.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    recorded_conn
                        .lock()
                        .await
                        .push((method.to_owned(), skip_hdr));
                    let resp_body = match method {
                        "eth_getBlockByNumber" | "eth_getBlockByHash" => {
                            serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": blk_conn })
                        }
                        _ => serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": format!("unsupported {method}") }
                        }),
                    }
                    .to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = socket.write_all(http.as_bytes()).await;
                });
            }
        });
        (port, recorded, srv_handle)
    }

    #[tokio::test]
    async fn single_object_batch_rejection_colliding_with_id_one_falls_back_cleanly() {
        use crate::guard::ERPC_SKIP_CACHE_READ_HEADER;
        use crate::types::SnapshotHeader;

        let header = SnapshotHeader {
            chain: Chain::Base,
            block_number: 63_900_010_u64,
            block_hash: B256::repeat_byte(0xD3),
            parent_hash: B256::repeat_byte(0x22),
            state_root: B256::repeat_byte(0x33),
            timestamp: 1_735_000_000_u64,
            base_fee_per_gas: 1_000_000_000_u128,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x44)),
        };
        let (port, recorded, srv_handle) =
            spawn_single_object_error_mock(mock_block_json(&header)).await;

        let mut endpoints = BTreeMap::new();
        endpoints.insert(
            Chain::Base,
            Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        );
        let cfg = ErpcConfig::from_endpoints(
            endpoints,
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .unwrap();
        let client = ErpcClient::new(cfg).unwrap();

        // Issue one uncached call (`id = 0`) so the next uncached batch starts at `id = 1`,
        // matching the non-batch server's defaulted `id = 1` error response.
        client.verify_header_canonical(&header).await.unwrap();
        let headers = client
            .fetch_headers_by_number_batch(
                Chain::Base,
                &[header.block_number, header.block_number + 1],
            )
            .await
            .unwrap();
        assert_eq!(headers.len(), 2);
        assert!(
            !client.is_json_rpc_batch_supported(Chain::Base),
            "batching must be disabled after non-batch single-object response"
        );

        let log = recorded.lock().await.clone();
        srv_handle.abort();
        assert!(
            log.iter().all(|(_, hdr)| hdr.as_deref() == Some("true")),
            "all uncached calls including fallback must preserve {ERPC_SKIP_CACHE_READ_HEADER}: true; log={log:?}"
        );
    }

    #[derive(Clone)]
    enum MockReceiptAction {
        Pending,
        Receipt {
            reported_tx_hash: B256,
            block_hash: B256,
            block_number: u64,
        },
        RpcError(&'static str),
    }

    struct ReceiptMockConfig {
        actions: BTreeMap<B256, MockReceiptAction>,
        block_by_hash: BTreeMap<B256, (u64, B256)>,
        canonical_hash_by_number: BTreeMap<u64, B256>,
        receipt_delay_ms: u64,
        delay_overrides: BTreeMap<B256, u64>,
    }

    struct ReceiptMockHandle {
        client: ErpcClient,
        receipt_calls: Arc<AtomicUsize>,
        block_calls: Arc<AtomicUsize>,
        max_in_flight: Arc<AtomicUsize>,
        server: tokio::task::JoinHandle<()>,
    }

    fn mock_receipt_block_json(block_number: u64, block_hash: B256) -> Value {
        serde_json::json!({
            "number": format!("{block_number:#x}"),
            "hash": format!("{block_hash:#x}"),
            "parentHash": format!("{:#x}", B256::repeat_byte(0x01)),
            "nonce": "0x0000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "stateRoot": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "miner": "0x0000000000000000000000000000000000000000",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "difficulty": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1c9c380",
            "gasUsed": "0x5208",
            "timestamp": "0x6553f100",
            "baseFeePerGas": "0x3b9aca00",
            "transactions": [],
            "uncles": []
        })
    }

    fn mock_receipt_json(tx_hash: B256, block_hash: B256, block_number: u64) -> Value {
        serde_json::json!({
            "transactionHash": format!("{tx_hash:#x}"),
            "transactionIndex": "0x0",
            "blockHash": format!("{block_hash:#x}"),
            "blockNumber": format!("{block_number:#x}"),
            "from": "0x1111111111111111111111111111111111111111",
            "to": "0x2222222222222222222222222222222222222222",
            "cumulativeGasUsed": "0x5208",
            "effectiveGasPrice": "0x3b9aca00",
            "gasUsed": "0x5208",
            "contractAddress": null,
            "logs": [],
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "status": "0x1",
            "type": "0x2"
        })
    }

    #[tokio::test]
    async fn canonical_header_lookup_splits_once_and_preserves_live_reorg_detection() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let (url, posts) = spawn_unit_erpc_post(chain, move |request| async move {
            let batch = request.as_array().unwrap();
            if batch.len() > 3 {
                return PostResponse::BatchTooLarge;
            }
            let replies = batch.iter().rev().map(|item| {
                let id = item.get("id").unwrap();
                let n = parse_hex_block(item.pointer("/params/0")).unwrap();
                match item.get("method").and_then(Value::as_str) {
                    Some("eth_getTransactionReceipt") => {
                        unit_rpc_result(id, &mock_receipt_json(hash(n), hash(1000 + n), 1000 + n))
                    }
                    Some("eth_getBlockByNumber") if n == 1004 => {
                        unit_rpc_result(id, &mock_receipt_block_json(n, hash(9999)))
                    }
                    Some("eth_getBlockByHash" | "eth_getBlockByNumber") => {
                        unit_rpc_result(id, &mock_receipt_block_json(n, hash(n)))
                    }
                    _ => unit_rpc_error(id, -32601, "method not found"),
                }
            });
            PostResponse::Json(Value::Array(replies.collect()))
        })
        .await;
        let client = unit_client(chain, url);
        let headers = client
            .fetch_headers_by_number_batch(chain, &[3, 1, 4, 1, 5, 2])
            .await
            .unwrap();
        assert_eq!(headers.len(), 5);
        for (n, header) in headers {
            assert_eq!(header.block_hash, hash(n));
        }
        assert_eq!(posts.load(Ordering::SeqCst), 3);
        let receipts = client
            .get_receipts_canonical_batch(chain, &[hash(1), hash(2), hash(3)])
            .await
            .unwrap();
        assert_eq!(receipts.len(), 3);
        assert_eq!(posts.load(Ordering::SeqCst), 7);
        let result = client
            .get_receipts_canonical_batch(chain, &[hash(4), hash(2), hash(3)])
            .await;
        assert!(matches!(result, Err(RpcError::ReorgDetected { .. })));
        assert_eq!(posts.load(Ordering::SeqCst), 11);
        assert!(client.is_json_rpc_batch_supported(chain));
    }

    #[tokio::test]
    async fn receipt_header_retries_share_capacity_and_recover_a_drop_and_http_429() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let peak = Arc::new(AtomicUsize::new(0));
        let (url, posts) = spawn_unit_erpc_post(chain, {
            let peak = Arc::clone(&peak);
            let active = Arc::new(AtomicUsize::new(0));
            let singles = Arc::new(AtomicUsize::new(0));
            move |request| {
                let peak = Arc::clone(&peak);
                let active = Arc::clone(&active);
                let singles = Arc::clone(&singles);
                async move {
                    if let Some(batch) = request.as_array() {
                        let replies = batch.iter().map(|item| {
                            let id = item.get("id").unwrap();
                            let n = parse_hex_block(item.pointer("/params/0")).unwrap();
                            match item.get("method").and_then(Value::as_str) {
                                Some("eth_getTransactionReceipt") => unit_rpc_result(
                                    id,
                                    &mock_receipt_json(hash(n), hash(1000 + n), 1000 + n),
                                ),
                                // Only the first hash in each caller's batch succeeds.
                                Some("eth_getBlockByHash") if !matches!(n, 1001 | 1101) => {
                                    unit_rpc_error(id, -32000, "header not found")
                                }
                                Some("eth_getBlockByHash" | "eth_getBlockByNumber") => {
                                    unit_rpc_result(id, &mock_receipt_block_json(n, hash(n)))
                                }
                                _ => unit_rpc_error(id, -32601, "unexpected method"),
                            }
                        });
                        return PostResponse::Json(Value::Array(replies.collect()));
                    }

                    assert_eq!(
                        request.get("method").and_then(Value::as_str),
                        Some("eth_getBlockByHash")
                    );
                    let n = parse_hex_block(request.pointer("/params/0")).unwrap();
                    assert!(!matches!(n, 1001 | 1101), "retried a successful hash");
                    match singles.fetch_add(1, Ordering::SeqCst) {
                        0 => return PostResponse::DropSocket,
                        1 => return PostResponse::TooManyRequests,
                        _ => {}
                    }
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    PostResponse::Json(unit_rpc_result(
                        request.get("id").unwrap(),
                        &mock_receipt_block_json(n, hash(n)),
                    ))
                }
            }
        })
        .await;

        let client = unit_client(chain, url);
        let verify = async |start| {
            let txs: Vec<_> = (start..start + 96).map(hash).collect();
            let receipts = client
                .get_receipts_canonical_batch(chain, &txs)
                .await
                .unwrap();
            for n in start..start + 96 {
                let receipt = receipts.get(&hash(n)).unwrap().as_ref().unwrap();
                assert_eq!(receipt.header.block_hash, hash(1000 + n));
                assert_eq!(receipt.header.block_number, 1000 + n);
            }
        };
        tokio::join!(verify(1), verify(101));
        assert_eq!(client.telemetry().canonical_checks, 192);
        assert_eq!(posts.load(Ordering::SeqCst), 2 * (3 + 95) + 2);
        let observed = peak.load(Ordering::SeqCst);
        assert!(
            (2..=super::DEFAULT_CODE_BATCH_CONCURRENCY).contains(&observed),
            "expected a shared retry limit across callers, saw {observed}"
        );
    }

    fn missing_header_batch(batch: &[Value]) -> PostResponse {
        PostResponse::Json(Value::Array(
            batch
                .iter()
                .map(|item| {
                    unit_rpc_error(
                        item.get("id").unwrap_or(&Value::Null),
                        -32000,
                        "header not found",
                    )
                })
                .collect(),
        ))
    }

    #[tokio::test]
    async fn receipt_header_retries_leave_room_for_competing_probes_during_a_stall() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let (url, posts) = spawn_unit_erpc_post(chain, {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            let dropped = Arc::new(AtomicBool::new(false));
            let probes = Arc::new(tokio::sync::Barrier::new(2));
            move |request| {
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                let dropped = Arc::clone(&dropped);
                let probes = Arc::clone(&probes);
                async move {
                    if let Some(batch) = request.as_array() {
                        return missing_header_batch(batch);
                    }
                    let id = request.get("id").unwrap();
                    let n = parse_hex_block(request.pointer("/params/0")).unwrap();
                    if n == 101 && !dropped.swap(true, Ordering::SeqCst) {
                        return PostResponse::DropSocket;
                    }
                    if matches!(n, 101 | 102) {
                        probes.wait().await;
                        return PostResponse::Json(unit_rpc_result(id, &Value::Null));
                    }
                    // Let both larger batches pass their probes, then stall all other reads.
                    started.add_permits(1);
                    if !matches!(n, 1 | 2 | 25 | 26) {
                        let _released = release.acquire().await.unwrap();
                    }
                    PostResponse::Json(unit_rpc_result(id, &mock_receipt_block_json(n, hash(n))))
                }
            }
        })
        .await;

        let client = unit_client(chain, url);
        let hashes: Vec<_> = (1..=48).map(hash).collect();
        let (a, b) = hashes.split_at(24);
        let competitor = async {
            let slots = super::RECEIPT_BULK_LIMIT + 2 * super::RECEIPT_RETRY_PROBES;
            let _started = started
                .acquire_many(u32::try_from(slots).unwrap())
                .await
                .unwrap();
            // The smaller call must recover the dropped first read and report its
            // error before either larger batch can finish.
            let err = client
                .fetch_canonical_block_pairs_batch(chain, &[hash(101), hash(102)], &[])
                .await
                .unwrap_err();
            assert!(
                matches!(&err, RpcError::BlockNotFound { selector, .. } if selector == &hash(101).to_string()),
                "wrong competing retry error: {err:?}"
            );
            release.add_permits(super::RECEIPT_BULK_LIMIT);
        };
        let (first, second, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                client.fetch_canonical_block_pairs_batch(chain, a, &[]),
                client.fetch_canonical_block_pairs_batch(chain, b, &[]),
                competitor
            )
        })
        .await
        .expect("stalled bulk retries must not block another caller's probes");
        assert_eq!(first.unwrap().0.len(), a.len());
        assert_eq!(second.unwrap().0.len(), b.len());
        assert_eq!(posts.load(Ordering::SeqCst), 3 + hashes.len() + 2 + 1);
    }

    #[tokio::test]
    async fn receipt_header_retries_survive_a_probe_storm_and_release_cancelled_slots() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let (url, posts) = spawn_unit_erpc_post(chain, {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            move |request| {
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                async move {
                    let id = request.get("id").unwrap();
                    let n = parse_hex_block(request.pointer("/params/0")).unwrap();
                    if n <= 24 {
                        started.add_permits(1);
                        release.notified().await;
                    }
                    PostResponse::Json(unit_rpc_result(id, &mock_receipt_block_json(n, hash(n))))
                }
            }
        })
        .await;

        let client = &unit_client(chain, url);
        // Pass both probes and pause before bulk reads while competing probes arrive.
        let batch = super::ReceiptRetryBatch::new(client, chain, 4);
        let (a, b) = tokio::join!(batch.read(hash(99), 0), batch.read(hash(100), 1));
        a.unwrap();
        b.unwrap();
        let probe_limit =
            super::DEFAULT_CODE_BATCH_CONCURRENCY - usize::from(super::RECEIPT_BULK_RESERVE);
        let probes = (0..12).map(|i| async move {
            let pair = [hash(2 * i + 1), hash(2 * i + 2)];
            client
                .retry_receipt_headers(chain, &pair, &mut BTreeMap::new())
                .await
        });
        let bulk = async {
            let slots = u32::try_from(probe_limit).unwrap();
            let _started = started.acquire_many(slots).await.unwrap();
            // Reads from a batch that already passed its probes must still progress.
            let (a, b) = tokio::join!(batch.read(hash(101), 2), batch.read(hash(102), 3));
            assert_eq!(a.unwrap().block_number, 101);
            assert_eq!(b.unwrap().block_number, 102);
        };
        // Drop both the in-flight and queued probes as soon as the bulk reads finish.
        let progressed = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                biased;
                _ = futures_util::future::join_all(probes) => false,
                () = bulk => true,
            }
        })
        .await
        .expect("probe pairs must leave room for bulk reads");
        release.notify_waiters();
        assert!(progressed, "stalled probes unexpectedly completed");
        assert_eq!(posts.load(Ordering::SeqCst), probe_limit + 4);
        assert_eq!(
            client.receipt_retry_semaphore.available_permits(),
            super::DEFAULT_CODE_BATCH_CONCURRENCY
        );
        assert_eq!(
            client.receipt_probe_semaphore.available_permits(),
            super::DEFAULT_CODE_BATCH_CONCURRENCY
        );
    }

    #[tokio::test]
    async fn receipt_header_retries_reclaim_all_probe_slots_after_bulk_cancellation() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let started = Arc::new(tokio::sync::Semaphore::new(0));
        let (url, posts) = spawn_unit_erpc(chain, {
            let started = Arc::clone(&started);
            let barrier = Arc::new(tokio::sync::Barrier::new(
                super::DEFAULT_CODE_BATCH_CONCURRENCY,
            ));
            move |id, _, params| {
                let started = Arc::clone(&started);
                let barrier = Arc::clone(&barrier);
                async move {
                    let n = parse_hex_block(params.first()).unwrap();
                    if n <= 24 {
                        started.add_permits(1);
                        barrier.wait().await;
                    }
                    unit_rpc_result(&id, &mock_receipt_block_json(n, hash(n)))
                }
            }
        })
        .await;
        let client = &unit_client(chain, url);
        let batch = super::ReceiptRetryBatch::new(client, chain, 4);
        let (a, b) = tokio::join!(batch.read(hash(101), 0), batch.read(hash(102), 1));
        a.unwrap();
        b.unwrap();
        let pairs = (0..12).map(|i| async move {
            let pair = [hash(2 * i + 1), hash(2 * i + 2)];
            let mut headers = BTreeMap::new();
            client
                .retry_receipt_headers(chain, &pair, &mut headers)
                .await
                .unwrap();
            assert_eq!(headers.len(), pair.len());
        });
        // No third slot can open. Cancelling the wide batch must wake the last
        // two probes so all 24 requests can reach the server barrier.
        let cancel = async {
            let limit =
                super::DEFAULT_CODE_BATCH_CONCURRENCY - usize::from(super::RECEIPT_BULK_RESERVE);
            let _started = started
                .acquire_many(u32::try_from(limit).unwrap())
                .await
                .unwrap();
            assert_eq!(client.receipt_wide_batches.load(Ordering::SeqCst), 1);
            drop(batch);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(futures_util::future::join_all(pairs), cancel);
        })
        .await
        .expect("probe-only traffic should fit in one wave");
        assert_eq!(client.receipt_wide_batches.load(Ordering::SeqCst), 0);
        assert_eq!(
            posts.load(Ordering::SeqCst),
            super::DEFAULT_CODE_BATCH_CONCURRENCY + 2
        );
    }

    #[tokio::test]
    async fn receipt_header_retries_make_progress_across_a_cancelled_waiter() {
        use futures_util::FutureExt;

        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        for len in [2, 4] {
            let (url, posts) = spawn_unit_erpc(chain, move |id, _, params| async move {
                let n = parse_hex_block(params.first()).unwrap();
                unit_rpc_result(&id, &mock_receipt_block_json(n, hash(n)))
            })
            .await;
            let client = &unit_client(chain, url);
            let run = async |start, count| {
                let keys: Vec<_> = (start..start + count).map(hash).collect();
                let mut headers = BTreeMap::new();
                client
                    .retry_receipt_headers(chain, &keys, &mut headers)
                    .await
                    .unwrap();
                assert_eq!(headers.len(), keys.len());
            };
            let all = u32::try_from(super::DEFAULT_CODE_BATCH_CONCURRENCY).unwrap();
            let mut busy = client
                .receipt_probe_semaphore
                .acquire_many(all)
                .await
                .unwrap();
            let mut first = Box::pin(run(101, len));
            assert!(first.as_mut().now_or_never().is_none());
            // Return only two slots and queue a competitor before the first caller
            // resumes. Cancel that competitor with another wide batch behind it.
            drop(busy.split(super::RECEIPT_RETRY_PROBES).unwrap());
            let mut withdrawn = Box::pin(run(201, 4));
            assert!(withdrawn.as_mut().now_or_never().is_none());
            assert!(first.as_mut().now_or_never().is_none());
            let mut last = Box::pin(run(301, 4));
            assert!(last.as_mut().now_or_never().is_none());
            drop(withdrawn);
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(first, last);
            })
            .await
            .expect("a reserve wait must not block a later batch's probes");
            assert_eq!(
                posts.load(Ordering::SeqCst),
                usize::try_from(len + 4).unwrap()
            );
            assert_eq!(
                client.receipt_probe_semaphore.available_permits(),
                super::RECEIPT_RETRY_PROBES
            );
            assert_eq!(client.receipt_wide_batches.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn receipt_header_retries_do_not_widen_under_persistent_http_429() {
        let chain = Chain::Base;
        let (url, posts) = spawn_unit_erpc_post(chain, |request| async move {
            request
                .as_array()
                .map_or(PostResponse::TooManyRequests, |batch| {
                    missing_header_batch(batch)
                })
        })
        .await;
        let client = unit_client(chain, url);
        let hashes: Vec<_> = (1..=96).map(unit_hash).collect();
        let err = client
            .fetch_canonical_block_pairs_batch(chain, &hashes, &[])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RpcError::RpcCallFailed { method: "eth_getBlockByHash", detail, .. }
                if detail.contains("429")),
            "unexpected error: {err:?}"
        );
        let attempts = usize::try_from(1 + super::MAX_TRANSIENT_READ_RETRIES).unwrap();
        let singles = posts.load(Ordering::SeqCst) - 1;
        assert!(
            (attempts..=super::RECEIPT_RETRY_PROBES * attempts).contains(&singles),
            "expected transport retries only for the initial probes, got {singles}"
        );
        assert_eq!(
            client.receipt_retry_semaphore.available_permits(),
            super::DEFAULT_CODE_BATCH_CONCURRENCY
        );
    }

    #[tokio::test]
    async fn receipt_header_retries_release_reserve_after_a_failed_probe() {
        let chain = Chain::Base;
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let release = Arc::new(tokio::sync::Notify::new());
        let (url, posts) = spawn_unit_erpc(chain, {
            let release = Arc::clone(&release);
            move |id, _, params| {
                let release = Arc::clone(&release);
                async move {
                    let n = parse_hex_block(params.first()).unwrap();
                    match n {
                        1 => {
                            release.notified().await;
                            unit_rpc_result(&id, &mock_receipt_block_json(n, hash(99)))
                        }
                        2 => unit_rpc_result(&id, &Value::Null),
                        _ => {
                            assert_eq!(n, 4, "failed probes must not widen");
                            unit_rpc_result(&id, &mock_receipt_block_json(n, hash(n)))
                        }
                    }
                }
            }
        })
        .await;
        let client = &unit_client(chain, url);
        let held = super::DEFAULT_CODE_BATCH_CONCURRENCY - super::RECEIPT_RETRY_PROBES;
        let _busy = client
            .receipt_probe_semaphore
            .acquire_many(u32::try_from(held).unwrap())
            .await
            .unwrap();
        let wide = [hash(1), hash(2), hash(3)];
        let late = async {
            let mut headers = BTreeMap::new();
            client
                .retry_receipt_headers(chain, &[hash(4)], &mut headers)
                .await
                .unwrap();
            assert_eq!(headers.get(&hash(4)).unwrap().block_number, 4);
            release.notify_one();
        };
        let err = tokio::time::timeout(Duration::from_secs(5), async {
            let mut headers = BTreeMap::new();
            let (result, ()) = tokio::join!(
                biased;
                client.retry_receipt_headers(chain, &wide, &mut headers),
                late
            );
            result.unwrap_err()
        })
        .await
        .expect("the second probe's failure must free capacity while the first is pending");
        assert!(
            matches!(err, RpcError::ReorgDetected { expected, observed, .. }
            if expected == hash(1) && observed == hash(99))
        );
        assert_eq!(posts.load(Ordering::SeqCst), 3);
        assert_eq!(client.receipt_wide_batches.load(Ordering::SeqCst), 0);
        assert_eq!(
            client.receipt_probe_semaphore.available_permits(),
            super::RECEIPT_RETRY_PROBES
        );
    }

    #[tokio::test]
    async fn receipt_header_retries_report_the_first_queued_error_and_stop() {
        let chain = Chain::Base;
        let (url, posts) = spawn_unit_erpc_post(chain, {
            let second = Arc::new(tokio::sync::Notify::new());
            move |request| {
                let second = Arc::clone(&second);
                async move {
                    if let Some(batch) = request.as_array() {
                        return missing_header_batch(batch);
                    }
                    let id = request.get("id").unwrap();
                    if request.pointer("/params/0") == Some(&json!(unit_hash(1))) {
                        // Return a mismatched hash after a later lookup has already failed.
                        second.notified().await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        return PostResponse::Json(unit_rpc_result(
                            id,
                            &mock_receipt_block_json(1, unit_hash(99)),
                        ));
                    }
                    second.notify_one();
                    PostResponse::Json(unit_rpc_result(id, &Value::Null))
                }
            }
        })
        .await;

        let client = unit_client(chain, url);
        // Simulate earlier probes still holding all but two slots. This batch
        // must be able to use both remaining slots before it can widen.
        let busy = super::DEFAULT_CODE_BATCH_CONCURRENCY - super::RECEIPT_RETRY_PROBES;
        let _stalled = client
            .receipt_probe_semaphore
            .acquire_many(u32::try_from(busy).unwrap())
            .await
            .unwrap();
        let hashes: Vec<_> = (1..=48).map(unit_hash).collect();
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            client.fetch_canonical_block_pairs_batch(chain, &hashes, &[]),
        )
        .await
        .expect("the first retry must overlap a later retry")
        .unwrap_err();
        assert!(
            matches!(err, RpcError::ReorgDetected { expected, observed, .. }
                if expected == unit_hash(1) && observed == unit_hash(99)),
            "wrong retry error: {err:?}"
        );
        assert_eq!(
            posts.load(Ordering::SeqCst),
            1 + super::RECEIPT_RETRY_PROBES
        );
    }

    #[tokio::test]
    async fn receipt_header_retries_cancel_later_work_while_an_earlier_read_stalls() {
        let chain = Chain::Base;
        let started = Arc::new(tokio::sync::Barrier::new(4));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let hash = |n: u64| B256::left_padding_from(&n.to_be_bytes());
        let (url, posts) = spawn_unit_erpc_post(chain, {
            let started = Arc::clone(&started);
            let release = Arc::clone(&release);
            move |request| {
                let started = Arc::clone(&started);
                let release = Arc::clone(&release);
                async move {
                    if let Some(batch) = request.as_array() {
                        return missing_header_batch(batch);
                    }
                    let id = request.get("id").unwrap();
                    let n = parse_hex_block(request.pointer("/params/0")).unwrap();
                    if (3..=5).contains(&n) {
                        started.wait().await;
                        if n == 4 {
                            return PostResponse::Json(unit_rpc_result(id, &Value::Null));
                        }
                        let _released = release.acquire().await.unwrap();
                    }
                    PostResponse::Json(unit_rpc_result(id, &mock_receipt_block_json(n, hash(n))))
                }
            }
        })
        .await;

        // After two successful probes, keep three reads active and the rest waiting
        // for permits. The error at 4 must cancel 5 and all queued work before 3 returns.
        let mut client = unit_client(chain, url);
        client.receipt_retry_semaphore = tokio::sync::Semaphore::new(3);
        let hashes: Vec<_> = (1..=48).map(hash).collect();
        let control = async {
            started.wait().await;
            let _freed = client
                .receipt_retry_semaphore
                .acquire_many(2)
                .await
                .unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 1 + 5);
            release.add_permits(2);
        };
        let err = tokio::time::timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(
                client.fetch_canonical_block_pairs_batch(chain, &hashes, &[]),
                control
            );
            result.unwrap_err()
        })
        .await
        .expect("the stalled read must not retain later retries' permits");
        assert!(
            matches!(&err, RpcError::BlockNotFound { selector, .. } if selector == &hash(4).to_string()),
            "wrong retry error: {err:?}"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 1 + 5);
        assert_eq!(client.receipt_retry_semaphore.available_permits(), 3);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "in-process HTTP/1.1 keep-alive JSON-RPC mock server for concurrent receipt tests"
    )]
    async fn spawn_receipt_mock(cfg: ReceiptMockConfig) -> ReceiptMockHandle {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use serde_json::{Value, json};
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
        use tokio::net::TcpListener;

        let cfg = Arc::new(cfg);
        let receipt_calls = Arc::new(AtomicUsize::new(0));
        let block_calls = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind receipt mock rpc");
        let port = listener.local_addr().expect("local addr").port();

        let rc_srv = Arc::clone(&receipt_calls);
        let bc_srv = Arc::clone(&block_calls);
        let if_srv = Arc::clone(&in_flight);
        let mf_srv = Arc::clone(&max_in_flight);

        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cfg = Arc::clone(&cfg);
                let rc = Arc::clone(&rc_srv);
                let bc = Arc::clone(&bc_srv);
                let in_fl = Arc::clone(&if_srv);
                let max_fl = Arc::clone(&mf_srv);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    loop {
                        let mut content_len = 0_usize;
                        loop {
                            let mut line = String::new();
                            let Ok(n) = reader.read_line(&mut line).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            if line == "\r\n" || line == "\n" {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0_u8; content_len];
                        if reader.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        let id = req.get("id").cloned().unwrap_or_else(|| json!(1));
                        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                        let resp_val = match method {
                            "eth_getTransactionReceipt" => {
                                let _ = rc.fetch_add(1, Ordering::SeqCst);
                                let cur = in_fl.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                                let _ = max_fl.fetch_max(cur, Ordering::SeqCst);
                                let raw_hash = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let parsed = raw_hash.parse::<B256>().unwrap_or(B256::ZERO);
                                let wait_ms = cfg
                                    .delay_overrides
                                    .get(&parsed)
                                    .copied()
                                    .unwrap_or(cfg.receipt_delay_ms);
                                if wait_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                                }
                                let _ = in_fl.fetch_sub(1, Ordering::SeqCst);
                                match cfg.actions.get(&parsed) {
                                    Some(MockReceiptAction::Receipt {
                                        reported_tx_hash,
                                        block_hash,
                                        block_number,
                                    }) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": mock_receipt_json(*reported_tx_hash, *block_hash, *block_number)
                                    }),
                                    Some(MockReceiptAction::RpcError(msg)) => json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "error": { "code": -32000, "message": msg }
                                    }),
                                    Some(MockReceiptAction::Pending) | None => {
                                        json!({ "jsonrpc": "2.0", "id": id, "result": null })
                                    }
                                }
                            }
                            "eth_getBlockByHash" => {
                                let _ = bc.fetch_add(1, Ordering::SeqCst);
                                let raw_hash = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                let parsed = raw_hash.parse::<B256>().unwrap_or(B256::ZERO);
                                let res = cfg
                                    .block_by_hash
                                    .get(&parsed)
                                    .map_or(Value::Null, |&(num, hash)| {
                                        mock_receipt_block_json(num, hash)
                                    });
                                json!({ "jsonrpc": "2.0", "id": id, "result": res })
                            }
                            "eth_getBlockByNumber" => {
                                let _ = bc.fetch_add(1, Ordering::SeqCst);
                                let tag = req
                                    .get("params")
                                    .and_then(Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(Value::as_str)
                                    .unwrap_or("0x0");
                                let num = u64::from_str_radix(tag.trim_start_matches("0x"), 16)
                                    .unwrap_or(0);
                                let res = cfg
                                    .canonical_hash_by_number
                                    .get(&num)
                                    .map_or(Value::Null, |&hash| {
                                        mock_receipt_block_json(num, hash)
                                    });
                                json!({ "jsonrpc": "2.0", "id": id, "result": res })
                            }
                            _ => json!({ "jsonrpc": "2.0", "id": id, "result": null }),
                        };
                        let resp_bytes = resp_val.to_string();
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_bytes}",
                            resp_bytes.len()
                        );
                        if reader.get_mut().write_all(http.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let url = Url::parse(&format!("http://127.0.0.1:{port}")).expect("mock url");
        let erpc_cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("mock erpc config");
        ReceiptMockHandle {
            client: ErpcClient::new(erpc_cfg).expect("mock erpc client"),
            receipt_calls,
            block_calls,
            max_in_flight,
            server,
        }
    }

    #[tokio::test]
    async fn get_first_canonical_receipt_in_order_oldest_of_16_runs_in_one_concurrent_wave() {
        use std::sync::atomic::Ordering;

        let block_hash = B256::repeat_byte(0xAA);
        let block_number = 26_515_168_u64;
        let hashes: Vec<B256> = (1_u8..=16).map(B256::repeat_byte).collect();
        let oldest = *hashes.last().expect("oldest hash");

        let mut actions = BTreeMap::new();
        for &h in &hashes {
            let _ = actions.insert(h, MockReceiptAction::Pending);
        }
        let _ = actions.insert(
            oldest,
            MockReceiptAction::Receipt {
                reported_tx_hash: oldest,
                block_hash,
                block_number,
            },
        );
        let mock = spawn_receipt_mock(ReceiptMockConfig {
            actions,
            block_by_hash: BTreeMap::from([(block_hash, (block_number, block_hash))]),
            canonical_hash_by_number: BTreeMap::from([(block_number, block_hash)]),
            receipt_delay_ms: 15,
            delay_overrides: BTreeMap::new(),
        })
        .await;

        let found = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &hashes)
            .await
            .expect("concurrent lookup succeeds")
            .expect("oldest attempt confirmed");
        assert_eq!(found.0, oldest, "must return oldest matching attempt hash");
        assert_eq!(
            found.1.header.block_hash, block_hash,
            "canonical header must match receipt block hash"
        );
        assert_eq!(
            mock.receipt_calls.load(Ordering::SeqCst),
            16,
            "must probe all 16 attempts"
        );
        assert_eq!(
            mock.block_calls.load(Ordering::SeqCst),
            2,
            "canonical block verification must execute strictly once for the matched receipt"
        );
        assert!(
            mock.max_in_flight.load(Ordering::SeqCst) >= 8,
            "16 receipt probes must execute concurrently in a single bounded wave"
        );
        mock.server.abort();
    }

    #[tokio::test]
    async fn get_first_canonical_receipt_in_order_newest_confirms_despite_older_error_or_zero() {
        use std::sync::atomic::Ordering;

        let block_hash = B256::repeat_byte(0xBB);
        let block_number = 100_u64;
        let newest = B256::repeat_byte(0x01);
        let older_err = B256::repeat_byte(0x02);
        let older_also_confirmed = B256::repeat_byte(0x03);

        // Even when `newest` finishes SLOWER than `older_err` (RPC error) and `B256::ZERO`
        // (synchronous validation error), index 0 MUST win with exact serial precedence!
        let mock = spawn_receipt_mock(ReceiptMockConfig {
            actions: BTreeMap::from([
                (
                    newest,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: newest,
                        block_hash,
                        block_number,
                    },
                ),
                (older_err, MockReceiptAction::RpcError("upstream timeout")),
                (
                    older_also_confirmed,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: older_also_confirmed,
                        block_hash,
                        block_number,
                    },
                ),
            ]),
            block_by_hash: BTreeMap::from([(block_hash, (block_number, block_hash))]),
            canonical_hash_by_number: BTreeMap::from([(block_number, block_hash)]),
            receipt_delay_ms: 0,
            delay_overrides: BTreeMap::from([(newest, 20)]),
        })
        .await;

        let hashes = [newest, older_err, B256::ZERO, older_also_confirmed];
        let found = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &hashes)
            .await
            .expect("earlier receipt must mask later attempt errors")
            .expect("newest attempt confirmed");
        assert_eq!(
            found.0, newest,
            "newest attempt (index 0) must take precedence over later errors and receipts"
        );
        assert_eq!(
            mock.block_calls.load(Ordering::SeqCst),
            2,
            "canonical verification must run ONLY on index 0, never on later matched attempts"
        );
        mock.server.abort();
    }

    #[tokio::test]
    async fn get_first_canonical_receipt_in_order_earlier_error_surfaces_before_later_receipt() {
        use std::sync::atomic::Ordering;

        let block_hash = B256::repeat_byte(0xCC);
        let block_number = 200_u64;
        let h_pending = B256::repeat_byte(0x11);
        let h_err = B256::repeat_byte(0x22);
        let h_receipt = B256::repeat_byte(0x33);

        // Even when `h_receipt` (index 2) finishes faster than `h_err` (index 1), index 1's RPC
        // error MUST surface before index 2's receipt is accepted or block-verified!
        let mock = spawn_receipt_mock(ReceiptMockConfig {
            actions: BTreeMap::from([
                (h_pending, MockReceiptAction::Pending),
                (h_err, MockReceiptAction::RpcError("node overloaded")),
                (
                    h_receipt,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: h_receipt,
                        block_hash,
                        block_number,
                    },
                ),
            ]),
            block_by_hash: BTreeMap::from([(block_hash, (block_number, block_hash))]),
            canonical_hash_by_number: BTreeMap::from([(block_number, block_hash)]),
            receipt_delay_ms: 0,
            delay_overrides: BTreeMap::from([(h_err, 20)]),
        })
        .await;

        let err = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[h_pending, h_err, h_receipt])
            .await
            .expect_err("earlier RPC error must surface before later receipt");
        assert!(
            matches!(err, RpcError::RpcCallFailed { .. }),
            "expected RpcCallFailed from index 1, got {err:?}"
        );
        assert_eq!(
            mock.block_calls.load(Ordering::SeqCst),
            0,
            "canonical block verification must NOT run for index 2 when index 1 failed"
        );

        // Zero hash at index 0 MUST surface InvalidReceipt before valid receipt at index 1.
        let zero_err = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[B256::ZERO, h_receipt])
            .await
            .expect_err("zero tx hash at index 0 must fail closed");
        assert!(
            matches!(zero_err, RpcError::InvalidReceipt { .. }),
            "expected InvalidReceipt for B256::ZERO at index 0, got {zero_err:?}"
        );
        assert_eq!(
            mock.block_calls.load(Ordering::SeqCst),
            0,
            "canonical block verification must NOT run when index 0 is B256::ZERO"
        );
        mock.server.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies empty, single, reorged, and orphaned receipt parity with get_receipt_canonical"
    )]
    async fn get_first_canonical_receipt_in_order_reorg_orphan_and_fast_paths_match_single() {
        use std::sync::atomic::Ordering;

        let reorg_receipt_blk = B256::repeat_byte(0xD1);
        let canonical_blk = B256::repeat_byte(0xD2);
        let orphan_blk = B256::repeat_byte(0xD3);
        let valid_blk = B256::repeat_byte(0xD4);
        let h_pending = B256::repeat_byte(0x41);
        let h_reorg = B256::repeat_byte(0x42);
        let h_orphan = B256::repeat_byte(0x43);
        let h_valid = B256::repeat_byte(0x44);

        let mock = spawn_receipt_mock(ReceiptMockConfig {
            actions: BTreeMap::from([
                (h_pending, MockReceiptAction::Pending),
                (
                    h_reorg,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: h_reorg,
                        block_hash: reorg_receipt_blk,
                        block_number: 300,
                    },
                ),
                (
                    h_orphan,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: h_orphan,
                        block_hash: orphan_blk,
                        block_number: 301,
                    },
                ),
                (
                    h_valid,
                    MockReceiptAction::Receipt {
                        reported_tx_hash: h_valid,
                        block_hash: valid_blk,
                        block_number: 302,
                    },
                ),
            ]),
            block_by_hash: BTreeMap::from([
                (reorg_receipt_blk, (300, reorg_receipt_blk)),
                (valid_blk, (302, valid_blk)),
            ]),
            canonical_hash_by_number: BTreeMap::from([(300, canonical_blk), (302, valid_blk)]),
            receipt_delay_ms: 0,
            delay_overrides: BTreeMap::new(),
        })
        .await;

        // 1. Empty slice fast path -> Ok(None) with 0 RPC calls.
        let empty = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[])
            .await
            .expect("empty fast path ok");
        assert!(empty.is_none(), "empty slice must return None");
        assert_eq!(
            mock.receipt_calls.load(Ordering::SeqCst),
            0,
            "empty slice must issue zero RPC calls"
        );

        // 2. Single-element fast path matches get_receipt_canonical (None, Some, B256::ZERO).
        let single_none = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[h_pending])
            .await
            .expect("single pending ok");
        assert!(single_none.is_none(), "single pending hash returns None");
        let single_some = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[h_valid])
            .await
            .expect("single valid ok")
            .expect("single valid confirmed");
        assert_eq!(single_some.0, h_valid, "single fast path returns hash");
        let single_zero = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[B256::ZERO])
            .await
            .expect_err("single zero hash fails");
        assert!(
            matches!(single_zero, RpcError::InvalidReceipt { .. }),
            "single zero hash must return InvalidReceipt"
        );

        // 3. Reorged receipt parity with get_receipt_canonical -> ReorgDetected.
        let single_reorg = mock
            .client
            .get_receipt_canonical(Chain::Base, h_reorg)
            .await
            .expect_err("single reorg err");
        let batch_reorg = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[h_pending, h_reorg, h_valid])
            .await
            .expect_err("batch reorg err");
        assert!(
            matches!(single_reorg, RpcError::ReorgDetected { .. })
                && matches!(batch_reorg, RpcError::ReorgDetected { .. }),
            "reorged receipt must fail with ReorgDetected identically to get_receipt_canonical"
        );

        // 4. Orphaned (missing block by hash) receipt parity -> BlockNotFound.
        let single_orphan = mock
            .client
            .get_receipt_canonical(Chain::Base, h_orphan)
            .await
            .expect_err("single orphan err");
        let batch_orphan = mock
            .client
            .get_first_canonical_receipt_in_order(Chain::Base, &[h_pending, h_orphan, h_valid])
            .await
            .expect_err("batch orphan err");
        assert!(
            matches!(single_orphan, RpcError::BlockNotFound { .. })
                && matches!(batch_orphan, RpcError::BlockNotFound { .. }),
            "orphaned receipt must fail with BlockNotFound identically to get_receipt_canonical"
        );
        mock.server.abort();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "unit test covering concurrent order preservation, BlockNotFound->None mapping, and per-slot error isolation"
    )]
    async fn fetch_snapshot_headers_by_number_preserves_order_maps_missing_and_isolates_errors() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        use serde_json::{Value, json};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        use crate::types::RpcError;

        let chain = Chain::Base;
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let in_flight_c = Arc::clone(&in_flight);
        let max_in_flight_c = Arc::clone(&max_in_flight);
        let calls_c = Arc::clone(&calls);

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let in_flight = Arc::clone(&in_flight_c);
                let max_in_flight = Arc::clone(&max_in_flight_c);
                let calls = Arc::clone(&calls_c);
                tokio::spawn(async move {
                    let mut read = BufReader::new(&mut stream);
                    let mut line = String::new();
                    let mut content_length = None;
                    while let Ok(size) = read.read_line(&mut line).await {
                        if size == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("content-length")
                        {
                            content_length = value.trim().parse::<usize>().ok();
                        }
                        line.clear();
                    }
                    let Some(length) = content_length else {
                        return;
                    };
                    let mut body = vec![0_u8; length];
                    if read.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                        return;
                    };
                    calls.fetch_add(1, Ordering::SeqCst);
                    let id = req.get("id").cloned().unwrap_or(Value::Null);
                    let hex_num = req
                        .get("params")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(Value::as_str)
                        .unwrap_or("0x0");
                    let height =
                        u64::from_str_radix(hex_num.trim_start_matches("0x"), 16).unwrap_or(0);

                    // Reverse-stagger delays so later heights finish BEFORE earlier heights.
                    let active = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    max_in_flight.fetch_max(active, Ordering::SeqCst);
                    let delay_ms = match height {
                        205 => 25,
                        204 => 20,
                        203 => 15,
                        202 => 10,
                        _ => 5,
                    };
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);

                    let resp = match height {
                        // Missing block (null result) -> maps to Ok(None).
                        203 => json!({"jsonrpc": "2.0", "id": id, "result": null}),
                        // Upstream RPC error -> stays isolated in Err slot.
                        201 => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": "isolated slot error" }
                        }),
                        _ => {
                            let mut hash_raw = [0_u8; 32];
                            hash_raw[0] = 0x5c;
                            let bytes = height.to_be_bytes();
                            let mut i = 0_usize;
                            while i < bytes.len() {
                                if let (Some(dst), Some(src)) =
                                    (hash_raw.get_mut(24 + i), bytes.get(i))
                                {
                                    *dst = *src;
                                }
                                i += 1;
                            }
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "number": format!("0x{height:x}"),
                                    "hash": B256::from(hash_raw),
                                    "parentHash": B256::repeat_byte(0x11),
                                    "nonce": "0x0000000000000000",
                                    "sha3Uncles": B256::ZERO,
                                    "logsBloom": format!("0x{}", "00".repeat(256)),
                                    "transactionsRoot": B256::ZERO,
                                    "stateRoot": B256::repeat_byte(0x22),
                                    "receiptsRoot": B256::ZERO,
                                    "miner": Address::ZERO,
                                    "difficulty": "0x0",
                                    "extraData": "0x",
                                    "gasLimit": "0x1c9c380",
                                    "gasUsed": "0x0",
                                    "timestamp": format!("0x{:x}", 1_700_000_000 + height),
                                    "baseFeePerGas": "0x3b9aca00",
                                    "mixHash": B256::repeat_byte(0x33),
                                    "transactions": [],
                                    "uncles": []
                                }
                            })
                        }
                    };
                    let body_str = resp.to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_str}",
                        body_str.len()
                    );
                    let _ = stream.write_all(http.as_bytes()).await;
                });
            }
        });

        let url = Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            chain.chain_id().0
        ))
        .unwrap();
        let config = ErpcConfig::from_endpoints(
            BTreeMap::from([(chain, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        let client = ErpcClient::new(config).unwrap();

        // Empty input issues zero RPC calls; unconfigured chain fails closed.
        let empty = client
            .fetch_snapshot_headers_by_number(chain, &[])
            .await
            .unwrap();
        assert!(empty.is_empty(), "empty heights must return empty vec");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(
            matches!(
                client
                    .fetch_snapshot_headers_by_number(Chain::ArbitrumOne, &[200])
                    .await,
                Err(RpcError::UnconfiguredChain(Chain::ArbitrumOne))
            ),
            "unconfigured chain must return UnconfiguredChain"
        );

        // Descending mixed heights: [205 (ok), 204 (ok), 203 (null->None), 202 (ok), 201 (err), 200 (ok)].
        let heights = [205_u64, 204, 203, 202, 201, 200];
        let results = client
            .fetch_snapshot_headers_by_number(chain, &heights)
            .await
            .unwrap();
        assert_eq!(results.len(), heights.len());
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 3,
            "expected concurrent header fan-out >= 3, observed {}",
            max_in_flight.load(Ordering::SeqCst)
        );

        let mut iter = results.into_iter();
        assert_eq!(
            iter.next().unwrap().unwrap().map(|h| h.block_number),
            Some(205)
        );
        assert_eq!(
            iter.next().unwrap().unwrap().map(|h| h.block_number),
            Some(204)
        );
        assert!(
            iter.next().unwrap().unwrap().is_none(),
            "BlockNotFound at height 203 must map to Ok(None)"
        );
        assert_eq!(
            iter.next().unwrap().unwrap().map(|h| h.block_number),
            Some(202)
        );
        assert!(
            matches!(
                iter.next().unwrap(),
                Err(RpcError::RpcCallFailed {
                    method: "eth_getBlockByNumber",
                    ..
                })
            ),
            "RPC error at height 201 must remain isolated in slot 4"
        );
        assert_eq!(
            iter.next().unwrap().unwrap().map(|h| h.block_number),
            Some(200)
        );
    }
}

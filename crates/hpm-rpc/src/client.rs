//! Strictly RPC-only [`ErpcClient`] wrapping `alloy-rpc-client`.
//!
//! Provides EIP-1898 block-hash pinning, `scc` async-safe coalescing & code caching, `Multicall3`
//! batching, adaptive `eth_getLogs`, and archive-tier historical reads.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::{fmt, future::Future};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::Duration;

use alloy_eips::{BlockId, BlockNumberOrTag, RpcBlockHash};
use alloy_json_rpc::{RpcRecv, RpcSend};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U64, U256};
use alloy_rpc_client::RpcClient;
use alloy_rpc_types_eth::{
    Block, FeeHistory, Filter, FilterBlockOption, Header, Log, TransactionInput,
    TransactionReceipt, TransactionRequest,
};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use futures_util::stream::{self, StreamExt};
use hpm_domain::Chain;
use serde::Deserialize;
use tokio::sync::{OnceCell, Semaphore, watch};

use crate::fees::{self, GAS_PRICE_ORACLE, getL1FeeCall};
use crate::guard::{ErpcConfig, build_strict_erpc_http_client_with_timeouts};
use crate::logs::{
    AdaptiveRangeCursor, DEFAULT_LOCAL_RETH_LOG_CHUNK_BLOCKS, LogScanRequest, is_log_limit_error,
};
use crate::multicall::{
    MULTICALL3_ADDRESS, MulticallRequest, MulticallResult, block_context_calls,
    decode_aggregate3_output_bytes, encode_with_suffix, partition_with_suffix,
    verify_block_context,
};
use crate::types::{
    CanonicalReceipt, PinnedCallOutcome, PinnedGasQuote, RollupDaModel, RpcError, RpcFailureLayer,
    SnapshotHeader, TransientRetryKind, classify_transient_transport_detail, format_error_chain,
    is_idempotent_read_method,
};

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

/// Default maximum concurrent `eth_getCode` misses issued by [`ErpcClient::get_codes_pinned_batch`].
pub const DEFAULT_CODE_BATCH_CONCURRENCY: usize = 24;

/// Maximum individual JSON-RPC calls packed into a single HTTP array batch request.
const MAX_JSON_RPC_BATCH_ITEMS: usize = 100;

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

/// Bounded concurrent disjoint block-range windows scanned by [`ErpcClient::get_logs_adaptive`]
/// once the remaining scan span exceeds the single-window ramp-up threshold.
const LOG_SCAN_WINDOW_CONCURRENCY: usize = 4;

/// Client-wide in-flight RPC concurrency ceiling shared across discovery, hydration, and
/// simulation so overlapping callers cannot multiply upstream pressure.
const DEFAULT_MAX_IN_FLIGHT_RPCS: usize = 64;

/// Dedicated client-wide concurrency cap for `eth_getLogs` scans so parallel venue discovery and
/// wide-range windowing cannot burst past upstream `method:eth_getLogs` rate limits while leaving
/// `eth_call` / `Multicall3` free to use the full `rpc_semaphore`.
const DEFAULT_MAX_IN_FLIGHT_LOG_SCANS: usize = 6;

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
    map: &'a scc::HashMap<CoalesceReadKey, Arc<OnceCell<Bytes>>>,
    key: Option<CoalesceReadKey>,
    cell: Arc<OnceCell<Bytes>>,
}

impl Drop for CoalesceCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self
                .map
                .remove_if_sync(&key, |v| Arc::ptr_eq(v, &self.cell));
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
    async fn finish_ready(mut self, code: Bytes) {
        let _ = self.tx.send_replace(CodeFlightState::Ready(code));
        if let Some(key) = self.key.take() {
            let _ = self
                .map
                .remove_if_async(&key, |v| Arc::ptr_eq(v, &self.tx))
                .await;
        }
    }

    async fn finish_failed(mut self) {
        let _ = self.tx.send_replace(CodeFlightState::Failed);
        if let Some(key) = self.key.take() {
            let _ = self
                .map
                .remove_if_async(&key, |v| Arc::ptr_eq(v, &self.tx))
                .await;
        }
    }
}

impl Drop for CodeCoalesceCleanupGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self.tx.send_replace(CodeFlightState::Failed);
            let _ = self.map.remove_if_sync(&key, |v| Arc::ptr_eq(v, &self.tx));
        }
    }
}

enum CodeFlightClaim {
    Cached(Bytes),
    Leader(CodeCoalesceCleanupGuard),
    Follower(watch::Receiver<CodeFlightState>),
}

#[derive(Clone, Copy)]
enum PermitTier {
    Standard,
    LogScan,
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

/// Strictly RPC-only Alloy JSON-RPC client pinned to local `erpc` gateways (`SPEC-08 §3`).
///
/// Uses lock-free / async-safe `scc::HashMap` (zero `dashmap`, zero `std::sync::Mutex`, zero
/// `dyn` trait objects) and redacts all endpoint credentials in `Debug` output.
pub struct ErpcClient {
    config: ErpcConfig,
    clients: BTreeMap<Chain, RpcClient>,
    code_cache: scc::HashMap<CodeCacheKey, CodeCacheEntry>,
    code_cache_seq: AtomicU64,
    code_cache_evicting: AtomicBool,
    max_code_cache_entries: usize,
    code_coalescer: Arc<scc::HashMap<CodeCacheKey, Arc<watch::Sender<CodeFlightState>>>>,
    read_coalescer: scc::HashMap<CoalesceReadKey, Arc<OnceCell<Bytes>>>,
    rpc_semaphore: Arc<Semaphore>,
    log_scan_semaphore: Arc<Semaphore>,
    batch_supported: [AtomicBool; CHAIN_SLOT_COUNT],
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
        let http_client = build_strict_erpc_http_client_with_timeouts(
            config.connect_timeout(),
            config.request_timeout(),
        )?;
        let mut clients = BTreeMap::new();
        for (&chain, url) in config.endpoints() {
            let client = RpcClient::new_http_with_client(http_client.clone(), url.clone());
            clients.insert(chain, client);
        }
        Ok(Self {
            config,
            clients,
            code_cache: scc::HashMap::new(),
            code_cache_seq: AtomicU64::new(1),
            code_cache_evicting: AtomicBool::new(false),
            max_code_cache_entries: MAX_CODE_CACHE_ENTRIES,
            code_coalescer: Arc::new(scc::HashMap::new()),
            read_coalescer: scc::HashMap::new(),
            rpc_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_IN_FLIGHT_RPCS)),
            log_scan_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_IN_FLIGHT_LOG_SCANS)),
            batch_supported: [const { AtomicBool::new(true) }; CHAIN_SLOT_COUNT],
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

    fn client_for(&self, chain: Chain) -> Result<&RpcClient, RpcError> {
        self.clients
            .get(&chain)
            .ok_or(RpcError::UnconfiguredChain(chain))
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

    async fn request<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
    ) -> Result<R, RpcError> {
        self.request_with_permit(chain, method, params, PermitTier::Standard)
            .await
    }

    async fn request_with_permit<P: RpcSend, R: RpcRecv>(
        &self,
        chain: Chain,
        method: &'static str,
        params: P,
        tier: PermitTier,
    ) -> Result<R, RpcError> {
        let client = self.client_for(chain)?;
        let allow_retry = is_idempotent_read_method(method);
        for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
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
            let rpc_permit =
                self.rpc_semaphore
                    .acquire()
                    .await
                    .map_err(|e| RpcError::RpcCallFailed {
                        chain,
                        method,
                        detail: format!("rpc concurrency semaphore closed: {e}"),
                    })?;
            let result = client.request::<_, R>(method, &params).await;
            drop(rpc_permit);
            drop(log_permit);
            match result {
                Ok(val) => return Ok(val),
                Err(error) => {
                    let detail = format_error_chain(&error);
                    if allow_retry
                        && attempt < MAX_TRANSIENT_READ_RETRIES
                        && let Some(kind) = classify_transient_transport_detail(
                            RpcFailureLayer::from_alloy_error(&error),
                            &detail,
                        )
                    {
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
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(RpcError::RpcCallFailed {
                        chain,
                        method,
                        detail,
                    });
                }
            }
        }
        Err(RpcError::RpcCallFailed {
            chain,
            method,
            detail: String::from("transient RPC retry loop exhausted"),
        })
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
        waiters: Vec<(u64, alloy_rpc_client::Waiter<Option<Block>>)>,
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
        let invalid = |detail| RpcError::InvalidReceipt {
            chain,
            tx_hash,
            detail,
        };
        if tx_hash.is_zero() {
            return Err(invalid("zero transaction hash"));
        }
        let receipt: Option<TransactionReceipt> = self
            .request(chain, "eth_getTransactionReceipt", (tx_hash,))
            .await?;
        let Some(receipt) = receipt else {
            return Ok(None);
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
            self.fetch_snapshot_header(chain, BlockNumberOrTag::Number(block_number)),
        )?;
        if header.block_number != block_number {
            return Err(invalid("receipt height differs from block hash's header"));
        }
        self.telemetry.inc_canonical_checks();
        self.check_header_matches_live(&header, &live).await?;
        Ok(Some(CanonicalReceipt { receipt, header }))
    }

    /// Looks up canonical receipts for every unique transaction hash in `tx_hashes` in at most
    /// two batched RPC roundtrips when JSON-RPC array batching is supported (transparently falling
    /// back to bounded-concurrent single calls if the upstream rejects array batches):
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
                return Err(BatchCallError::BatchUnsupported);
            }
            return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                chain,
                method: "eth_getTransactionReceipt",
                detail,
            }));
        }

        let mut out = Vec::with_capacity(waiters.len());
        for (tx_hash, waiter) in waiters {
            match waiter.await {
                Ok(maybe_receipt) => out.push((tx_hash, maybe_receipt)),
                Err(err) => {
                    let detail = err.to_string();
                    if is_json_rpc_batch_unsupported_error(&detail) {
                        return Err(BatchCallError::BatchUnsupported);
                    }
                    return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionReceipt",
                        detail,
                    }));
                }
            }
        }
        Ok(out)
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
                        .fetch_snapshot_header(chain, BlockNumberOrTag::Number(num))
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

        for hash in retry_hashes {
            let hdr = self
                .fetch_block_by_hash(chain, hash)
                .await
                .map_err(BatchCallError::Rpc)?;
            headers_by_hash.insert(hash, hdr);
        }

        Ok((headers_by_hash, live_by_number))
    }

    async fn fetch_header_lookup_chunk_batched(
        &self,
        chain: Chain,
        chunk: &[HeaderLookupKey],
        headers_by_hash: &mut BTreeMap<B256, SnapshotHeader>,
        live_by_number: &mut BTreeMap<u64, Result<SnapshotHeader, RpcError>>,
        retry_hashes: &mut Vec<B256>,
    ) -> Result<(), BatchCallError> {
        let client = self.client_for(chain).map_err(BatchCallError::Rpc)?;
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
                return Err(BatchCallError::BatchUnsupported);
            }
            return Err(BatchCallError::Rpc(RpcError::RpcCallFailed {
                chain,
                method: "eth_getBlockByHash+eth_getBlockByNumber",
                detail,
            }));
        }

        for (key, waiter) in waiters {
            record_header_lookup_response(
                chain,
                key,
                waiter.await,
                headers_by_hash,
                live_by_number,
                retry_hashes,
            )?;
        }
        Ok(())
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
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(single))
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
        let (start_prev_count, end_count) = count_bounds;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_count = match self.fetch_tx_count_at_number(chain, from, mid).await {
                Ok(count) => count,
                Err(err) if is_tx_count_fallback_error(&err) => {
                    return Ok(NonceSearchOutcome::FallbackLinear);
                }
                Err(err) => return Err(err),
            };
            if mid_count < start_prev_count || mid_count > end_count {
                return Ok(NonceSearchOutcome::NonMonotonic);
            }
            if mid_count > nonce {
                hi = mid;
            } else {
                lo = mid + 1;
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
        for height in (start..=end).rev() {
            let block: Option<BlockWithTransactions> = self
                .request(
                    chain,
                    "eth_getBlockByNumber",
                    (BlockNumberOrTag::Number(height), true),
                )
                .await?;
            let block = block.ok_or_else(|| RpcError::BlockNotFound {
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
    /// `header.chain` by querying `eth_getBlockByNumber(header.block_number, false)`.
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
            .fetch_snapshot_header(header.chain, BlockNumberOrTag::Number(header.block_number))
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
    /// `header`'s EIP-1898 `block_hash` (`requireCanonical: true`) WITHOUT reading from cache.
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
            retry_pinned_read(|| self.request(header.chain, "eth_getCode", &params))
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
        let leaders_fut = self.fetch_code_leaders(header, leaders, concurrency);
        let followers_fut = self.await_code_followers(header, followers, concurrency);

        match tokio::try_join!(leaders_fut, followers_fut) {
            Ok((leader_pairs, follower_pairs)) => {
                for (address, code) in leader_pairs.into_iter().chain(follower_pairs) {
                    results.insert(address, code);
                }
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
                    guard.finish_ready(Bytes::clone(&code)).await;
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

    async fn fetch_code_leaders(
        &self,
        header: &SnapshotHeader,
        leaders: Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        concurrency: usize,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        if leaders.is_empty() {
            return Ok(Vec::new());
        }
        let call_budget = Arc::new(Semaphore::new(concurrency));
        if !self.is_json_rpc_batch_supported(header.chain) || leaders.len() <= 1 {
            return self
                .fetch_code_leaders_single(header, leaders, concurrency, &call_budget)
                .await;
        }

        let chunks = split_owned_chunks(leaders, MAX_CODE_JSON_RPC_BATCH_SIZE);
        let mut out = Vec::new();
        let mut chunk_stream = stream::iter(chunks)
            .map(|chunk| {
                let budget = Arc::clone(&call_budget);
                async move {
                    self.fetch_code_batch_chunk(header, chunk, concurrency, &budget)
                        .await
                }
            })
            .buffer_unordered(concurrency);

        while let Some(chunk_res) = chunk_stream.next().await {
            match chunk_res {
                Ok(mut pairs) => out.append(&mut pairs),
                Err(err) => {
                    drop(chunk_stream);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    async fn fetch_code_batch_chunk(
        &self,
        header: &SnapshotHeader,
        initial_chunk: Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        fallback_concurrency: usize,
        call_budget: &Semaphore,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        let mut out = Vec::with_capacity(initial_chunk.len());
        let mut pending = vec![initial_chunk];

        while let Some(mut chunk) = pending.pop() {
            if chunk.is_empty() {
                continue;
            }
            if !self.is_json_rpc_batch_supported(header.chain) || chunk.len() <= 1 {
                let mut pairs = self
                    .fetch_code_leaders_single(header, chunk, fallback_concurrency, call_budget)
                    .await?;
                out.append(&mut pairs);
                continue;
            }

            match self
                .send_code_json_rpc_batch(header, &mut chunk, fallback_concurrency, call_budget)
                .await
            {
                Ok(mut pairs) => out.append(&mut pairs),
                Err(BatchChunkError::BatchUnsupported) => {
                    self.disable_json_rpc_batch(header.chain);
                    let mut pairs = self
                        .fetch_code_leaders_single(header, chunk, fallback_concurrency, call_budget)
                        .await?;
                    out.append(&mut pairs);
                }
                Err(BatchChunkError::PayloadTooLarge) if chunk.len() > 1 => {
                    let mid = chunk.len() / 2;
                    let right = chunk.split_off(mid);
                    pending.push(right);
                    pending.push(chunk);
                }
                Err(BatchChunkError::PayloadTooLarge) => {
                    let mut pairs = self
                        .fetch_code_leaders_single(header, chunk, fallback_concurrency, call_budget)
                        .await?;
                    out.append(&mut pairs);
                }
                Err(BatchChunkError::Rpc(err)) => return Err(err),
            }
        }
        Ok(out)
    }

    async fn send_code_json_rpc_batch(
        &self,
        header: &SnapshotHeader,
        chunk: &mut Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        fallback_concurrency: usize,
        call_budget: &Semaphore,
    ) -> Result<Vec<(Address, Bytes)>, BatchChunkError> {
        const METHOD: &str = "eth_getCode";
        let chain = header.chain;
        let client = self.client_for(chain).map_err(BatchChunkError::Rpc)?;
        let block_id = header.eip1898_block_id();

        for attempt in 0_u32..=MAX_TRANSIENT_READ_RETRIES {
            let mut batch = client.new_batch();
            let mut waiters = Vec::with_capacity(chunk.len());
            for (key, _) in chunk.iter() {
                let params = (key.address, block_id);
                let waiter = batch
                    .add_call::<_, AlloyBytes>(METHOD, &params)
                    .map_err(|err| {
                        BatchChunkError::Rpc(RpcError::RpcCallFailed {
                            chain,
                            method: METHOD,
                            detail: format_error_chain(&err),
                        })
                    })?;
                waiters.push(waiter);
            }

            let send_res = {
                let _budget_permit = call_budget.acquire().await.map_err(|e| {
                    BatchChunkError::Rpc(RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail: format!("code batch concurrency semaphore closed: {e}"),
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
                        return Err(BatchChunkError::BatchUnsupported);
                    }
                }
                let classified = classify_batch_send_error(chain, METHOD, detail);
                return Err(match classified {
                    BatchChunkError::Rpc(rpc_err) => BatchChunkError::Rpc(
                        rpc_err.map_pinned_canonicality(chain, header.block_hash),
                    ),
                    other => other,
                });
            }

            return self
                .collect_code_batch_waiters(
                    header,
                    chunk,
                    waiters,
                    fallback_concurrency,
                    call_budget,
                )
                .await;
        }

        Err(BatchChunkError::Rpc(RpcError::RpcCallFailed {
            chain,
            method: METHOD,
            detail: String::from("transient RPC batch retry loop exhausted"),
        }))
    }

    async fn collect_code_batch_waiters(
        &self,
        header: &SnapshotHeader,
        chunk: &mut Vec<(CodeCacheKey, CodeCoalesceCleanupGuard)>,
        waiters: Vec<alloy_rpc_client::Waiter<AlloyBytes>>,
        fallback_concurrency: usize,
        call_budget: &Semaphore,
    ) -> Result<Vec<(Address, Bytes)>, BatchChunkError> {
        const METHOD: &str = "eth_getCode";
        let chain = header.chain;
        let owned_chunk = core::mem::take(chunk);
        let mut resolved = Vec::with_capacity(owned_chunk.len());
        let mut single_fallbacks = Vec::new();
        let mut pairs = owned_chunk.into_iter().zip(waiters);

        while let Some(((key, guard), waiter)) = pairs.next() {
            match waiter.await {
                Ok(code_bytes) => {
                    let bytes = code_bytes.0;
                    self.telemetry.inc_code_cache_misses();
                    self.insert_cached_code(key, Bytes::clone(&bytes)).await;
                    guard.finish_ready(Bytes::clone(&bytes)).await;
                    resolved.push((key.address, bytes));
                }
                Err(err) => {
                    let detail = format_error_chain(&err);
                    if is_batch_payload_limit(&detail) {
                        if resolved.is_empty() {
                            chunk.append(&mut single_fallbacks);
                            chunk.push((key, guard));
                            for (rem_entry, _) in pairs {
                                chunk.push(rem_entry);
                            }
                            return Err(BatchChunkError::PayloadTooLarge);
                        }
                        single_fallbacks.push((key, guard));
                        continue;
                    }
                    if is_json_rpc_batch_unsupported_error(&detail) {
                        self.disable_json_rpc_batch(chain);
                        single_fallbacks.push((key, guard));
                        for (rem_entry, _) in pairs {
                            single_fallbacks.push(rem_entry);
                        }
                        break;
                    }
                    let is_transient = classify_transient_transport_detail(
                        RpcFailureLayer::from_alloy_error(&err),
                        &detail,
                    )
                    .is_some();
                    let rpc_err = RpcError::RpcCallFailed {
                        chain,
                        method: METHOD,
                        detail,
                    };
                    if rpc_err.can_retry_pinned_read() || is_transient {
                        single_fallbacks.push((key, guard));
                        continue;
                    }
                    let mapped = rpc_err.map_pinned_canonicality(chain, header.block_hash);
                    guard.finish_failed().await;
                    return Err(BatchChunkError::Rpc(mapped));
                }
            }
        }

        if !single_fallbacks.is_empty() {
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
        call_budget: &Semaphore,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        let mut out = Vec::with_capacity(leaders.len());
        let mut fetches = stream::iter(leaders)
            .map(|(key, guard)| async move {
                let _budget_permit =
                    call_budget
                        .acquire()
                        .await
                        .map_err(|err| RpcError::RpcCallFailed {
                            chain: header.chain,
                            method: "eth_getCode",
                            detail: format!("code batch fallback semaphore closed: {err}"),
                        })?;
                let code = self.resolve_code_leader(header, key, guard).await?;
                Ok::<(Address, Bytes), RpcError>((key.address, code))
            })
            .buffer_unordered(concurrency);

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

    async fn await_code_followers(
        &self,
        header: &SnapshotHeader,
        followers: Vec<(CodeCacheKey, watch::Receiver<CodeFlightState>)>,
        concurrency: usize,
    ) -> Result<Vec<(Address, Bytes)>, RpcError> {
        if followers.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(followers.len());
        let mut waits = stream::iter(followers)
            .map(|(key, mut rx)| async move {
                if let Ok(state_ref) = rx
                    .wait_for(|state| !matches!(state, CodeFlightState::Pending))
                    .await
                    && let CodeFlightState::Ready(ref bytes) = *state_ref
                {
                    return Ok::<(Address, Bytes), RpcError>((key.address, Bytes::clone(bytes)));
                }
                let code = self.fetch_and_cache_code_coalesced(header, key).await?;
                Ok((key.address, code))
            })
            .buffer_unordered(concurrency);

        while let Some(item) = waits.next().await {
            match item {
                Ok(pair) => out.push(pair),
                Err(err) => {
                    drop(waits);
                    return Err(err);
                }
            }
        }
        Ok(out)
    }

    async fn resolve_code_leader(
        &self,
        header: &SnapshotHeader,
        key: CodeCacheKey,
        guard: CodeCoalesceCleanupGuard,
    ) -> Result<Bytes, RpcError> {
        match self.get_code_pinned_uncached(header, key.address).await {
            Ok(bytes) => {
                self.insert_cached_code(key, Bytes::clone(&bytes)).await;
                guard.finish_ready(Bytes::clone(&bytes)).await;
                Ok(bytes)
            }
            Err(err @ RpcError::ReorgDetected { .. }) => {
                self.invalidate_block_cache(header.chain, header.block_hash)
                    .await;
                guard.finish_failed().await;
                Err(err)
            }
            Err(err) => {
                guard.finish_failed().await;
                Err(err)
            }
        }
    }

    async fn fetch_and_cache_code_coalesced(
        &self,
        header: &SnapshotHeader,
        key: CodeCacheKey,
    ) -> Result<Bytes, RpcError> {
        for _ in 0_u8..2 {
            match self.claim_code_flight(key).await {
                CodeFlightClaim::Cached(code) => return Ok(code),
                CodeFlightClaim::Leader(guard) => {
                    return self.resolve_code_leader(header, key, guard).await;
                }
                CodeFlightClaim::Follower(mut rx) => {
                    if let Ok(state_ref) = rx
                        .wait_for(|state| !matches!(state, CodeFlightState::Pending))
                        .await
                        && let CodeFlightState::Ready(ref bytes) = *state_ref
                    {
                        return Ok(Bytes::clone(bytes));
                    }
                }
            }
        }
        let bytes = self.get_code_pinned_uncached(header, key.address).await?;
        self.insert_cached_code(key, Bytes::clone(&bytes)).await;
        Ok(bytes)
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
    /// bounded-concurrent single calls if batching is rejected.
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

    async fn get_transaction_counts_pinned_batched(
        &self,
        header: &SnapshotHeader,
        addresses: &[Address],
    ) -> Result<BTreeMap<Address, u64>, BatchCallError> {
        let chain = header.chain;
        let client = self.client_for(chain).map_err(BatchCallError::Rpc)?;
        let block_id = header.eip1898_block_id();
        let mut out = BTreeMap::new();
        let mut retry_addrs = Vec::new();

        for chunk in addresses.chunks(MAX_JSON_RPC_BATCH_ITEMS) {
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
                let detail = err.to_string();
                if is_json_rpc_batch_unsupported_error(&detail) {
                    return Err(BatchCallError::BatchUnsupported);
                }
                return Err(BatchCallError::Rpc(
                    RpcError::RpcCallFailed {
                        chain,
                        method: "eth_getTransactionCount",
                        detail,
                    }
                    .map_pinned_canonicality(chain, header.block_hash),
                ));
            }
            for (addr, waiter) in waiters {
                match waiter.await {
                    Ok(count) => {
                        out.insert(addr, count.to::<u64>());
                    }
                    Err(err) => {
                        let detail = err.to_string();
                        if is_json_rpc_batch_unsupported_error(&detail) {
                            return Err(BatchCallError::BatchUnsupported);
                        }
                        let rpc_err = RpcError::RpcCallFailed {
                            chain,
                            method: "eth_getTransactionCount",
                            detail,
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
        }

        for addr in retry_addrs {
            let count = self
                .get_transaction_count_pinned(header, addr)
                .await
                .map_err(BatchCallError::Rpc)?;
            out.insert(addr, count);
        }
        Ok(out)
    }

    /// Reads `(balance, code, nonce)` of `address` strictly pinned to `header`'s EIP-1898
    /// `block_hash` (`requireCanonical: true`) in **one** JSON-RPC batch HTTP roundtrip when the
    /// upstream supports JSON-RPC array batches, transparently falling back to three concurrent
    /// pinned RPC calls if the upstream rejects batch requests.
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
        let (balance, code, nonce) = tokio::try_join!(
            self.get_balance_pinned(header, address),
            self.get_code_pinned_uncached(header, address),
            self.get_transaction_count_pinned(header, address),
        )?;
        Ok((balance, code, nonce))
    }

    async fn get_account_state_pinned_batched(
        &self,
        header: &SnapshotHeader,
        address: Address,
    ) -> Result<(U256, Bytes, u64), BatchAccountError> {
        let chain = header.chain;
        let client = self.client_for(chain).map_err(BatchAccountError::Rpc)?;
        let params = (address, header.eip1898_block_id());

        for attempt in 1_u64..=4 {
            let (bal_waiter, code_waiter, nonce_waiter) = match self
                .dispatch_account_state_batch(client, chain, &params)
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

            match (bal_res, code_res, nonce_res) {
                (Ok(balance), Ok(code), Ok(nonce)) => {
                    self.telemetry.inc_code_cache_misses();
                    return Ok((balance, code.0, nonce.to::<u64>()));
                }
                (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                    if let RpcError::RpcCallFailed { ref detail, .. } = err
                        && is_json_rpc_batch_unsupported_error(detail)
                    {
                        return Err(BatchAccountError::BatchUnsupported);
                    }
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

    /// Executes an EIP-1898 block-hash-pinned `eth_call` with async-safe `scc::HashMap` in-flight
    /// coalescing so concurrent identical view calls issue at most ONE RPC request.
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
                    key: Some(key.clone()),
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
                self.raw_eth_call(header.chain, target, calldata, header.eip1898_block_id())
                    .await
            })
            .await;

        if let Some(guard) = cleanup_guard.as_mut() {
            let _ = guard.key.take();
            let _ = self
                .read_coalescer
                .remove_if_async(&key, |v| Arc::ptr_eq(v, &cell))
                .await;
        }

        match result {
            Ok(bytes) => Ok(Bytes::clone(bytes)),
            Err(err) => {
                if cleanup_guard.is_none() {
                    let _ = self
                        .read_coalescer
                        .remove_if_async(&key, |v| Arc::ptr_eq(v, &cell))
                        .await;
                }
                Err(err)
            }
        }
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

    /// Scans `eth_getLogs` across `[req.from_block, req.to_block]` using adaptive chunk halving
    /// whenever upstream nodes report `-32005` / response-size / range-exceeded errors.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::InvalidRange`], [`RpcError::ChunkLimitExhausted`], or
    /// [`RpcError::RpcCallFailed`].
    pub async fn get_logs_adaptive(&self, req: &LogScanRequest) -> Result<Vec<Log>, RpcError> {
        let cursor =
            AdaptiveRangeCursor::new(req.from_block, req.to_block, req.initial_chunk_size)?;
        let mut filter = Filter::new();
        if !req.addresses.is_empty() {
            filter = filter.address(req.addresses.clone());
        }
        if let Some(ref topic) = req.topics[0] {
            filter = filter.event_signature(topic.clone());
        }
        if let Some(ref topic) = req.topics[1] {
            filter = filter.topic1(topic.clone());
        }
        if let Some(ref topic) = req.topics[2] {
            filter = filter.topic2(topic.clone());
        }
        if let Some(ref topic) = req.topics[3] {
            filter = filter.topic3(topic.clone());
        }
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
                .fetch_snapshot_header(chain, BlockNumberOrTag::Number(number))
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

    async fn request_eth_logs(&self, chain: Chain, filter: &Filter) -> Result<Vec<Log>, RpcError> {
        self.request_with_permit(chain, "eth_getLogs", (filter,), PermitTier::LogScan)
            .await
    }

    async fn get_logs_with_filter(
        &self,
        chain: Chain,
        mut filter: Filter,
        mut cursor: AdaptiveRangeCursor,
    ) -> Result<Vec<Log>, RpcError> {
        let mut logs = Vec::new();
        // Probe the first window sequentially to learn any upstream chunk soft-cap before fanning
        // out multi-window concurrent scans.
        let mut probe_succeeded = false;
        while let Some((from, to)) = cursor.next_window() {
            filter.block_option = FilterBlockOption::Range {
                from_block: Some(BlockNumberOrTag::Number(from)),
                to_block: Some(BlockNumberOrTag::Number(to)),
            };
            match self.request_eth_logs(chain, &filter).await {
                Ok(mut page) => {
                    logs.append(&mut page);
                    cursor.on_success(to);
                    probe_succeeded = true;
                    break;
                }
                Err(RpcError::RpcCallFailed { detail, .. }) if is_log_limit_error(&detail) => {
                    cursor.on_limit_exceeded(detail)?;
                }
                Err(error) => return Err(error),
            }
        }
        if !probe_succeeded {
            return Ok(logs);
        }

        let chunk_size = cursor.current_chunk_size().max(1);
        let Some((rem_start, _)) = cursor.next_window() else {
            return Ok(logs);
        };
        let to_block = cursor.to_block();
        let remaining_blocks = to_block.saturating_sub(rem_start).saturating_add(1);

        // For short ranges (<= 4 chunks), keep the sequential AIMD cursor so conservative chunk
        // growth behaves identically; for wide scans, dispatch bounded disjoint windows via
        // unordered completion with indexed slots restoring exact block order.
        if remaining_blocks <= chunk_size.saturating_mul(4) {
            while let Some((from, to)) = cursor.next_window() {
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
                        cursor.on_limit_exceeded(detail)?;
                    }
                    Err(error) => return Err(error),
                }
            }
            return Ok(logs);
        }

        let mut windows: Vec<(u64, u64)> = Vec::new();
        let mut next = rem_start;
        while next <= to_block {
            let end = next
                .saturating_add(chunk_size.saturating_sub(1))
                .min(to_block);
            windows.push((next, end));
            let Some(after) = end.checked_add(1) else {
                break;
            };
            next = after;
        }

        let filter_template = &filter;
        let mut ordered_pages: Vec<Option<Vec<Log>>> = (0..windows.len()).map(|_| None).collect();
        let mut window_stream = stream::iter(windows.into_iter().enumerate())
            .map(|(idx, (w_from, w_to))| async move {
                let page = self
                    .get_logs_window_adaptive(chain, filter_template, w_from, w_to, chunk_size)
                    .await?;
                Ok::<(usize, Vec<Log>), RpcError>((idx, page))
            })
            .buffer_unordered(LOG_SCAN_WINDOW_CONCURRENCY);

        while let Some(res) = window_stream.next().await {
            match res {
                Ok((idx, page)) => {
                    if let Some(slot) = ordered_pages.get_mut(idx) {
                        *slot = Some(page);
                    }
                }
                Err(err) => {
                    drop(window_stream);
                    return Err(err);
                }
            }
        }
        for mut page in ordered_pages.into_iter().flatten() {
            logs.append(&mut page);
        }
        Ok(logs)
    }

    async fn get_logs_window_adaptive(
        &self,
        chain: Chain,
        template: &Filter,
        from_block: u64,
        to_block: u64,
        initial_chunk: u64,
    ) -> Result<Vec<Log>, RpcError> {
        let mut cursor = AdaptiveRangeCursor::new(from_block, to_block, initial_chunk)?;
        let mut filter = copy_filter_criteria(template);
        let mut logs = Vec::new();
        while let Some((from, to)) = cursor.next_window() {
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
                    cursor.on_limit_exceeded(detail)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(logs)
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

        let mut best = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(low_block))
            .await?;
        if best.timestamp > target_unix_secs {
            return Err(RpcError::BlockNotFound {
                chain,
                selector: format!(
                    "no block in [{low_block}, {high_block}] has timestamp <= {target_unix_secs} (block {low_block} has timestamp {})",
                    best.timestamp
                ),
            });
        }
        if low_block == high_block {
            return Ok(best);
        }

        let hi_hdr = self
            .fetch_snapshot_header(chain, BlockNumberOrTag::Number(high_block))
            .await?;
        if hi_hdr.timestamp <= target_unix_secs {
            return Ok(hi_hdr);
        }

        let mut low_ts = best.timestamp;
        let mut high_ts = hi_hdr.timestamp;
        let mut strategy = TimestampProbeStrategy::Secant;

        while high_block - low_block > 1 {
            let old_span = high_block - low_block;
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
            let new_span = high_block - low_block;
            // Fall back to midpoint whenever a probe shrinks the interval by less than 25%.
            strategy = if u128::from(new_span) * 4 > u128::from(old_span) * 3 {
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
        let tx = TransactionRequest::default()
            .to(target)
            .input(TransactionInput::new(AlloyBytes::from(calldata)));
        let params = (tx, block_id);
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

#[derive(Clone, Copy)]
enum HeaderLookupKey {
    ByHash(B256),
    ByNumber(u64),
}

enum BatchCallError {
    BatchUnsupported,
    Rpc(RpcError),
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

enum AccountStateBatchOutcome {
    Sent {
        bal_waiter: alloy_rpc_client::Waiter<U256>,
        code_waiter: alloy_rpc_client::Waiter<AlloyBytes>,
        nonce_waiter: alloy_rpc_client::Waiter<U64>,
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

fn split_owned_chunks<T>(mut items: Vec<T>, chunk_size: usize) -> Vec<Vec<T>> {
    let cap = chunk_size.max(1);
    let mut chunks = Vec::with_capacity(items.len().div_ceil(cap));
    while !items.is_empty() {
        let take = items.len().min(cap);
        let tail = items.split_off(take);
        chunks.push(items);
        items = tail;
    }
    chunks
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

fn classify_batch_send_error(
    chain: Chain,
    method: &'static str,
    detail: String,
) -> BatchChunkError {
    if is_batch_payload_limit(&detail) {
        return BatchChunkError::PayloadTooLarge;
    }
    let rpc_err = RpcError::RpcCallFailed {
        chain,
        method,
        detail,
    };
    if rpc_err.is_payload_limit() {
        return BatchChunkError::PayloadTooLarge;
    }
    if let RpcError::RpcCallFailed { ref detail, .. } = rpc_err
        && is_json_rpc_batch_unsupported_error(detail)
    {
        return BatchChunkError::BatchUnsupported;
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

async fn retry_pinned_read<T, Read>(mut read: impl FnMut() -> Read) -> Result<T, RpcError>
where
    Read: Future<Output = Result<T, RpcError>> + Send,
{
    for attempt in 1_u64..=3 {
        match read().await {
            Err(error) if error.can_retry_pinned_read() => {
                tokio::time::sleep(Duration::from_millis(250 * attempt)).await;
            }
            result => return result,
        }
    }
    read().await
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use alloy_primitives::{Address, B256};
    use bytes::Bytes;
    use hpm_domain::Chain;
    use url::Url;

    use super::{
        CodeCacheKey, ErpcClient, TimestampProbeStrategy, next_timestamp_probe,
        push_balanced_multicall_splits,
    };
    use crate::guard::{ErpcConfig, ErpcEndpointPolicy, PathValidationMode};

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

    #[tokio::test]
    async fn internal_request_never_retries_eth_send_raw_transaction_on_http_502() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
                    let resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 15\r\nConnection: close\r\n\r\n502 Bad Gateway";
                    let _ = stream.write_all(resp.as_bytes()).await;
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
        let res = client
            .request::<_, B256>(
                Chain::EthereumMainnet,
                "eth_sendRawTransaction",
                (alloy_primitives::Bytes::from_static(&[0x02, 0xc0]),),
            )
            .await;
        assert!(res.is_err());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "eth_sendRawTransaction MUST NEVER be retried inside ErpcClient::request"
        );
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
}

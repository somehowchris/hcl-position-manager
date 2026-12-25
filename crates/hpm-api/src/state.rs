//! Shared zero-`dyn`, zero-clone (`Arc`-backed) Axum application state (`SPEC-09 §4.1`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use alloy_primitives::Address;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Chain, DualValuation, ExecutionTarget, FrictionBreakdown,
    InefficiencyStatus, PortfolioSnapshot, SCHEMA_VERSION, SignedBaseAmountDto,
    SimulationCertificate, ValuationCompleteness, ValuationOutcome,
};
use hpm_hcl::{CompileMode, CompileOptions, compile_str};
use hpm_protocols::{ProtocolError, ProtocolModuleKind, ProtocolModuleRegistry};
use hpm_registry::{ContractRegistry, RegistryError};
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use parking_lot::RwLock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::ApiConfig;
use crate::dto::{
    ClaimGraphSummaryDto, ModuleDagEdgeDto, PlanApiResponse, PortfolioSnapshotDto,
    ProtocolCatalogResponse, ProtocolModuleDto, SimulateResponse, UnsignedEip1559TxDto,
    VerifiedContractBindingDto, serialize_portfolio_dto_to_bytes,
    serialize_portfolio_snapshot_to_bytes, serialize_protocol_catalog_to_bytes,
};
use crate::events::EventBus;
use crate::metrics::ApiMetrics;
use crate::telemetry::{OtlpSpanExporter, now_unix_ms, now_unix_secs};

/// Pre-serialized immutable JSON response payload paired with its strong BLAKE3 `ETag`.
///
/// Cloning the body or constructing response headers performs strictly O(1) reference-count bumps
/// via [`Arc::clone`] / [`Bytes::clone`] with zero re-serialization and zero heap copies.
#[derive(Debug)]
pub struct EncodedJsonResponse {
    body: Arc<Bytes>,
    etag_bytes: Bytes,
    etag: HeaderValue,
}

impl EncodedJsonResponse {
    /// Wraps pre-serialized UTF-8 JSON `body` bytes and computes a strong BLAKE3 `ETag`
    /// (`"<64-hex-blake3>"`, RFC 9110 §8.8.3).
    #[must_use]
    pub fn from_bytes(body: Bytes) -> Self {
        let hash = blake3::hash(body.as_ref());
        let mut etag_buf = [b'"'; 66];
        if let Some(hex_dst) = etag_buf.get_mut(1..65) {
            let _ = hex::encode_to_slice(hash.as_bytes(), hex_dst);
        }
        let etag_bytes = Bytes::copy_from_slice(&etag_buf);
        let etag = HeaderValue::from_maybe_shared(Bytes::clone(&etag_bytes))
            .unwrap_or_else(|_| HeaderValue::from_static("\"0\""));
        Self {
            body: Arc::new(body),
            etag_bytes,
            etag,
        }
    }

    /// Returns a zero-copy `Arc<Bytes>` handle to the pre-serialized JSON bytes.
    #[must_use]
    pub fn body_arc(&self) -> Arc<Bytes> {
        Arc::clone(&self.body)
    }

    /// Returns a zero-copy [`Bytes`] handle to the pre-serialized JSON bytes.
    #[must_use]
    pub fn body_bytes(&self) -> Bytes {
        Bytes::clone(self.body.as_ref())
    }

    /// Borrows the strong BLAKE3 `ETag` [`HeaderValue`].
    #[must_use]
    pub const fn etag(&self) -> &HeaderValue {
        &self.etag
    }

    /// Borrows the strong BLAKE3 `ETag` string (including enclosing double quotes).
    #[must_use]
    pub fn etag_str(&self) -> &str {
        self.etag.to_str().unwrap_or("")
    }

    /// Returns a zero-copy [`HeaderValue`] backed by the shared `ETag` [`Bytes`].
    #[must_use]
    pub fn etag_header_value(&self) -> HeaderValue {
        HeaderValue::from_maybe_shared(Bytes::clone(&self.etag_bytes))
            .unwrap_or_else(|_| HeaderValue::from_static("\"0\""))
    }
}

/// Evaluates `If-None-Match` headers against `current_strong_etag` (`"<hex>"`).
///
/// Uses RFC 9110 §13.1.2 weak comparison (supporting exact strong tags, `W/"..."` weak tags,
/// comma-separated lists, multiple header occurrences, and `*` wildcard) with zero heap
/// allocations.
#[must_use]
pub fn if_none_match_matches(headers: &HeaderMap, current_strong_etag: &str) -> bool {
    if current_strong_etag.is_empty() {
        return false;
    }
    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let mut rest = raw.trim();
        while !rest.is_empty() {
            rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
            if rest.is_empty() {
                break;
            }
            if let Some(after_star) = rest.strip_prefix('*') {
                let next = after_star.trim_start();
                if next.is_empty() || next.starts_with(',') {
                    return true;
                }
            }
            let candidate_start = rest.strip_prefix("W/").unwrap_or(rest);
            if let Some(after_open) = candidate_start.strip_prefix('"') {
                if let Some(rel_close) = after_open.find('"') {
                    // `rel_close` is byte offset inside `after_open`; slice including both quotes.
                    let tag_len = rel_close.saturating_add(2);
                    if let Some(quoted_tag) = candidate_start.get(..tag_len)
                        && quoted_tag == current_strong_etag
                    {
                        return true;
                    }
                    rest = candidate_start.get(tag_len..).unwrap_or("");
                } else {
                    break;
                }
            } else if let Some(comma_idx) = rest.find(',') {
                rest = rest.get(comma_idx.saturating_add(1)..).unwrap_or("");
            } else {
                break;
            }
        }
    }
    false
}

/// Builds either `304 Not Modified` (matching `ETag`, `Vary: accept-encoding`, zero body bytes)
/// when `If-None-Match` matches, or `200 OK` with `Content-Type`, strong `ETag`, and zero-copy
/// pre-serialized JSON [`Bytes`].
#[must_use]
pub fn build_conditional_json_response(
    encoded: &EncodedJsonResponse,
    req_headers: &HeaderMap,
    content_type: &'static str,
) -> Response {
    if if_none_match_matches(req_headers, encoded.etag_str()) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        resp.headers_mut()
            .insert(header::ETAG, encoded.etag_header_value());
        resp.headers_mut()
            .insert(header::VARY, HeaderValue::from_static("accept-encoding"));
        return resp;
    }
    let mut resp = (StatusCode::OK, encoded.body_bytes()).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(header::ETAG, encoded.etag_header_value());
    resp
}

/// Initialization error when loading workspace registries into [`ApiState`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApiInitError {
    /// Failed loading `contracts/manifest.toml` or verifying ABI SHA-256 digests.
    #[error("contract registry load failed: {0}")]
    ContractRegistry(#[from] RegistryError),
    /// Failed loading `protocols/manifest.toml` or verifying `.hcl` SHA-256 digests.
    #[error("protocol module registry load failed: {0}")]
    ProtocolRegistry(#[from] ProtocolError),
    /// Failed initializing runtime defaults.
    #[error("runtime initialization failed: {0}")]
    Runtime(#[from] Box<hpm_runtime::RuntimeError>),
}

/// Cached plan artifact retained for follow-up `POST /v1/simulate` calls by `plan_id`.
#[derive(Debug)]
pub struct CachedPlan {
    /// Original logical HCL filename.
    pub path: String,
    /// Original HCL strategy source.
    pub source: String,
    /// HCL `input` variable bindings supplied when compiling this plan.
    pub input_bindings: BTreeMap<String, String>,
    /// Sender EOA used when building this plan.
    pub sender: Address,
    /// Onchain executor address used when building this plan.
    pub executor: Address,
    /// Execution backend target used when building this plan.
    pub backend: ExecutionTarget,
    /// Cross-chain async orchestration strategy used when building this plan.
    pub async_strategy: AsyncExecutionStrategy,
    /// Base denominator currency used when building this plan.
    pub base_currency: AssetId,
    /// Planned response payload (shared zero-copy via `Arc`).
    pub response: Arc<PlanApiResponse>,
}

/// Cached sealed unsigned execution artifact produced by a **live-fork, onchain-guard-verified**
/// `POST /v1/simulate` and verified by `POST /v1/execute` (`INV-CLI-06`, `FC-01`, `FC-10`).
#[derive(Debug)]
pub struct CachedExecution {
    /// Canonical lowered `ExecutionId` (`0x`-prefixed hex).
    pub execution_id: String,
    /// Authenticated `approval_digest` (`0x`-prefixed hex).
    pub approval_digest: String,
    /// Last 6 hex characters of `approval_digest` required for Tier-2 confirmation (`N-B1`).
    pub approval_digest_suffix: String,
    /// Confirmation tier (`"tier_1_clean"` or `"tier_2_caution_digest"`).
    pub confirmation_tier: String,
    /// Execution environment mode (MUST be `"live_fork"` for execution!).
    pub simulation_mode: String,
    /// `true` iff `HpmPostConditionGuard` runtime bytecode was verified onchain at the pinned block.
    pub guard_verified_onchain: bool,
    /// Non-reversible BLAKE3 session key owning this cached execution.
    pub session_key: String,
    /// Authenticated `SimulationCertificate` minted by local REVM 43.
    pub certificate: SimulationCertificate,
    /// Defense-in-depth flag confirming the simulation passed without blocking alerts (`FC-01`).
    pub can_approve: bool,
    /// Strictly unsigned EIP-1559 transaction payloads matching the lowered & simulated bytes.
    pub unsigned_txs: Vec<UnsignedEip1559TxDto>,
}

/// Atomic read-only snapshot of the latest simulated review served by `GET /v1/review/latest`.
///
/// Scoped per authenticated session and strictly fail-closed: offline witness or blocked
/// simulations are NEVER signable.
#[derive(Debug)]
pub struct LatestReviewRecord {
    /// Latest simulated Flow DAG plan (shared zero-copy via `Arc`).
    pub plan: Arc<PlanApiResponse>,
    /// Latest local REVM simulation response (shared zero-copy via `Arc`).
    pub simulation: Arc<SimulateResponse>,
    /// Execution environment mode (`"live_fork"` or `"offline_witness"`).
    pub simulation_mode: String,
    /// `true` ONLY when `HpmPostConditionGuard` was verified onchain at the live fork block.
    pub guard_verified_onchain: bool,
    /// Strictly fail-closed pass indicator (`true` iff REVM succeeded, 0 blocking alerts, cert minted).
    pub passed: bool,
    /// Unix epoch milliseconds when this snapshot was recorded.
    pub recorded_at_unix_ms: u64,
}

/// Bounded FIFO eviction map for cached plans and executions (prevents unbounded memory growth).
#[derive(Debug)]
struct BoundedMap<V> {
    capacity: usize,
    order: VecDeque<String>,
    entries: BTreeMap<String, Arc<V>>,
}

impl<V> BoundedMap<V> {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(8);
        Self {
            capacity: cap,
            order: VecDeque::with_capacity(cap),
            entries: BTreeMap::new(),
        }
    }

    fn insert(&mut self, key: String, value: Arc<V>) -> (Option<Arc<V>>, Option<Arc<V>>) {
        let mut evicted_val = None;
        if !self.entries.contains_key(key.as_str()) {
            while self.entries.len() >= self.capacity {
                if let Some(evicted) = self.order.pop_front() {
                    evicted_val = self.entries.remove(evicted.as_str());
                } else {
                    break;
                }
            }
            self.order.push_back(String::from(key.as_str()));
        }
        let replaced = self.entries.insert(key, value);
        (evicted_val, replaced)
    }

    fn get(&self, key: &str) -> Option<Arc<V>> {
        self.entries.get(key).map(Arc::clone)
    }

    fn get_scoped(&self, session_key: &str, artifact_id: &str) -> Option<Arc<V>> {
        let sk = session_key.as_bytes();
        let ak = artifact_id.as_bytes();
        let sep_idx = sk.len();
        let after_sep = sep_idx.saturating_add(1);
        let total_len = after_sep.saturating_add(ak.len());
        let mut stack = [0u8; 160];
        if total_len <= stack.len() {
            if let Some(left) = stack.get_mut(..sep_idx) {
                left.copy_from_slice(sk);
            }
            if let Some(sep) = stack.get_mut(sep_idx) {
                *sep = b':';
            }
            if let Some(right) = stack.get_mut(after_sep..total_len) {
                right.copy_from_slice(ak);
            }
            if let Some(bytes) = stack.get(..total_len)
                && let Ok(key) = core::str::from_utf8(bytes)
            {
                return self.entries.get(key).map(Arc::clone);
            }
        }
        let owned = scoped_artifact_key(session_key, artifact_id);
        self.entries.get(owned.as_str()).map(Arc::clone)
    }
}

/// Backing accounting claim-graph attachment for the active portfolio snapshot.
#[derive(Debug)]
pub(crate) enum PortfolioClaimGraph {
    /// No accounting claim graph was attached to this snapshot.
    Absent,
    /// Pre-validated immutable claim graph ready for read-only scoped NAV queries.
    Validated(Arc<hpm_accounting::ValidatedClaimGraph>),
    /// An attached claim graph failed acyclicity or attribution conservation; fail closed.
    Invalid,
}

impl PortfolioClaimGraph {
    fn share(&self) -> Self {
        match self {
            Self::Absent => Self::Absent,
            Self::Validated(graph) => Self::Validated(Arc::clone(graph)),
            Self::Invalid => Self::Invalid,
        }
    }
}

fn copy_claim_graph_summary(cg: &ClaimGraphSummaryDto) -> ClaimGraphSummaryDto {
    ClaimGraphSummaryDto {
        base_currency: String::from(cg.base_currency.as_str()),
        held_root_count: cg.held_root_count,
        excluded_look_through_count: cg.excluded_look_through_count,
        gross_mark_base: String::from(cg.gross_mark_base.as_str()),
        gross_realizable_base: String::from(cg.gross_realizable_base.as_str()),
        total_liabilities_base: String::from(cg.total_liabilities_base.as_str()),
        net_mark_base: String::from(cg.net_mark_base.as_str()),
        net_realizable_base: String::from(cg.net_realizable_base.as_str()),
        capacity_haircut_base: String::from(cg.capacity_haircut_base.as_str()),
    }
}

#[derive(Debug)]
struct DomainPortfolioBacking {
    snapshot: Arc<PortfolioSnapshot>,
    claim_graph_summary: Option<ClaimGraphSummaryDto>,
    dto_cache: OnceLock<Arc<PortfolioSnapshotDto>>,
}

#[derive(Debug)]
enum PortfolioBacking {
    Dto(Arc<PortfolioSnapshotDto>),
    Domain(Box<DomainPortfolioBacking>),
}

impl PortfolioBacking {
    fn dto_arc(&self) -> Arc<PortfolioSnapshotDto> {
        match self {
            Self::Dto(dto) => Arc::clone(dto),
            Self::Domain(dom) => Arc::clone(dom.dto_cache.get_or_init(|| {
                Arc::new(PortfolioSnapshotDto::from_domain(
                    dom.snapshot.as_ref(),
                    dom.claim_graph_summary
                        .as_ref()
                        .map(copy_claim_graph_summary),
                ))
            })),
        }
    }

    fn encode(&self) -> Arc<EncodedJsonResponse> {
        let bytes = match self {
            Self::Dto(dto) => serialize_portfolio_dto_to_bytes(dto.as_ref())
                .unwrap_or_else(|_| Bytes::from_static(b"{}")),
            Self::Domain(dom) => serialize_portfolio_snapshot_to_bytes(
                dom.snapshot.as_ref(),
                dom.claim_graph_summary.as_ref(),
            )
            .unwrap_or_else(|_| Bytes::from_static(b"{}")),
        };
        Arc::new(EncodedJsonResponse::from_bytes(bytes))
    }
}

#[derive(Debug)]
struct PortfolioSlot {
    backing: PortfolioBacking,
    claim_graph: PortfolioClaimGraph,
    encoded: OnceLock<Arc<EncodedJsonResponse>>,
}

impl PortfolioSlot {
    const fn from_dto_lazy(
        snapshot: Arc<PortfolioSnapshotDto>,
        claim_graph: PortfolioClaimGraph,
    ) -> Self {
        Self {
            backing: PortfolioBacking::Dto(snapshot),
            claim_graph,
            encoded: OnceLock::new(),
        }
    }

    fn from_dto_preencoded(
        snapshot: PortfolioSnapshotDto,
        claim_graph: PortfolioClaimGraph,
    ) -> Self {
        let encoded_resp = Arc::new(EncodedJsonResponse::from_bytes(
            serialize_portfolio_dto_to_bytes(&snapshot)
                .unwrap_or_else(|_| Bytes::from_static(b"{}")),
        ));
        let encoded = OnceLock::new();
        let _ = encoded.set(encoded_resp);
        Self {
            backing: PortfolioBacking::Dto(Arc::new(snapshot)),
            claim_graph,
            encoded,
        }
    }

    fn from_domain_preencoded(
        snapshot: PortfolioSnapshot,
        claim_graph_summary: Option<ClaimGraphSummaryDto>,
        claim_graph: PortfolioClaimGraph,
    ) -> Self {
        let encoded_resp = Arc::new(EncodedJsonResponse::from_bytes(
            serialize_portfolio_snapshot_to_bytes(&snapshot, claim_graph_summary.as_ref())
                .unwrap_or_else(|_| Bytes::from_static(b"{}")),
        ));
        let encoded = OnceLock::new();
        let _ = encoded.set(encoded_resp);
        Self {
            backing: PortfolioBacking::Domain(Box::new(DomainPortfolioBacking {
                snapshot: Arc::new(snapshot),
                claim_graph_summary,
                dto_cache: OnceLock::new(),
            })),
            claim_graph,
            encoded,
        }
    }

    fn encoded_arc(&self) -> Arc<EncodedJsonResponse> {
        Arc::clone(self.encoded.get_or_init(|| self.backing.encode()))
    }
}

#[derive(Debug)]
struct ApiStateInner {
    config: ApiConfig,
    runtime: HpmRuntime,
    protocol_modules: ProtocolModuleRegistry,
    /// Cached immutable `CompileMode::Check` options sharing the `Arc`-backed module corpus.
    base_check_compile_options: CompileOptions,
    /// Cached immutable `CompileMode::Plan` options sharing the `Arc`-backed module corpus.
    base_plan_compile_options: CompileOptions,
    /// Lazily compiled `ADR-025` protocol catalog (deferred off cold server startup!).
    protocol_catalog: OnceLock<Arc<ProtocolCatalogResponse>>,
    /// Lazily pre-serialized `GET /v1/protocols` JSON bytes + strong BLAKE3 `ETag`.
    protocol_catalog_encoded: OnceLock<Arc<EncodedJsonResponse>>,
    metrics: Arc<ApiMetrics>,
    events: EventBus,
    otlp: OtlpSpanExporter,
    started_at: Instant,
    /// Optional server-side clock override (`0` = real wall clock; NEVER controllable over HTTP!).
    clock_override_unix_secs: AtomicU64,
    /// Bounded concurrency semaphore guarding CPU-bound `spawn_blocking` HCL compilation/planning.
    cpu_work_permits: Arc<Semaphore>,
    plans: RwLock<BoundedMap<CachedPlan>>,
    executions: RwLock<BoundedMap<CachedExecution>>,
    /// Bounded record of offline-witness / unverified-guard `execution_id`s so `POST /v1/execute`
    /// returns explicit `422 HPM-SIM-UNVERIFIED` instead of generic 404.
    unverified_executions: RwLock<BoundedMap<String>>,
    /// Session-scoped latest review snapshots keyed by non-reversible BLAKE3 session slot key.
    latest_reviews: RwLock<BoundedMap<LatestReviewRecord>>,
    portfolio: RwLock<Arc<PortfolioSlot>>,
}

/// Statically typed, zero-`dyn` Axum application state (`SPEC-09 §4.1`).
///
/// Cloning [`ApiState`] performs a single O(1) `Arc::clone` refcount bump with zero heap copies.
#[derive(Debug)]
pub struct ApiState {
    inner: Arc<ApiStateInner>,
}

impl Clone for ApiState {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl ApiState {
    /// Returns a zero-copy shared handle via `Arc::clone` (O(1) refcount bump).
    #[must_use]
    pub fn share(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Constructs [`ApiState`] directly from an already configured [`HpmRuntime`] and verified
    /// [`ProtocolModuleRegistry`].
    ///
    /// Protocol catalog compilation (`GET /v1/protocols`) is intentionally deferred into a
    /// [`OnceLock`] so server cold boot and `/healthz` readiness never block on compiling all v1
    /// HCL protocol modules.
    #[must_use]
    pub fn new(
        config: ApiConfig,
        runtime: HpmRuntime,
        protocol_modules: ProtocolModuleRegistry,
    ) -> Self {
        let base_check_compile_options = protocol_modules.build_compile_options(CompileMode::Check);
        let base_plan_compile_options = protocol_modules.build_compile_options(CompileMode::Plan);
        let metrics = Arc::new(ApiMetrics::new());
        let events = EventBus::new(config.sse_buffer_capacity);
        let otlp =
            OtlpSpanExporter::start_optional(config.otlp_endpoint.as_deref(), Arc::clone(&metrics));
        let cache_cap = config.artifact_cache_capacity;
        let default_portfolio = Arc::new(empty_portfolio_snapshot(
            Address::ZERO,
            runtime.config().base_currency,
            now_unix_ms(),
        ));
        let default_slot = Arc::new(PortfolioSlot::from_dto_lazy(
            default_portfolio,
            PortfolioClaimGraph::Absent,
        ));
        let cpu_permits = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        Self {
            inner: Arc::new(ApiStateInner {
                config,
                runtime,
                protocol_modules,
                base_check_compile_options,
                base_plan_compile_options,
                protocol_catalog: OnceLock::new(),
                protocol_catalog_encoded: OnceLock::new(),
                metrics,
                events,
                otlp,
                started_at: Instant::now(),
                clock_override_unix_secs: AtomicU64::new(0),
                cpu_work_permits: Arc::new(Semaphore::new(cpu_permits)),
                plans: RwLock::new(BoundedMap::new(cache_cap)),
                executions: RwLock::new(BoundedMap::new(cache_cap)),
                unverified_executions: RwLock::new(BoundedMap::new(cache_cap)),
                latest_reviews: RwLock::new(BoundedMap::new(cache_cap)),
                portfolio: RwLock::new(default_slot),
            }),
        }
    }

    /// Loads `contracts/` and `protocols/` from `workspace_root` and constructs a ready [`ApiState`].
    ///
    /// # Errors
    ///
    /// Returns [`ApiInitError`] if either manifest fails cryptographic SHA-256 or DAG verification.
    pub fn from_workspace(
        workspace_root: &Path,
        config: ApiConfig,
        runtime_config: RuntimeConfig,
    ) -> Result<Self, ApiInitError> {
        let contracts_dir = workspace_root.join("contracts");
        let contract_registry = Arc::new(ContractRegistry::load_from_dir(&contracts_dir)?);
        let protocol_modules = ProtocolModuleRegistry::load_from_workspace(workspace_root)?;
        let runtime = HpmRuntime::new(runtime_config, contract_registry);
        Ok(Self::new(config, runtime, protocol_modules))
    }

    /// Replaces the active in-memory [`PortfolioSnapshotDto`] served by `GET /v1/positions`,
    /// pre-serializing its JSON bytes and strong BLAKE3 `ETag` outside the write lock and clearing
    /// any previously attached accounting [`hpm_accounting::ClaimGraph`].
    pub fn set_portfolio(&self, snapshot: PortfolioSnapshotDto) {
        let next = Arc::new(PortfolioSlot::from_dto_preencoded(
            snapshot,
            PortfolioClaimGraph::Absent,
        ));
        let prev = {
            let mut guard = self.inner.portfolio.write();
            core::mem::replace(&mut *guard, next)
        };
        drop(prev);
    }

    /// Atomically replaces the active in-memory [`PortfolioSnapshotDto`] together with its
    /// backing accounting [`hpm_accounting::ClaimGraph`] and pre-serialized JSON / `ETag` cache so
    /// unfiltered `GET /v1/positions` serves zero-copy bytes and filtered queries recompute scoped
    /// liabilities directly from pre-validated accounting claims.
    pub fn set_portfolio_with_claim_graph(
        &self,
        snapshot: PortfolioSnapshotDto,
        claim_graph: hpm_accounting::ClaimGraph,
    ) {
        let graph = hpm_accounting::ValidatedClaimGraph::validate(claim_graph)
            .map_or(PortfolioClaimGraph::Invalid, |validated| {
                PortfolioClaimGraph::Validated(Arc::new(validated))
            });
        let next = Arc::new(PortfolioSlot::from_dto_preencoded(snapshot, graph));
        let prev = {
            let mut guard = self.inner.portfolio.write();
            core::mem::replace(&mut *guard, next)
        };
        drop(prev);
    }

    /// Replaces the active in-memory portfolio directly from a domain [`PortfolioSnapshot`],
    /// streaming wire JSON directly via the zero-intermediate-allocation borrowed serializer into a
    /// pre-sized [`Bytes`] buffer + strong BLAKE3 `ETag` without materializing intermediate
    /// [`PortfolioSnapshotDto`] strings (lazily materialized only if filtered queries or
    /// [`Self::portfolio`] request the owned DTO).
    pub fn set_portfolio_from_domain(
        &self,
        snapshot: PortfolioSnapshot,
        claim_graph_summary: Option<ClaimGraphSummaryDto>,
    ) {
        let next = Arc::new(PortfolioSlot::from_domain_preencoded(
            snapshot,
            claim_graph_summary,
            PortfolioClaimGraph::Absent,
        ));
        let prev = {
            let mut guard = self.inner.portfolio.write();
            core::mem::replace(&mut *guard, next)
        };
        drop(prev);
    }

    /// Replaces the active in-memory portfolio directly from a domain [`PortfolioSnapshot`]
    /// together with its backing accounting [`hpm_accounting::ClaimGraph`].
    pub fn set_portfolio_from_domain_with_claim_graph(
        &self,
        snapshot: PortfolioSnapshot,
        claim_graph_summary: Option<ClaimGraphSummaryDto>,
        claim_graph: hpm_accounting::ClaimGraph,
    ) {
        let graph = hpm_accounting::ValidatedClaimGraph::validate(claim_graph)
            .map_or(PortfolioClaimGraph::Invalid, |validated| {
                PortfolioClaimGraph::Validated(Arc::new(validated))
            });
        let next = Arc::new(PortfolioSlot::from_domain_preencoded(
            snapshot,
            claim_graph_summary,
            graph,
        ));
        let prev = {
            let mut guard = self.inner.portfolio.write();
            core::mem::replace(&mut *guard, next)
        };
        drop(prev);
    }

    /// Atomically updates the latest simulated review snapshot for `session_key` served by
    /// `GET /v1/review/latest`.
    pub fn set_latest_review(&self, session_key: String, record: LatestReviewRecord) {
        let record = Arc::new(record);
        let dropped = {
            let mut guard = self.inner.latest_reviews.write();
            guard.insert(session_key, record)
        };
        drop(dropped);
    }

    /// Returns a zero-copy `Arc` handle to the latest simulated review snapshot for `session_key`,
    /// or `None` if no simulation has been run yet in this session.
    #[must_use]
    pub fn latest_review(&self, session_key: &str) -> Option<Arc<LatestReviewRecord>> {
        let guard = self.inner.latest_reviews.read();
        guard.get(session_key)
    }

    /// Records an `execution_id` as an unverified/offline simulation reason scoped to
    /// `session_key` so `POST /v1/execute` fails closed with `422 HPM-SIM-UNVERIFIED`.
    pub fn record_unverified_execution(
        &self,
        session_key: &str,
        execution_id: &str,
        reason: String,
    ) {
        let key = scoped_artifact_key(session_key, execution_id);
        let value = Arc::new(reason);
        let dropped = {
            let mut guard = self.inner.unverified_executions.write();
            guard.insert(key, value)
        };
        drop(dropped);
    }

    /// Looks up whether `execution_id` came from an unverified/offline simulation in `session_key`.
    #[must_use]
    pub fn unverified_execution_reason(
        &self,
        session_key: &str,
        execution_id: &str,
    ) -> Option<Arc<String>> {
        let guard = self.inner.unverified_executions.read();
        guard.get_scoped(session_key, execution_id)
    }

    /// Returns a zero-copy `Arc` handle to the active [`PortfolioSnapshotDto`].
    #[must_use]
    pub fn portfolio(&self) -> Arc<PortfolioSnapshotDto> {
        let slot = {
            let guard = self.inner.portfolio.read();
            Arc::clone(&guard)
        };
        slot.backing.dto_arc()
    }

    /// Returns a zero-copy `Arc` handle to the pre-serialized JSON bytes + strong BLAKE3 `ETag`
    /// for unfiltered `GET /v1/positions`.
    #[must_use]
    pub fn portfolio_encoded(&self) -> Arc<EncodedJsonResponse> {
        let slot = {
            let guard = self.inner.portfolio.read();
            Arc::clone(&guard)
        };
        slot.encoded_arc()
    }

    /// Returns a zero-copy `Arc` handle to the active [`PortfolioSnapshotDto`] and its optional
    /// pre-validated backing accounting [`hpm_accounting::ValidatedClaimGraph`].
    #[must_use]
    pub fn portfolio_with_claim_graph(
        &self,
    ) -> (
        Arc<PortfolioSnapshotDto>,
        Option<Arc<hpm_accounting::ValidatedClaimGraph>>,
    ) {
        let slot = {
            let guard = self.inner.portfolio.read();
            Arc::clone(&guard)
        };
        let graph = match &slot.claim_graph {
            PortfolioClaimGraph::Validated(validated) => Some(Arc::clone(validated)),
            PortfolioClaimGraph::Absent | PortfolioClaimGraph::Invalid => None,
        };
        (slot.backing.dto_arc(), graph)
    }

    /// Internal accessor returning the exact attached claim-graph state and pre-serialized JSON
    /// snapshot (distinguishing absent vs invalid graphs so filtered `GET /v1/positions` always
    /// fails closed on invalid graphs while reusing cached bytes when the filter retains all rows).
    #[must_use]
    pub(crate) fn portfolio_with_claim_graph_state(
        &self,
    ) -> (
        Arc<PortfolioSnapshotDto>,
        PortfolioClaimGraph,
        Arc<EncodedJsonResponse>,
    ) {
        let slot = {
            let guard = self.inner.portfolio.read();
            Arc::clone(&guard)
        };
        (
            slot.backing.dto_arc(),
            slot.claim_graph.share(),
            slot.encoded_arc(),
        )
    }

    /// Acquires a bounded permit before offloading CPU-heavy HCL compilation or DAG planning onto
    /// Tokio's blocking thread pool.
    pub(crate) async fn acquire_cpu_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.inner.cpu_work_permits)
            .acquire_owned()
            .await
            .ok()
    }

    /// Borrows the server [`ApiConfig`].
    #[must_use]
    pub fn config(&self) -> &ApiConfig {
        &self.inner.config
    }

    /// Borrows the underlying [`HpmRuntime`].
    #[must_use]
    pub fn runtime(&self) -> &HpmRuntime {
        &self.inner.runtime
    }

    /// Borrows the verified `ADR-025` [`ProtocolModuleRegistry`].
    #[must_use]
    pub fn protocol_modules(&self) -> &ProtocolModuleRegistry {
        &self.inner.protocol_modules
    }

    /// Borrows the pre-built immutable base [`CompileOptions`] for `mode` (zero allocations;
    /// shares the verified `ADR-025` `.hcl` module corpus via `Arc` without copying any module
    /// source strings).
    #[must_use]
    pub fn base_compile_options(&self, mode: CompileMode) -> &CompileOptions {
        match mode {
            CompileMode::Check => &self.inner.base_check_compile_options,
            CompileMode::Plan => &self.inner.base_plan_compile_options,
        }
    }

    /// Builds a per-request [`CompileOptions`] carrying `input_bindings` while sharing the cached
    /// `Arc`-backed `shared_virtual_modules` corpus via O(1) `Arc::clone`.
    #[must_use]
    pub fn compile_options_with_bindings(
        &self,
        mode: CompileMode,
        input_bindings: BTreeMap<String, String>,
    ) -> CompileOptions {
        let base = self.base_compile_options(mode);
        CompileOptions {
            mode,
            external_quotes: base.external_quotes,
            module_resolution: base.module_resolution,
            input_bindings,
            contracts_dir: base.contracts_dir.as_deref().map(PathBuf::from),
            modules: BTreeMap::new(),
            shared_virtual_modules: base.shared_virtual_modules.as_ref().map(Arc::clone),
        }
    }

    fn protocol_catalog_cell(&self) -> &Arc<ProtocolCatalogResponse> {
        self.inner.protocol_catalog.get_or_init(|| {
            Arc::new(build_protocol_catalog_with_options(
                &self.inner.protocol_modules,
                self.inner.runtime.registry(),
                &self.inner.base_check_compile_options,
            ))
        })
    }

    /// Returns `true` if the lazy `ADR-025` [`ProtocolCatalogResponse`] has already been compiled.
    #[must_use]
    pub fn is_protocol_catalog_initialized(&self) -> bool {
        self.inner.protocol_catalog.get().is_some()
    }

    /// Borrows the lazily compiled `ADR-025` [`ProtocolCatalogResponse`].
    #[must_use]
    pub fn protocol_catalog(&self) -> &ProtocolCatalogResponse {
        self.protocol_catalog_cell().as_ref()
    }

    /// Returns a zero-copy `Arc` handle to the lazily compiled `ADR-025` [`ProtocolCatalogResponse`].
    #[must_use]
    pub fn protocol_catalog_arc(&self) -> Arc<ProtocolCatalogResponse> {
        Arc::clone(self.protocol_catalog_cell())
    }

    /// Non-blocking cache peek for the pre-serialized `GET /v1/protocols` payload + strong `ETag`.
    #[must_use]
    pub fn try_protocol_catalog_encoded(&self) -> Option<Arc<EncodedJsonResponse>> {
        self.inner.protocol_catalog_encoded.get().map(Arc::clone)
    }

    /// Returns a zero-copy `Arc` handle to the lazily compiled and pre-serialized
    /// `GET /v1/protocols` JSON payload + strong BLAKE3 `ETag`.
    #[must_use]
    pub fn protocol_catalog_encoded(&self) -> Arc<EncodedJsonResponse> {
        Arc::clone(self.inner.protocol_catalog_encoded.get_or_init(|| {
            let catalog = self.protocol_catalog();
            let bytes = serialize_protocol_catalog_to_bytes(catalog)
                .unwrap_or_else(|_| Bytes::from_static(b"{}"));
            Arc::new(EncodedJsonResponse::from_bytes(bytes))
        }))
    }

    /// Returns the authoritative server Unix timestamp in seconds (wall clock, or an internal
    /// server-side test override — NEVER controllable from HTTP request payloads, `FC-01`).
    #[must_use]
    pub fn current_unix_secs(&self) -> u64 {
        let override_secs = self.inner.clock_override_unix_secs.load(Ordering::Relaxed);
        if override_secs == 0 {
            now_unix_secs()
        } else {
            override_secs
        }
    }

    /// Sets an internal server-side clock override for deterministic expiration testing (`None`
    /// restores the real wall clock). This is never exposed over HTTP.
    pub fn set_clock_override_for_testing(&self, unix_secs: Option<u64>) {
        self.inner
            .clock_override_unix_secs
            .store(unix_secs.unwrap_or(0), Ordering::Relaxed);
    }

    /// Borrows the atomic Prometheus [`ApiMetrics`] registry.
    #[must_use]
    pub fn metrics(&self) -> &ApiMetrics {
        self.inner.metrics.as_ref()
    }

    /// Borrows the bounded SSE/WS [`EventBus`].
    #[must_use]
    pub fn events(&self) -> &EventBus {
        &self.inner.events
    }

    /// Borrows the optional OTLP/HTTP span exporter.
    #[must_use]
    pub fn otlp(&self) -> &OtlpSpanExporter {
        &self.inner.otlp
    }

    /// Returns whole seconds since this server state was instantiated.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    /// Publishes an unscoped global event onto the SSE/WS bus and increments the Prometheus counter.
    pub fn publish_event(
        &self,
        event: &str,
        plan_id: Option<String>,
        run_id: Option<String>,
        data: serde_json::Value,
    ) -> u64 {
        let seq = self
            .inner
            .events
            .publish(event, now_unix_ms(), plan_id, run_id, data);
        self.inner.metrics.record_sse_event_published();
        seq
    }

    /// Publishes a session-scoped event onto the SSE/WS bus (`New Major 1`): only streams
    /// authenticated under `session_key` receive this event!
    pub fn publish_session_event(
        &self,
        session_key: &str,
        event: &str,
        plan_id: Option<String>,
        run_id: Option<String>,
        data: serde_json::Value,
    ) -> u64 {
        let seq = self.inner.events.publish_scoped(
            event,
            now_unix_ms(),
            plan_id,
            run_id,
            Some(String::from(session_key)),
            data,
        );
        self.inner.metrics.record_sse_event_published();
        seq
    }

    /// Stores a planned strategy in the bounded session-scoped plan cache (`New Major 1`).
    pub fn cache_plan(&self, session_key: &str, plan_id: &str, cached: CachedPlan) {
        let key = scoped_artifact_key(session_key, plan_id);
        let value = Arc::new(cached);
        let dropped = {
            let mut guard = self.inner.plans.write();
            guard.insert(key, value)
        };
        drop(dropped);
    }

    /// Looks up a cached plan by `(session_key, plan_id)` (`New Major 1`).
    #[must_use]
    pub fn get_plan(&self, session_key: &str, plan_id: &str) -> Option<Arc<CachedPlan>> {
        let guard = self.inner.plans.read();
        guard.get_scoped(session_key, plan_id)
    }

    /// Stores a simulated sealed unsigned bundle in the bounded session-scoped execution cache
    /// (`New Major 1`).
    pub fn cache_execution(&self, session_key: &str, execution_id: &str, cached: CachedExecution) {
        let key = scoped_artifact_key(session_key, execution_id);
        let value = Arc::new(cached);
        let dropped = {
            let mut guard = self.inner.executions.write();
            guard.insert(key, value)
        };
        drop(dropped);
    }

    /// Looks up a cached execution by `(session_key, execution_id)` (`New Major 1`).
    #[must_use]
    pub fn get_execution(
        &self,
        session_key: &str,
        execution_id: &str,
    ) -> Option<Arc<CachedExecution>> {
        let guard = self.inner.executions.read();
        guard.get_scoped(session_key, execution_id)
    }
}

fn scoped_artifact_key(session_key: &str, artifact_id: &str) -> String {
    format!("{session_key}:{artifact_id}")
}

/// Builds the complete live `ADR-025` [`ProtocolCatalogResponse`].
///
/// Compiles and summarizes all SHA-256 `.hcl` modules (v1 protocol modules + schema-v2 providers),
/// 58+ protocols, 130+ verified contract bindings, and the acyclic `depends_on` DAG from
/// [`ProtocolModuleRegistry`] and [`ContractRegistry`].
#[must_use]
pub fn build_protocol_catalog(
    protocol_modules: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
) -> ProtocolCatalogResponse {
    let base_opts = protocol_modules.build_compile_options(CompileMode::Check);
    build_protocol_catalog_with_options(protocol_modules, contract_registry, &base_opts)
}

fn build_protocol_catalog_with_options(
    protocol_modules: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
    base_opts: &CompileOptions,
) -> ProtocolCatalogResponse {
    let mut modules = Vec::with_capacity(protocol_modules.len());
    let mut archetype_count = 0usize;
    let mut protocol_module_count = 0usize;
    let mut catalog_module_count = 0usize;
    let mut protocol_slugs: BTreeSet<String> = BTreeSet::new();
    let mut depends_on_dag: Vec<ModuleDagEdgeDto> = Vec::new();
    let mut verified_contract_bindings_count = 0usize;

    for entry in protocol_modules.entries().values() {
        match entry.kind {
            ProtocolModuleKind::Archetype => {
                archetype_count = archetype_count.saturating_add(1);
            }
            ProtocolModuleKind::Protocol => {
                protocol_module_count = protocol_module_count.saturating_add(1);
            }
            ProtocolModuleKind::Catalog => {
                catalog_module_count = catalog_module_count.saturating_add(1);
            }
            ProtocolModuleKind::Provider => {}
        }
        for slug in &entry.protocols {
            let _ = protocol_slugs.insert(String::from(slug.as_str()));
        }
        for dep in &entry.depends_on {
            depends_on_dag.push(ModuleDagEdgeDto {
                from_path: String::from(entry.path.as_str()),
                to_path: String::from(dep.as_str()),
            });
        }
        // Schema-2.0.0 provider modules use v2 syntax (`interface`/`deployment`/`resource`) rather
        // than v1 `compile_str`; skip doomed v1 parses while sharing one immutable `&CompileOptions`
        // across all v1 modules without copying the module map.
        if entry.kind != ProtocolModuleKind::Provider
            && let Some(src) = protocol_modules.module_source(entry.path.as_str())
        {
            let outcome = compile_str(entry.path.as_str(), src, Some(contract_registry), base_opts);
            if !outcome.diagnostics.has_errors()
                && let Some(compiled) = outcome.program
            {
                verified_contract_bindings_count =
                    verified_contract_bindings_count.saturating_add(compiled.contracts.len());
                for slug in compiled.protocols.keys() {
                    let _ = protocol_slugs.insert(String::from(slug.as_str()));
                }
            }
        }
        modules.push(ProtocolModuleDto::from_entry(entry));
    }

    let contract_bindings: Vec<VerifiedContractBindingDto> = contract_registry
        .iter_contracts()
        .map(|vc| VerifiedContractBindingDto {
            id: String::from(vc.id.as_str()),
            protocol: String::from(vc.protocol.as_str()),
            version: String::from(vc.version.as_str()),
            tier: vc.tier,
            chain_id: vc.chain_id.0,
            address: vc.address.to_checksum(None),
            codehash: format!("{:#x}", vc.codehash),
            proxy_kind: format!("{:?}", vc.proxy_kind),
            abi_path: String::from(vc.abi_path.as_str()),
        })
        .collect();

    let protocols: Vec<String> = protocol_slugs.into_iter().collect();
    let manifest_contracts_count = contract_bindings.len();

    ProtocolCatalogResponse {
        schema_version: String::from(SCHEMA_VERSION),
        module_count: modules.len(),
        archetype_count,
        protocol_module_count,
        catalog_module_count,
        protocol_count: protocols.len(),
        verified_contract_bindings_count,
        manifest_contracts_count,
        modules,
        protocols,
        depends_on_dag,
        contract_bindings,
    }
}

/// Constructs an empty canonical [`PortfolioSnapshotDto`] for onboarding / initial server state.
#[must_use]
pub fn empty_portfolio_snapshot(
    owner: Address,
    base_currency: AssetId,
    observed_unix_ms: u64,
) -> PortfolioSnapshotDto {
    let zero_amt = || SignedBaseAmountDto {
        denom: base_currency,
        raw_signed: String::from("0"),
        display: String::from("0.00"),
    };
    let domain_snap = PortfolioSnapshot {
        schema_version: String::from(SCHEMA_VERSION),
        owner,
        base_currency,
        block_refs: Vec::new(),
        observed_unix_ms,
        total_dual_valuation: DualValuation {
            base_currency,
            mark_outcome: ValuationOutcome::Valued,
            unwind_outcome: ValuationOutcome::Valued,
            onchain_mark_base: Some(String::from("0")),
            swap_realizable_base: Some(String::from("0")),
            joint_realizable_base: Some(String::from("0")),
            inefficiency_gap_base: Some(String::from("0")),
            inefficiency_gap_bps: Some(0),
            friction_breakdown: FrictionBreakdown {
                slippage_base: String::from("0"),
                protocol_exit_fees_base: String::from("0"),
                gas_cost_base: String::from("0"),
                unexplained_leak_base: String::from("0"),
            },
            status: InefficiencyStatus::Nominal,
            completeness: ValuationCompleteness::Complete,
        },
        total_principal_base: zero_amt(),
        total_accrued_yield_base: zero_amt(),
        total_incentives_base: zero_amt(),
        total_fees_base: zero_amt(),
        total_realized_pnl_base: zero_amt(),
        total_unrealized_pnl_base: zero_amt(),
        positions: Vec::new(),
        completeness: ValuationCompleteness::Complete,
    };
    PortfolioSnapshotDto::from_domain(&domain_snap, None)
}

/// Canonical USDC asset on Base (`8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) helper.
#[must_use]
pub const fn default_base_usdc() -> AssetId {
    AssetId::erc20(
        Chain::Base,
        alloy_primitives::address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    )
}

#[cfg(test)]
mod etag_tests {
    use axum::http::{HeaderMap, HeaderValue, header};
    use bytes::Bytes;

    use super::{EncodedJsonResponse, if_none_match_matches};

    #[test]
    fn encoded_json_response_produces_strong_blake3_etag_and_matches_if_none_match_variants() {
        let encoded = EncodedJsonResponse::from_bytes(Bytes::from_static(br#"{"ok":true}"#));
        let etag = encoded.etag_str();
        assert_eq!(
            etag.len(),
            66,
            "strong BLAKE3 ETag must be 64 hex chars wrapped in double quotes"
        );
        assert!(
            etag.starts_with('"') && etag.ends_with('"'),
            "strong ETag must be enclosed in double quotes"
        );

        let empty = HeaderMap::new();
        assert!(
            !if_none_match_matches(&empty, etag),
            "absent If-None-Match must not match"
        );

        // Exact strong match
        let mut exact = HeaderMap::new();
        exact.insert(header::IF_NONE_MATCH, encoded.etag_header_value());
        assert!(
            if_none_match_matches(&exact, etag),
            "exact strong ETag must match"
        );

        // Weak tag comparison (RFC 9110 §13.1.2)
        let mut weak = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&format!("W/{etag}")) {
            weak.insert(header::IF_NONE_MATCH, hv);
        }
        assert!(
            if_none_match_matches(&weak, etag),
            "weak ETag W/<tag> must match under If-None-Match"
        );

        // Comma-separated list with weak and strong tags
        let mut list = HeaderMap::new();
        if let Ok(hv) = HeaderValue::from_str(&format!("\"stale1\", W/\"stale2\", W/{etag}")) {
            list.insert(header::IF_NONE_MATCH, hv);
        }
        assert!(
            if_none_match_matches(&list, etag),
            "comma-separated If-None-Match list containing matching tag must match"
        );

        // Wildcard `*`
        let mut star = HeaderMap::new();
        star.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(
            if_none_match_matches(&star, etag),
            "wildcard `*` must match"
        );

        // Mismatch
        let mut wrong = HeaderMap::new();
        wrong.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("\"00000000000000000000000000000000\""),
        );
        assert!(
            !if_none_match_matches(&wrong, etag),
            "different ETag must not match"
        );
    }
}

//! Shared zero-`dyn`, zero-clone (`Arc`-backed) Axum application state (`SPEC-09 §4.1`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use alloy_primitives::Address;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Chain, DualValuation, ExecutionTarget, FrictionBreakdown,
    InefficiencyStatus, PortfolioSnapshot, SCHEMA_VERSION, SignedBaseAmountDto,
    SimulationCertificate, ValuationCompleteness, ValuationOutcome,
};
use hpm_hcl::{CompileMode, CompileOptions, CompiledProgram, compile_str};
use hpm_protocols::{ProtocolError, ProtocolModuleKind, ProtocolModuleRegistry};
use hpm_registry::{ContractRegistry, RegistryError};
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use parking_lot::RwLock;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::ApiConfig;
use crate::dto::{
    ModuleDagEdgeDto, PlanApiResponse, PortfolioSnapshotDto, ProtocolCatalogResponse,
    ProtocolModuleDto, SimulateResponse, UnsignedEip1559TxDto, VerifiedContractBindingDto,
};
use crate::events::EventBus;
use crate::metrics::ApiMetrics;
use crate::telemetry::{OtlpSpanExporter, now_unix_ms, now_unix_secs};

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
    /// Pre-compiled `CompileMode::Check` program retained for zero-recompile reuse in
    /// `POST /v1/simulate` by `plan_id` (shared zero-copy via `Arc`).
    pub program: Option<Arc<CompiledProgram>>,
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

#[derive(Debug)]
struct ApiStateInner {
    config: ApiConfig,
    runtime: HpmRuntime,
    protocol_modules: ProtocolModuleRegistry,
    /// Cached immutable `CompileMode::Check` options sharing the `Arc`-backed module corpus.
    base_check_compile_options: CompileOptions,
    /// Cached immutable `CompileMode::Plan` options sharing the `Arc`-backed module corpus.
    base_plan_compile_options: CompileOptions,
    protocol_catalog: Arc<ProtocolCatalogResponse>,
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
    portfolio: RwLock<(Arc<PortfolioSnapshotDto>, PortfolioClaimGraph)>,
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
    #[must_use]
    pub fn new(
        config: ApiConfig,
        runtime: HpmRuntime,
        protocol_modules: ProtocolModuleRegistry,
    ) -> Self {
        let base_check_compile_options = protocol_modules.build_compile_options(CompileMode::Check);
        let base_plan_compile_options = protocol_modules.build_compile_options(CompileMode::Plan);
        let protocol_catalog = Arc::new(build_protocol_catalog_with_options(
            &protocol_modules,
            runtime.registry(),
            &base_check_compile_options,
        ));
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
        let cpu_permits = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 8));
        Self {
            inner: Arc::new(ApiStateInner {
                config,
                runtime,
                protocol_modules,
                base_check_compile_options,
                base_plan_compile_options,
                protocol_catalog,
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
                portfolio: RwLock::new((default_portfolio, PortfolioClaimGraph::Absent)),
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
    /// clearing any previously attached accounting [`hpm_accounting::ClaimGraph`].
    pub fn set_portfolio(&self, snapshot: PortfolioSnapshotDto) {
        let next = (Arc::new(snapshot), PortfolioClaimGraph::Absent);
        let prev = {
            let mut guard = self.inner.portfolio.write();
            core::mem::replace(&mut *guard, next)
        };
        drop(prev);
    }

    /// Atomically replaces the active in-memory [`PortfolioSnapshotDto`] together with its
    /// backing accounting [`hpm_accounting::ClaimGraph`] so filtered `GET /v1/positions` queries
    /// recompute scoped liabilities and net NAV directly from pre-validated accounting claims.
    pub fn set_portfolio_with_claim_graph(
        &self,
        snapshot: PortfolioSnapshotDto,
        claim_graph: hpm_accounting::ClaimGraph,
    ) {
        let graph = hpm_accounting::ValidatedClaimGraph::validate(claim_graph)
            .map_or(PortfolioClaimGraph::Invalid, |validated| {
                PortfolioClaimGraph::Validated(Arc::new(validated))
            });
        let next = (Arc::new(snapshot), graph);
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
        let guard = self.inner.portfolio.read();
        Arc::clone(&guard.0)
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
        let guard = self.inner.portfolio.read();
        let graph = match &guard.1 {
            PortfolioClaimGraph::Validated(validated) => Some(Arc::clone(validated)),
            PortfolioClaimGraph::Absent | PortfolioClaimGraph::Invalid => None,
        };
        (Arc::clone(&guard.0), graph)
    }

    /// Internal accessor returning the exact attached claim-graph state (distinguishing absent vs
    /// invalid graphs so filtered `GET /v1/positions` always fails closed on invalid graphs).
    #[must_use]
    pub(crate) fn portfolio_with_claim_graph_state(
        &self,
    ) -> (Arc<PortfolioSnapshotDto>, PortfolioClaimGraph) {
        let guard = self.inner.portfolio.read();
        (Arc::clone(&guard.0), guard.1.share())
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

    /// Borrows the precomputed `ADR-025` [`ProtocolCatalogResponse`].
    #[must_use]
    pub fn protocol_catalog(&self) -> &ProtocolCatalogResponse {
        self.inner.protocol_catalog.as_ref()
    }

    /// Returns a zero-copy `Arc` handle to the precomputed `ADR-025` [`ProtocolCatalogResponse`].
    #[must_use]
    pub fn protocol_catalog_arc(&self) -> Arc<ProtocolCatalogResponse> {
        Arc::clone(&self.inner.protocol_catalog)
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

//! Shared zero-`dyn`, zero-clone (`Arc`-backed) Axum application state (`SPEC-09 §4.1`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use hpm_bridge::SagaRecord;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Chain, Diagnostic, DualValuation, ExecutionTarget,
    FrictionBreakdown, InefficiencyStatus, PortfolioSnapshot, PositionId, SCHEMA_VERSION,
    SignedBaseAmountDto, SimulationCertificate, ValuationCompleteness, ValuationOutcome,
};
use hpm_execution_ir::{IrEdge, IrNode, IrOp, IrValue};
use hpm_hcl::{
    CompileMode, CompileOptions, CompileOutcome, CompiledCallArgValue, CompiledContract,
    CompiledContractCall, CompiledOutput, CompiledPosition, CompiledProgram, CompiledProtocol,
    ConstMapKey, ConstValue, ContractSource, ExternalQuotePolicy, ModuleResolutionPolicy,
    RenderTheme, compile_str, render_envelope,
};
use hpm_protocols::{ProtocolError, ProtocolModuleKind, ProtocolModuleRegistry};
use hpm_registry::{ContractRegistry, RegistryError};
use hpm_rpc::{
    ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, RpcError, SnapshotHeader,
};
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use hpm_sim::{ErpcForkDb, SimError};
use parking_lot::{Mutex, RwLock};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

use crate::analyze_jobs::{AnalyzeJobLimits, AnalyzeJobs};
use crate::config::ApiConfig;
use crate::dto::{
    ClaimGraphSummaryDto, CompileResponse, CompiledActionDto, CompiledContractCallDto,
    CompiledPositionDto, DiagnosticDto, DiagnosticEnvelopeDto, DiagnosticLabelDto,
    ModuleDagEdgeDto, PlanApiResponse, PortfolioSnapshotDto, PositionDiffEntryDto, PositionNodeDto,
    ProtocolCatalogResponse, ProtocolModuleDto, RemediationDto, SagaRecordDto, SimulateResponse,
    TextEditDto, UnsignedEip1559TxDto, VerifiedContractBindingDto,
    serialize_portfolio_dto_to_bytes, serialize_portfolio_snapshot_to_bytes,
    serialize_protocol_catalog_to_bytes,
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

/// RFC 9111 private revalidation cache directive ensuring shared proxies/CDNs never cache
/// conditional or session-scoped API responses while still permitting private client `ETag`
/// revalidation (`304 Not Modified`).
pub(crate) const PRIVATE_NO_CACHE_DIRECTIVE: &str = "private, no-cache";

/// RFC 9111 `Vary` header value ensuring caches key representations by compression encoding and
/// every supported authentication credential header (`Authorization`, `Cookie`, `X-HPM-Session`).
pub(crate) const AUTHENTICATED_VARY_VALUE: &str =
    "Accept-Encoding, Authorization, Cookie, X-HPM-Session";

/// Builds a conditional JSON HTTP response (`304 Not Modified` or `200 OK`) with strong `ETag`.
///
/// Emits `Cache-Control: private, no-cache` and
/// `Vary: Accept-Encoding, Authorization, Cookie, X-HPM-Session` on both `200 OK` and
/// `304 Not Modified` responses so shared proxies never cache or coalesce bodies across sessions
/// while private clients can still revalidate via `If-None-Match` with zero body bytes.
#[must_use]
pub fn build_conditional_json_response(
    encoded: &EncodedJsonResponse,
    req_headers: &HeaderMap,
    content_type: &'static str,
) -> Response {
    if if_none_match_matches(req_headers, encoded.etag_str()) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        let headers = resp.headers_mut();
        headers.insert(header::ETAG, encoded.etag_header_value());
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(PRIVATE_NO_CACHE_DIRECTIVE),
        );
        headers.insert(
            header::VARY,
            HeaderValue::from_static(AUTHENTICATED_VARY_VALUE),
        );
        return resp;
    }
    let mut resp = (StatusCode::OK, encoded.body_bytes()).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::ETAG, encoded.etag_header_value());
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(PRIVATE_NO_CACHE_DIRECTIVE),
    );
    headers.insert(
        header::VARY,
        HeaderValue::from_static(AUTHENTICATED_VARY_VALUE),
    );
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

/// Each portfolio setter installs a fresh snapshot Arc together with its graph, even
/// for an unchanged observation time or an invalid graph. A weak reference identifies
/// that publication without keeping the old positions alive while readers drain.
#[derive(Debug)]
struct FilteredPortfolio {
    snapshot: Weak<PortfolioSnapshotDto>,
    chain: Option<Chain>,
    protocol: Option<String>,
    json: Vec<u8>,
}

/// Give each response a view of the same allocation through `Bytes::from_owner`.
struct FilteredBody(Arc<FilteredPortfolio>);

impl AsRef<[u8]> for FilteredBody {
    fn as_ref(&self) -> &[u8] {
        &self.0.json
    }
}

/// Maximum number of cached Stage-1 HCL compile artifacts retained in memory per [`ApiState`].
pub(crate) const MAX_COMPILE_CACHE_ENTRIES: usize = 64;

/// Maximum accounted retained byte footprint (source + bindings + DTO + JSON wire bytes +
/// retained `CompiledProgram`, including `outputs` constants) of any single Stage-1 compile cache
/// entry (`2 MiB`). When only the additional IR provenance charge exceeds this limit, the
/// cache can still retain the complete serialized reply.
pub(crate) const MAX_COMPILE_CACHE_ENTRY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum aggregate accounted byte footprint across all entries in the Stage-1 compile cache
/// (`16 MiB`); oldest FIFO entries are evicted before inserting whenever this budget would be
/// exceeded.
pub(crate) const MAX_COMPILE_CACHE_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum recursive traversal depth when accounting for nested [`ConstValue`] allocations inside
/// `CompiledProgram::outputs`; deeper structures fail closed above [`MAX_COMPILE_CACHE_ENTRY_BYTES`].
const MAX_CONST_VALUE_BUDGET_DEPTH: usize = 64;

/// Conservative per-entry `BTree` / hash map node overhead in bytes.
const MAP_NODE_OVERHEAD_BYTES: usize = 64;

const fn is_hcl_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Zero-allocation identifier-bounded token search over UTF-8 source text.
fn contains_ident_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    let t_len = token.len();
    if t_len == 0 || bytes.len() < t_len {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rel) = haystack.get(offset..).and_then(|s| s.find(token)) {
        let start = offset.saturating_add(rel);
        let end = start.saturating_add(t_len);
        let prev_ok = start
            .checked_sub(1)
            .and_then(|idx| bytes.get(idx))
            .is_none_or(|&b| !is_hcl_ident_byte(b));
        let next_ok = bytes.get(end).is_none_or(|&b| !is_hcl_ident_byte(b));
        if prev_ok && next_ok {
            return true;
        }
        offset = start.saturating_add(1);
    }
    false
}

/// Fast, zero-allocation pre-compile check returning `true` when Stage-1 HCL source or bindings
/// reference attributes that read live workspace files beneath `contracts_dir` (`abi_file`,
/// `runtime_bytecode_file`) outside the immutable registries.
#[must_use]
pub(crate) fn source_has_live_file_dependencies(
    source: &str,
    input_bindings: &BTreeMap<String, String>,
) -> bool {
    if contains_ident_token(source, "abi_file")
        || contains_ident_token(source, "runtime_bytecode_file")
    {
        return true;
    }
    input_bindings.iter().any(|(k, v)| {
        contains_ident_token(k.as_str(), "abi_file")
            || contains_ident_token(k.as_str(), "runtime_bytecode_file")
            || contains_ident_token(v.as_str(), "abi_file")
            || contains_ident_token(v.as_str(), "runtime_bytecode_file")
    })
}

/// Post-compile defense-in-depth check returning `true` if `outcome` resolved a contract or
/// diagnostic backed by live workspace files (including transitive `use` expansion of protocol
/// templates referencing `abi_file` beneath `contracts_dir`).
#[must_use]
pub(crate) fn outcome_has_live_file_dependencies(
    outcome: &CompileOutcome,
    source: &str,
    contracts_dir: Option<&Path>,
) -> bool {
    if outcome.diagnostics.diagnostics.iter().any(|diag| {
        diag.message.contains("ABI/bytecode file")
            || diag.message.contains("abi_file")
            || diag.message.contains("runtime_bytecode_file")
            || diag.message.contains("module file")
            || diag.message.contains("provider module")
    }) {
        return true;
    }
    if contracts_dir.is_none() {
        return false;
    }
    let Some(program) = outcome.program.as_ref() else {
        return false;
    };
    let source_has_use = contains_ident_token(source, "use");
    let source_has_inline_abi = contains_ident_token(source, "abi_json");
    let source_has_inline_bytecode = contains_ident_token(source, "runtime_bytecode");
    program
        .contracts
        .values()
        .any(|contract| match contract.source {
            ContractSource::JsonAbi { .. } => !source_has_inline_abi || source_has_use,
            ContractSource::RawBytecode { .. } => !source_has_inline_bytecode || source_has_use,
            ContractSource::VerifiedHash { .. } => false,
        })
}

/// Sums the raw UTF-8 byte lengths of all `input_bindings` keys and values with saturating math.
#[must_use]
pub(crate) fn input_bindings_bytes(bindings: &BTreeMap<String, String>) -> usize {
    bindings.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    })
}

fn estimate_const_value_bytes_inner(val: &ConstValue, depth: usize, cap: usize) -> usize {
    if depth >= MAX_CONST_VALUE_BUDGET_DEPTH {
        return cap.saturating_add(1);
    }
    let mut total = size_of::<ConstValue>();
    match val {
        ConstValue::String(s) => {
            total = total.saturating_add(s.capacity());
        }
        ConstValue::Bytes(b) => {
            total = total.saturating_add(b.len());
        }
        ConstValue::PositionRef { name, .. } => {
            total = total.saturating_add(name.capacity());
        }
        ConstValue::List(items) => {
            total = total.saturating_add(items.capacity().saturating_mul(size_of::<ConstValue>()));
            for item in items {
                if total > cap {
                    return total;
                }
                total = total.saturating_add(estimate_const_value_bytes_inner(
                    item,
                    depth.saturating_add(1),
                    cap,
                ));
            }
        }
        ConstValue::Map(entries) => {
            total = total.saturating_add(
                entries
                    .capacity()
                    .saturating_mul(size_of::<(ConstMapKey, ConstValue)>()),
            );
            for (k, v) in entries {
                if total > cap {
                    return total;
                }
                let key_bytes = match k {
                    ConstMapKey::String(s) => s.capacity(),
                    ConstMapKey::Asset {
                        source_position, ..
                    } => source_position.as_ref().map_or(0, String::capacity),
                };
                total = total.saturating_add(key_bytes).saturating_add(
                    estimate_const_value_bytes_inner(v, depth.saturating_add(1), cap),
                );
            }
        }
        ConstValue::Null
        | ConstValue::Bool(_)
        | ConstValue::Uint256(_)
        | ConstValue::Int256(_)
        | ConstValue::Bps(_)
        | ConstValue::Tick(_)
        | ConstValue::Address(_)
        | ConstValue::Bytes32(_)
        | ConstValue::AssetRef { .. }
        | ConstValue::Quantity(_) => {}
    }
    total
}

/// Conservatively estimates retained heap + inline bytes of a Stage-0 [`ConstValue`].
#[must_use]
pub(crate) fn estimate_const_value_bytes(val: &ConstValue) -> usize {
    estimate_const_value_bytes_inner(val, 0, MAX_COMPILE_CACHE_ENTRY_BYTES)
}

fn estimate_domain_diagnostic_bytes(diag: &Diagnostic) -> usize {
    let mut total = size_of::<Diagnostic>()
        .saturating_add(diag.message.capacity())
        .saturating_add(diag.help.as_ref().map_or(0, String::capacity))
        .saturating_add(
            diag.labels
                .capacity()
                .saturating_mul(size_of::<hpm_domain::DiagnosticLabel>()),
        )
        .saturating_add(
            diag.remediations
                .capacity()
                .saturating_mul(size_of::<hpm_domain::Remediation>()),
        );
    for label in &diag.labels {
        total = total.saturating_add(label.message.capacity());
    }
    for rem in &diag.remediations {
        total = total.saturating_add(rem.message.capacity()).saturating_add(
            rem.edits
                .capacity()
                .saturating_mul(size_of::<hpm_domain::TextEdit>()),
        );
        for edit in &rem.edits {
            total = total.saturating_add(edit.replacement.capacity());
        }
    }
    total
}

// Node and value sizes cover only the Vec headers. In a chain of reads, each successive
// result can own another copy of all preceding snapshot IDs.
fn estimate_ir_provenance_bytes(ir: &hpm_execution_ir::ProgramIr) -> usize {
    let nodes = ir.graph.nodes().iter().map(|node| &node.provenance);
    let values = ir.graph.values().iter().map(|value| &value.provenance);
    nodes.chain(values).fold(0usize, |total, provenance| {
        total
            .saturating_add(
                provenance
                    .snapshot_ids
                    .capacity()
                    .saturating_mul(size_of::<hpm_domain::SnapshotId>()),
            )
            .saturating_add(
                provenance
                    .boundary_ids
                    .capacity()
                    .saturating_mul(size_of::<hpm_domain::BoundaryId>()),
            )
    })
}

fn estimate_ir_without_provenance(ir: &hpm_execution_ir::ProgramIr) -> usize {
    let mut total = ir
        .schema_version
        .capacity()
        .saturating_add(ir.language_version.capacity());

    let nodes = ir.graph.nodes();
    total = total.saturating_add(nodes.len().saturating_mul(size_of::<IrNode>()));
    for node in nodes {
        total = total.saturating_add(node.label.capacity());
        if node.inputs.spilled() {
            total = total.saturating_add(
                node.inputs
                    .capacity()
                    .saturating_mul(size_of::<hpm_execution_ir::ValueId>()),
            );
        }
        if node.outputs.spilled() {
            total = total.saturating_add(
                node.outputs
                    .capacity()
                    .saturating_mul(size_of::<hpm_execution_ir::ValueId>()),
            );
        }
        if node.resources.spilled() {
            total = total.saturating_add(
                node.resources
                    .capacity()
                    .saturating_mul(size_of::<hpm_execution_ir::ResourceAccess>()),
            );
        }
        if node.entitlements.spilled() {
            total = total.saturating_add(
                node.entitlements
                    .capacity()
                    .saturating_mul(size_of::<hpm_execution_ir::EntitlementEffect>()),
            );
        }
        if let Some(custody) = node.custody.as_ref() {
            total = total.saturating_add(custody.scope_tag.capacity());
        }
        match &node.op {
            IrOp::ConstLiteral { canonical_bytes } => {
                total = total.saturating_add(canonical_bytes.capacity());
            }
            IrOp::ParamHole { name } => {
                total = total.saturating_add(name.capacity());
            }
            IrOp::CheckedMath { builtin } => {
                total = total.saturating_add(builtin.capacity());
            }
            IrOp::Assert { label } => {
                total = total.saturating_add(label.capacity());
            }
            IrOp::OffchainRead { .. }
            | IrOp::Deposit { .. }
            | IrOp::Update { .. }
            | IrOp::Withdraw { .. }
            | IrOp::Swap { .. }
            | IrOp::Claim { .. }
            | IrOp::Borrow { .. }
            | IrOp::Repay { .. }
            | IrOp::Bridge { .. }
            | IrOp::ContractCall { .. } => {}
        }
    }

    let values = ir.graph.values();
    total = total.saturating_add(values.len().saturating_mul(size_of::<IrValue>()));
    for val in values {
        total = total.saturating_add(val.abi_type.as_ref().map_or(0, String::capacity));
    }

    total = total.saturating_add(ir.graph.edges().len().saturating_mul(size_of::<IrEdge>()));

    for key in ir.contract_digests.keys() {
        total = total
            .saturating_add(key.capacity())
            .saturating_add(MAP_NODE_OVERHEAD_BYTES);
    }
    for key in ir.template_digests.keys() {
        total = total
            .saturating_add(key.capacity())
            .saturating_add(MAP_NODE_OVERHEAD_BYTES);
    }
    total
}

/// Estimates retained bytes of a [`CompiledProgram`] excluding separately charged IR provenance,
/// including evaluated `outputs` constants, SSA IR graph, contracts, positions, calls, protocols,
/// mandates, and diagnostics.
#[expect(
    clippy::too_many_lines,
    reason = "field-by-field zero-clone memory accounting across all CompiledProgram collections"
)]
#[must_use]
fn estimate_program_without_provenance(program: &CompiledProgram) -> usize {
    let mut total = size_of::<CompiledProgram>()
        .saturating_add(program.workspace.name.capacity())
        .saturating_add(program.workspace.schema_version.capacity())
        .saturating_add(estimate_ir_without_provenance(&program.ir));

    for (key, asset) in &program.assets {
        total = total
            .saturating_add(MAP_NODE_OVERHEAD_BYTES)
            .saturating_add(key.capacity())
            .saturating_add(size_of::<hpm_hcl::AssetDef>())
            .saturating_add(asset.name.capacity())
            .saturating_add(asset.symbol.as_ref().map_or(0, String::capacity));
    }

    for (key, contract) in &program.contracts {
        total = total
            .saturating_add(MAP_NODE_OVERHEAD_BYTES)
            .saturating_add(key.capacity())
            .saturating_add(size_of::<CompiledContract>())
            .saturating_add(contract.alias.capacity());
        // Charge for non-registry (uniquely owned) parsed `JsonAbi` trees; Mode C contracts share
        // the immutable `ContractRegistry` `Arc<JsonAbi>` without extra cache heap retention.
        if Arc::strong_count(&contract.abi) == 1 {
            let abi_items = contract
                .abi
                .functions
                .len()
                .saturating_add(contract.abi.events.len())
                .saturating_add(contract.abi.errors.len());
            total = total.saturating_add(abi_items.saturating_mul(512));
        }
    }

    for (key, proto) in &program.protocols {
        total = total
            .saturating_add(MAP_NODE_OVERHEAD_BYTES)
            .saturating_add(key.capacity())
            .saturating_add(size_of::<CompiledProtocol>())
            .saturating_add(proto.slug.capacity())
            .saturating_add(proto.display_name.as_ref().map_or(0, String::capacity))
            .saturating_add(proto.version.as_ref().map_or(0, String::capacity))
            .saturating_add(proto.chains.capacity().saturating_mul(size_of::<Chain>()))
            .saturating_add(
                proto
                    .yield_kinds
                    .capacity()
                    .saturating_mul(size_of::<hpm_domain::YieldComponentKind>()),
            )
            .saturating_add(
                proto
                    .depends_on
                    .capacity()
                    .saturating_mul(size_of::<String>()),
            );
        for dep in &proto.depends_on {
            total = total.saturating_add(dep.capacity());
        }
        if let Some(disc) = proto.discovery.as_ref() {
            total = total.saturating_add(disc.probe_kind.as_ref().map_or(0, String::capacity));
            for list in [&disc.factories, &disc.events, &disc.registry_refs] {
                total = total.saturating_add(list.capacity().saturating_mul(size_of::<String>()));
                for item in list {
                    total = total.saturating_add(item.capacity());
                }
            }
        }
    }

    total = total.saturating_add(
        program
            .positions
            .capacity()
            .saturating_mul(size_of::<CompiledPosition>()),
    );
    for pos in &program.positions {
        total = total
            .saturating_add(pos.id.as_str().len())
            .saturating_add(pos.parent.as_ref().map_or(0, |p| p.as_str().len()))
            .saturating_add(pos.protocol_slug.as_ref().map_or(0, String::capacity))
            .saturating_add(pos.layer_kind.capacity());
    }

    for key in program.mandates.keys() {
        total = total
            .saturating_add(MAP_NODE_OVERHEAD_BYTES)
            .saturating_add(key.capacity())
            .saturating_add(size_of::<hpm_domain::RiskMandate>());
    }

    total = total.saturating_add(
        program
            .contract_calls
            .capacity()
            .saturating_mul(size_of::<CompiledContractCall>()),
    );
    for call in &program.contract_calls {
        total = total
            .saturating_add(call.label.capacity())
            .saturating_add(call.contract_alias.capacity())
            .saturating_add(call.method_name.as_ref().map_or(0, String::capacity))
            .saturating_add(call.encoded_calldata.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                call.args
                    .capacity()
                    .saturating_mul(size_of::<hpm_hcl::CompiledCallArg>()),
            );
        for arg in &call.args {
            total = total.saturating_add(arg.abi_type.capacity());
            if let CompiledCallArgValue::Bytes(raw) = &arg.value {
                total = total.saturating_add(raw.capacity());
            }
        }
    }

    for (key, out) in &program.outputs {
        total = total
            .saturating_add(MAP_NODE_OVERHEAD_BYTES)
            .saturating_add(key.capacity())
            .saturating_add(size_of::<CompiledOutput>())
            .saturating_add(out.name.capacity())
            .saturating_add(out.description.as_ref().map_or(0, String::capacity))
            .saturating_add(
                out.const_value
                    .as_ref()
                    .map_or(0, estimate_const_value_bytes),
            );
        if total > MAX_COMPILE_CACHE_ENTRY_BYTES {
            return total;
        }
    }

    total = total.saturating_add(
        program
            .diagnostics
            .diagnostics
            .capacity()
            .saturating_mul(size_of::<Diagnostic>()),
    );
    for diag in &program.diagnostics.diagnostics {
        total = total.saturating_add(estimate_domain_diagnostic_bytes(diag));
    }

    total
}

fn estimate_diagnostic_dto_bytes(diag: &DiagnosticDto) -> usize {
    let mut total = diag
        .code
        .capacity()
        .saturating_add(diag.hpm_code.capacity())
        .saturating_add(diag.severity.capacity())
        .saturating_add(diag.message.capacity())
        .saturating_add(diag.help.as_ref().map_or(0, String::capacity))
        .saturating_add(
            diag.labels
                .capacity()
                .saturating_mul(size_of::<DiagnosticLabelDto>()),
        )
        .saturating_add(
            diag.remediations
                .capacity()
                .saturating_mul(size_of::<RemediationDto>()),
        );
    for label in &diag.labels {
        total = total.saturating_add(label.message.capacity());
    }
    for rem in &diag.remediations {
        total = total
            .saturating_add(rem.message.capacity())
            .saturating_add(rem.applicability.capacity())
            .saturating_add(
                rem.edits
                    .capacity()
                    .saturating_mul(size_of::<TextEditDto>()),
            );
        for edit in &rem.edits {
            total = total.saturating_add(edit.replacement.capacity());
        }
    }
    total
}

fn estimate_diagnostics_bytes(diagnostics: &DiagnosticEnvelopeDto) -> usize {
    let mut total = diagnostics.schema_version.capacity().saturating_add(
        diagnostics
            .diagnostics
            .capacity()
            .saturating_mul(size_of::<DiagnosticDto>()),
    );

    for diag in &diagnostics.diagnostics {
        total = total.saturating_add(estimate_diagnostic_dto_bytes(diag));
    }

    total
}

/// Conservatively estimates total retained inline + heap bytes of a [`CompileResponse`] DTO
/// retained alongside its pre-serialized JSON wire buffer.
#[must_use]
pub(crate) fn estimate_compile_response_dto_bytes(resp: &CompileResponse) -> usize {
    let mut total = size_of::<CompileResponse>()
        .saturating_add(resp.schema_version.capacity())
        .saturating_add(resp.program_id.as_ref().map_or(0, String::capacity))
        .saturating_add(
            resp.rendered_diagnostics
                .as_ref()
                .map_or(0, String::capacity),
        )
        .saturating_add(estimate_diagnostics_bytes(&resp.diagnostics));

    if let Some(ws) = resp.workspace.as_ref() {
        total = total
            .saturating_add(ws.name.capacity())
            .saturating_add(ws.schema_version.capacity())
            .saturating_add(ws.default_backend.capacity())
            .saturating_add(ws.async_strategy.capacity())
            .saturating_add(ws.base_currency.as_ref().map_or(0, String::capacity))
            .saturating_add(ws.default_owner.as_ref().map_or(0, String::capacity));
    }

    total = total.saturating_add(
        resp.positions
            .capacity()
            .saturating_mul(size_of::<CompiledPositionDto>()),
    );
    for pos in &resp.positions {
        total = total
            .saturating_add(pos.id.capacity())
            .saturating_add(pos.parent.as_ref().map_or(0, String::capacity))
            .saturating_add(pos.chain.capacity())
            .saturating_add(pos.owner.capacity())
            .saturating_add(pos.protocol.as_ref().map_or(0, String::capacity))
            .saturating_add(pos.underlying_protocol.as_ref().map_or(0, String::capacity))
            .saturating_add(pos.base_currency.capacity())
            .saturating_add(pos.layer_kind.capacity())
            .saturating_add(pos.receipt_standard.capacity())
            .saturating_add(pos.receipt_asset.capacity())
            .saturating_add(pos.pool_address.as_ref().map_or(0, String::capacity))
            .saturating_add(pos.custody_root.capacity());
    }

    total = total.saturating_add(
        resp.actions
            .capacity()
            .saturating_mul(size_of::<CompiledActionDto>()),
    );
    for act in &resp.actions {
        total = total
            .saturating_add(act.label.capacity())
            .saturating_add(act.op.capacity())
            .saturating_add(act.chain.capacity())
            .saturating_add(act.stage.capacity());
    }

    total = total.saturating_add(
        resp.contract_calls
            .capacity()
            .saturating_mul(size_of::<CompiledContractCallDto>()),
    );
    for call in &resp.contract_calls {
        total = total
            .saturating_add(call.label.capacity())
            .saturating_add(call.chain.capacity())
            .saturating_add(call.target.capacity())
            .saturating_add(call.contract_alias.capacity())
            .saturating_add(call.method_name.as_ref().map_or(0, String::capacity))
            .saturating_add(call.selector_hex.as_ref().map_or(0, String::capacity))
            .saturating_add(call.native_value_wei.capacity())
            .saturating_add(
                call.encoded_calldata_hex
                    .as_ref()
                    .map_or(0, String::capacity),
            );
    }

    total = total.saturating_add(
        resp.protocols_used
            .capacity()
            .saturating_mul(size_of::<String>()),
    );
    for slug in &resp.protocols_used {
        total = total.saturating_add(slug.capacity());
    }

    total
}

/// Whether [`CachedCompileArtifact::from_outcome`] should eagerly render `miette` diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MietteRenderMode {
    /// Skip `miette` rendering (`rendered_diagnostics: null`).
    Disabled,
    /// Render diagnostics using `RenderTheme::UnicodeNoColor`.
    UnicodeNoColor,
}

/// Content-addressed, domain-separated BLAKE3 cache key for deterministic Stage-1 HCL compilation.
///
/// Incorporates:
/// - the immutable compile-environment fingerprint (verified protocol modules, contract registry,
///   and `CompileOptions` policy flags),
/// - the authenticated session principal key (preventing cross-session cache hits or timing
///   side-channels),
/// - compilation mode (`CompileMode::Check` vs `CompileMode::Plan`),
/// - logical source path, raw UTF-8 strategy source, and canonicalized `input_bindings`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CompileCacheKey([u8; 32]);

fn update_blake3_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let _ = hasher.update(&len.to_le_bytes());
    let _ = hasher.update(bytes);
}

fn compute_compile_env_fingerprint(
    protocol_modules: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
    base_opts: &CompileOptions,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    let _ = hasher.update(b"hpm.api.compile.env.v1\0");
    let quotes_tag = match base_opts.external_quotes {
        ExternalQuotePolicy::Disallowed => 0u8,
        ExternalQuotePolicy::Allowed => 1u8,
    };
    let resolution_tag = match base_opts.module_resolution {
        ModuleResolutionPolicy::RegistryOnly => 0u8,
        ModuleResolutionPolicy::AllowFilesystemFallback => 1u8,
    };
    let _ = hasher.update(&[quotes_tag, resolution_tag]);
    if let Some(dir) = base_opts.contracts_dir.as_deref() {
        let _ = hasher.update(&[1u8]);
        update_blake3_len_prefixed(&mut hasher, dir.to_string_lossy().as_bytes());
    } else {
        let _ = hasher.update(&[0u8]);
    }
    let mod_count = u64::try_from(protocol_modules.entries().len()).unwrap_or(u64::MAX);
    let _ = hasher.update(&mod_count.to_le_bytes());
    for (path, entry) in protocol_modules.entries() {
        update_blake3_len_prefixed(&mut hasher, path.as_bytes());
        update_blake3_len_prefixed(&mut hasher, entry.sha256.as_bytes());
    }
    let mut contracts: Vec<_> = contract_registry.iter_contracts().collect();
    contracts.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    let contract_count = u64::try_from(contracts.len()).unwrap_or(u64::MAX);
    let _ = hasher.update(&contract_count.to_le_bytes());
    for vc in contracts {
        update_blake3_len_prefixed(&mut hasher, vc.id.as_str().as_bytes());
        let _ = hasher.update(&vc.chain_id.0.to_le_bytes());
        let _ = hasher.update(vc.address.as_slice());
        let _ = hasher.update(vc.codehash.as_slice());
    }
    *hasher.finalize().as_bytes()
}

impl CompileCacheKey {
    /// Builds a domain-separated, length-prefixed BLAKE3 cache key scoped to `session_key` and
    /// `env_fingerprint`.
    #[must_use]
    pub(crate) fn build(
        env_fingerprint: &[u8; 32],
        session_key: &str,
        path: &str,
        source: &str,
        input_bindings: &BTreeMap<String, String>,
        mode: CompileMode,
    ) -> Self {
        let mode_tag = match mode {
            CompileMode::Check => 0u8,
            CompileMode::Plan => 1u8,
        };
        let mut hasher = blake3::Hasher::new();
        let _ = hasher.update(b"hpm.api.compile.key.v1\0");
        let _ = hasher.update(env_fingerprint);
        let _ = hasher.update(&[mode_tag]);
        update_blake3_len_prefixed(&mut hasher, session_key.as_bytes());
        update_blake3_len_prefixed(&mut hasher, path.as_bytes());
        update_blake3_len_prefixed(&mut hasher, source.as_bytes());
        let bindings_len = u64::try_from(input_bindings.len()).unwrap_or(u64::MAX);
        let _ = hasher.update(&bindings_len.to_le_bytes());
        for (k, v) in input_bindings {
            update_blake3_len_prefixed(&mut hasher, k.as_bytes());
            update_blake3_len_prefixed(&mut hasher, v.as_bytes());
        }
        Self(*hasher.finalize().as_bytes())
    }
}

/// Only the compile-time portion of diff. Observations are always reconciled afresh.
#[derive(Debug)]
pub(crate) struct CompileDiff {
    pub(crate) program_id: hpm_domain::ProgramId,
    pub(crate) diagnostics: DiagnosticEnvelopeDto,
    pub(crate) compact: Option<CompactProgram>,
}

#[derive(Debug)]
pub(crate) struct CompactProgram {
    pub(crate) desired: crate::handlers::strategy::DesiredPositions,
    // Only compiler-produced programs for this exact key. The plan cache can keep one
    // alive, but never supplies an arbitrary program to the compiler cache.
    program: Mutex<Weak<CompiledProgram>>,
    base_bytes: usize,
}

impl CompactProgram {
    fn new(
        program: &Arc<CompiledProgram>,
        diagnostics: &DiagnosticEnvelopeDto,
        wire_bytes: usize,
    ) -> Self {
        let desired = crate::handlers::strategy::DesiredPositions::build(program);
        // A weak reference keeps the inline program allocation (but none of its
        // owned buffers) after the last plan releases it. Charge both Arc headers.
        let base_bytes = wire_bytes
            .saturating_add(size_of::<CompileDiff>())
            .saturating_add(size_of::<CompiledProgram>())
            .saturating_add(4 * size_of::<usize>())
            .saturating_add(estimate_diagnostics_bytes(diagnostics))
            .saturating_add(desired.heap_bytes());
        Self {
            desired,
            program: Mutex::new(Arc::downgrade(program)),
            base_bytes,
        }
    }
}

/// Immutable cached Stage-1 HCL compilation artifact shared zero-copy across `POST /v1/compile`,
/// `POST /v1/plan`, `POST /v1/diff`, and `GET /v1/ws` within the same authenticated session.
#[derive(Debug)]
pub(crate) struct CachedCompileArtifact {
    /// Strong ownership ends at admission if the full IR does not fit.
    pub(crate) program: Option<Arc<CompiledProgram>>,
    /// `true` iff compilation emitted any diagnostic (error, warning, or info).
    pub(crate) has_diagnostics: bool,
    /// The plain HTTP body reconstructs the original compiler errors exactly.
    replayable_failure: bool,
    /// Typed diff inputs for successful compiles.
    pub(crate) diff_response: Option<Arc<CompileDiff>>,
    /// Pre-serialized `check_hcl` reply. Serialization failure still closes the socket.
    check_result: Option<axum::extract::ws::Utf8Bytes>,
    /// HTTP body sharing the frame allocation, or the existing `{}` fallback on error.
    pub(crate) response_no_miette_json: Bytes,
    /// Preserve the original DTO and program charge for admission and lazy miette, even
    /// when we retain less. Full entries also include the IR provenance allocation.
    base_bytes: usize,
    /// Lazily populated pre-serialized JSON wire bytes for `POST /v1/compile` with
    /// `render_miette == true`.
    response_miette_json: OnceLock<Bytes>,
}

impl CachedCompileArtifact {
    /// Share the pre-validated UTF-8 buffer with the outgoing WebSocket message.
    pub(crate) fn check_frame(&self) -> Option<axum::extract::ws::Utf8Bytes> {
        self.check_result.clone()
    }

    /// Write the unrendered response once. The HTTP body is a slice of the WebSocket
    /// frame, so both transports can send shared bytes without re-encoding on hits.
    fn wire_bytes(response: &CompileResponse) -> (Bytes, Option<axum::extract::ws::Utf8Bytes>) {
        const PREFIX: &[u8] = br#"{"type":"check_result","result":"#;
        let mut frame = Vec::with_capacity(256);
        frame.extend_from_slice(PREFIX);
        if serde_json::to_writer(&mut frame, response).is_err() {
            return (Bytes::from_static(b"{}"), None);
        }
        let end = frame.len();
        frame.push(b'}');
        // Discard spare capacity so the charged length covers the entire buffer.
        let bytes = Bytes::from(frame.into_boxed_slice());
        (bytes.slice(PREFIX.len()..end), bytes.try_into().ok())
    }

    // The wire DTO adds fields such as line and column numbers. Verify that decoding it
    // as domain diagnostics loses no information before allowing reuse. This excludes
    // redacted messages and makes a future schema mismatch an ordinary cache miss.
    fn decode_diagnostics(bytes: &[u8]) -> Option<hpm_domain::DiagnosticEnvelope> {
        #[derive(serde::Deserialize)]
        struct Reply {
            diagnostics: hpm_domain::DiagnosticEnvelope,
        }
        serde_json::from_slice::<Reply>(bytes)
            .ok()
            .map(|reply| reply.diagnostics)
    }

    pub(crate) fn failure_diagnostics(&self) -> Option<Vec<Diagnostic>> {
        if !self.replayable_failure {
            return None;
        }
        Some(Self::decode_diagnostics(&self.response_no_miette_json)?.diagnostics)
    }

    /// Rendered responses have a separate budget charge, also based on buffer length.
    pub(crate) fn miette_bytes(response: &CompileResponse) -> Bytes {
        serde_json::to_vec(response).map_or_else(
            |_| Bytes::from_static(b"{}"),
            |buf| Bytes::from(buf.into_boxed_slice()),
        )
    }

    /// Builds the bounded representation shared by compile, diff and WebSocket checks.
    #[must_use]
    pub(crate) fn from_outcome(
        outcome: CompileOutcome,
        path: &str,
        source: &str,
        bindings_bytes: usize,
        render_mode: MietteRenderMode,
    ) -> Self {
        Self::with_program(outcome, path, source, bindings_bytes, render_mode).0
    }

    /// Planning needs the original program even when the cache can only retain a weak link.
    pub(crate) fn with_program(
        outcome: CompileOutcome,
        path: &str,
        source: &str,
        bindings_bytes: usize,
        render_mode: MietteRenderMode,
    ) -> (Self, Option<Arc<CompiledProgram>>) {
        let has_errors = outcome.diagnostics.has_errors();
        let has_diagnostics = !outcome.diagnostics.diagnostics.is_empty();
        let response = CompileResponse::from_outcome(&outcome, source, None);
        let (response_no_miette_json, check_result) = Self::wire_bytes(&response);
        // Bound extra work on a cold compile and retain no additional diagnostic text.
        // With no program, we cannot inspect transitive file reads from templates.
        let replayable_failure = has_errors
            && response_no_miette_json.len() <= 16 * 1024
            && !contains_ident_token(source, "use")
            && !contains_ident_token(source, "module")
            && Self::decode_diagnostics(&response_no_miette_json).as_ref()
                == Some(&outcome.diagnostics);
        let wire_len = check_result
            .as_ref()
            .map_or(response_no_miette_json.len(), |frame| frame.len());
        let response_miette_json = OnceLock::new();
        if !has_diagnostics {
            let _ = response_miette_json.set(Bytes::clone(&response_no_miette_json));
        } else if render_mode == MietteRenderMode::UnicodeNoColor {
            let rendered = hpm_domain::SourceFile::new(hpm_domain::FileId(0), path, source)
                .ok()
                .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor));
            let resp_m = CompileResponse::from_outcome(&outcome, source, rendered);
            let _ = response_miette_json.set(Self::miette_bytes(&resp_m));
        }
        let program = if has_errors {
            None
        } else {
            outcome.program.map(Arc::new)
        };
        let wire_bytes = size_of::<Self>()
            .saturating_add(size_of::<CompileCacheKey>())
            .saturating_add(source.len())
            .saturating_add(bindings_bytes)
            .saturating_add(wire_len);
        let miette_extra = if has_diagnostics {
            response_miette_json.get().map_or(0, Bytes::len)
        } else {
            0
        };
        // Charge the original DTO even though diff only needs its diagnostics. An
        // originally oversized entry (including retained outputs) must still bypass.
        let mut base_bytes = wire_bytes;
        let mut retain_program = None;
        let diff_response = program.as_ref().map(|program| {
            base_bytes = wire_bytes
                .saturating_add(estimate_compile_response_dto_bytes(&response))
                .saturating_add(estimate_program_without_provenance(program));
            let prior = base_bytes.saturating_add(miette_extra);
            let provenance = estimate_ir_provenance_bytes(&program.ir);
            let compact = if prior <= MAX_COMPILE_CACHE_ENTRY_BYTES
                && prior.saturating_add(provenance) > MAX_COMPILE_CACHE_ENTRY_BYTES
                && check_result.is_some()
            {
                Some(CompactProgram::new(
                    program,
                    &response.diagnostics,
                    wire_bytes,
                ))
            } else {
                base_bytes = base_bytes.saturating_add(provenance);
                retain_program = Some(Arc::clone(program));
                None
            };
            Arc::new(CompileDiff {
                program_id: program.program_id,
                diagnostics: response.diagnostics,
                compact,
            })
        });
        let artifact = Self {
            program: retain_program,
            has_diagnostics,
            replayable_failure,
            diff_response,
            check_result,
            response_no_miette_json,
            base_bytes,
            response_miette_json,
        };
        (artifact, program)
    }

    fn compact(&self) -> Option<&CompactProgram> {
        self.diff_response.as_ref()?.compact.as_ref()
    }

    pub(crate) fn plan_program(&self) -> Option<Arc<CompiledProgram>> {
        self.program
            .as_ref()
            .map(Arc::clone)
            .or_else(|| self.compact()?.program.lock().upgrade())
    }

    /// Called only with fresh, diagnostic-free compiler output for this exact key.
    pub(crate) fn remember_plan_program(&self, program: &Arc<CompiledProgram>) {
        if let Some(diff) = &self.diff_response
            && diff.program_id == program.program_id
            && let Some(compact) = &diff.compact
        {
            *compact.program.lock() = Arc::downgrade(program);
        }
    }

    /// Returns cached JSON bytes for `render_miette: true` if already rendered (O(1) `Bytes::clone`).
    #[must_use]
    pub(crate) fn miette_json_bytes(&self) -> Option<Bytes> {
        let bytes = self.response_miette_json.get()?;
        Some(Bytes::clone(bytes))
    }

    /// Full entries retain their original DTO charge. Compact entries charge the
    /// projection, subject to the original limit for rendered diagnostics.
    fn accounted_bytes(&self) -> usize {
        let extra = if self.has_diagnostics {
            self.response_miette_json.get().map_or(0, Bytes::len)
        } else {
            0
        };
        let prior = self.base_bytes.saturating_add(extra);
        if prior > MAX_COMPILE_CACHE_ENTRY_BYTES {
            return prior;
        }
        self.compact()
            .map_or(prior, |compact| compact.base_bytes.saturating_add(extra))
    }

    /// Attempts to populate `response_miette_json` once, returning the added byte delta (`0` if
    /// already initialized).
    fn set_miette_json_once(&self, bytes: Bytes) -> usize {
        let len = bytes.len();
        if self.response_miette_json.set(bytes).is_ok() && self.has_diagnostics {
            len
        } else {
            0
        }
    }
}

#[derive(Debug)]
struct CompileCacheEntry {
    artifact: Arc<CachedCompileArtifact>,
    accounted_bytes: usize,
}

/// Entry-count- and byte-budget-bounded FIFO cache for [`CachedCompileArtifact`].
#[derive(Debug)]
struct BoundedCompileCache {
    max_entries: usize,
    max_entry_bytes: usize,
    max_total_bytes: usize,
    total_bytes: usize,
    order: VecDeque<CompileCacheKey>,
    entries: HashMap<CompileCacheKey, CompileCacheEntry>,
}

impl BoundedCompileCache {
    fn new(max_entries: usize, max_entry_bytes: usize, max_total_bytes: usize) -> Self {
        let cap = max_entries.clamp(1, MAX_COMPILE_CACHE_ENTRIES);
        Self {
            max_entries: cap,
            max_entry_bytes: max_entry_bytes.max(1),
            max_total_bytes: max_total_bytes.max(max_entry_bytes.max(1)),
            total_bytes: 0,
            order: VecDeque::with_capacity(cap),
            entries: HashMap::with_capacity(cap),
        }
    }

    fn get(&self, key: &CompileCacheKey) -> Option<Arc<CachedCompileArtifact>> {
        self.entries.get(key).map(|e| Arc::clone(&e.artifact))
    }

    fn insert(
        &mut self,
        key: CompileCacheKey,
        artifact: Arc<CachedCompileArtifact>,
    ) -> (bool, Vec<Arc<CachedCompileArtifact>>) {
        let entry_bytes = artifact.accounted_bytes();
        if entry_bytes > self.max_entry_bytes || entry_bytes > self.max_total_bytes {
            return (false, Vec::new());
        }
        let mut evicted = Vec::new();
        if let Some(prev) = self.entries.get_mut(&key) {
            let new_total = self
                .total_bytes
                .saturating_sub(prev.accounted_bytes)
                .saturating_add(entry_bytes);
            if new_total <= self.max_total_bytes {
                self.total_bytes = new_total;
                let old_art = core::mem::replace(&mut prev.artifact, artifact);
                prev.accounted_bytes = entry_bytes;
                evicted.push(old_art);
                return (true, evicted);
            }
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.accounted_bytes);
                evicted.push(removed.artifact);
            }
            self.order.retain(|k| k != &key);
        }

        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(entry_bytes) > self.max_total_bytes
        {
            let Some(oldest_key) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.accounted_bytes);
                evicted.push(removed.artifact);
            }
        }

        if self.entries.len() < self.max_entries
            && self.total_bytes.saturating_add(entry_bytes) <= self.max_total_bytes
        {
            self.order.push_back(key);
            let _ = self.entries.insert(
                key,
                CompileCacheEntry {
                    artifact,
                    accounted_bytes: entry_bytes,
                },
            );
            self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
            (true, evicted)
        } else {
            (false, evicted)
        }
    }

    /// Attaches lazily rendered `miette` JSON bytes to an existing cached entry iff the resulting
    /// entry remains within `max_entry_bytes`, evicting oldest OTHER entries if needed to preserve
    /// `total_bytes <= max_total_bytes`.
    fn attach_miette_json(
        &mut self,
        key: &CompileCacheKey,
        bytes: Bytes,
    ) -> (Bytes, Vec<Arc<CachedCompileArtifact>>) {
        let mut evicted = Vec::new();
        let Some(existing_entry) = self.entries.get(key) else {
            return (bytes, evicted);
        };
        if let Some(already) = existing_entry.artifact.miette_json_bytes() {
            return (already, evicted);
        }
        let extra_len = if existing_entry.artifact.has_diagnostics {
            bytes.len()
        } else {
            0
        };
        // Dropping typed inputs must not admit a rendered reply the original limit rejected.
        let new_entry_bytes = existing_entry
            .accounted_bytes
            .max(existing_entry.artifact.base_bytes)
            .saturating_add(extra_len);
        if new_entry_bytes > self.max_entry_bytes || new_entry_bytes > self.max_total_bytes {
            return (bytes, evicted);
        }
        while self.total_bytes.saturating_add(extra_len) > self.max_total_bytes {
            let Some(oldest_key) = self.order.pop_front() else {
                break;
            };
            if oldest_key == *key {
                self.order.push_back(oldest_key);
                break;
            }
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.accounted_bytes);
                evicted.push(removed.artifact);
            }
        }
        if self.total_bytes.saturating_add(extra_len) <= self.max_total_bytes
            && let Some(entry) = self.entries.get_mut(key)
        {
            let added = entry.artifact.set_miette_json_once(Bytes::clone(&bytes));
            entry.accounted_bytes = entry.accounted_bytes.saturating_add(added);
            self.total_bytes = self.total_bytes.saturating_add(added);
            if let Some(cached) = entry.artifact.miette_json_bytes() {
                return (cached, evicted);
            }
        }
        (bytes, evicted)
    }
}

/// Write-epoch-keyed cached result of `CrossChainSagaStore::verify_store_invariants` for `/readyz`.
#[derive(Debug)]
struct CachedSagaReadiness {
    epoch: u64,
    result: Result<(), Arc<str>>,
}

/// FIFO of successful detail reads from one store epoch. The cache owns the
/// decoded records, with the unbounded status notes removed before insertion.
#[derive(Debug, Default)]
struct CachedSagaDetails {
    epoch: u64,
    records: VecDeque<SagaRecord>,
}

/// Write-epoch-keyed pre-serialized JSON response for `GET /v1/sagas`.
#[derive(Debug)]
struct CachedSagasList {
    epoch: u64,
    body: Bytes,
}

/// Pre-indexed valid observed position entry derived once in `ApiState::set_portfolio` so
/// `POST /v1/diff` avoids per-request `PositionId`/`U256` parsing, `BTreeMap` churn, and
/// repeated JSON serialization of unchanged destroy entries.
#[derive(Debug)]
pub(crate) struct IndexedObservedPosition {
    pub position_id: Arc<str>,
    pub amount: U256,
    /// Slot index inside [`ObservedPositionIndex::non_zero_spans`] iff `!amount.is_zero()`.
    pub non_zero_slot: Option<usize>,
}

/// Immutable pre-indexed observed portfolio lookup built once on `set_portfolio*` and shared
/// zero-copy across concurrent `POST /v1/diff` workers.
#[derive(Debug, Default)]
pub(crate) struct ObservedPositionIndex {
    /// Valid, deduplicated (last-wins) observed positions in strict lexicographical `position_id`
    /// order — matches `BTreeMap<String, ...>` iteration order 1:1.
    pub sorted_entries: Vec<IndexedObservedPosition>,
    /// O(1) lookup from `position_id` string to index inside `sorted_entries`.
    pub by_id: HashMap<Arc<str>, usize>,
    /// Byte spans `(start, end)` inside `destroy_json_arena` for each non-zero entry in strict
    /// lexicographical order; each span starts with a leading `','` byte immediately followed by
    /// the serialized `PositionDiffEntryDto` JSON object, enabling `O(D)` bulk `memcpy` slicing!
    non_zero_spans: Vec<(usize, usize)>,
    /// Single contiguous JSON byte arena holding comma-prefixed pre-serialized
    /// `PositionDiffEntryDto` destroy objects for every non-zero entry in `sorted_entries`.
    destroy_json_arena: Bytes,
    pub(crate) destroy_json_capacity: usize,
}

impl ObservedPositionIndex {
    pub(crate) fn from_snapshot(snapshot: &PortfolioSnapshotDto) -> Self {
        if snapshot.positions.is_empty() {
            return Self::default();
        }
        // Preserve exact baseline semantics: skip invalid PositionIds, parse U256 (default 0 on
        // malformed), last-wins on duplicate position_id, sorted lexicographically by position_id.
        let mut dedup: BTreeMap<&str, (&PositionNodeDto, U256)> = BTreeMap::new();
        for pos in &snapshot.positions {
            if PositionId::new(pos.position_id.as_str()).is_err() {
                continue;
            }
            let amount =
                U256::from_str_radix(pos.receipt_quantity_raw.trim(), 10).unwrap_or(U256::ZERO);
            let _ = dedup.insert(pos.position_id.as_str(), (pos, amount));
        }

        let mut sorted_entries = Vec::with_capacity(dedup.len());
        let mut by_id = HashMap::with_capacity(dedup.len());
        let mut non_zero_spans = Vec::with_capacity(dedup.len());
        let mut destroy_json_arena = Vec::with_capacity(dedup.len().saturating_mul(256));

        for (raw_id, (pos, amount)) in dedup {
            let position_id: Arc<str> = Arc::from(raw_id);
            let non_zero_slot = if amount.is_zero() {
                None
            } else {
                let start = destroy_json_arena.len();
                destroy_json_arena.push(b',');
                let obs_raw = format!("{amount}");
                let delta_raw = format!("-{obs_raw}");
                let dto = PositionDiffEntryDto {
                    position_id: String::from(raw_id),
                    symbol: String::from("-"),
                    change_kind: String::from("destroy"),
                    chain: String::from(pos.chain.as_str()),
                    protocol: String::from(pos.protocol.as_str()),
                    receipt_asset: String::from(pos.receipt_asset.as_str()),
                    observed_raw: obs_raw,
                    desired_raw: String::from("0"),
                    delta_raw_signed: delta_raw,
                };
                if serde_json::to_writer(&mut destroy_json_arena, &dto).is_ok() {
                    let slot = non_zero_spans.len();
                    non_zero_spans.push((start, destroy_json_arena.len()));
                    Some(slot)
                } else {
                    destroy_json_arena.truncate(start);
                    None
                }
            };
            let idx = sorted_entries.len();
            let _ = by_id.insert(Arc::clone(&position_id), idx);
            sorted_entries.push(IndexedObservedPosition {
                position_id,
                amount,
                non_zero_slot,
            });
        }

        Self {
            sorted_entries,
            by_id,
            non_zero_spans,
            destroy_json_capacity: destroy_json_arena.capacity(),
            destroy_json_arena: Bytes::from(destroy_json_arena),
        }
    }

    #[must_use]
    pub(crate) const fn non_zero_len(&self) -> usize {
        self.non_zero_spans.len()
    }

    /// Returns the contiguous comma-prefixed JSON byte slice for non-zero entries `lo..hi`
    /// (`lo < hi <= non_zero_len()`). Byte 0 of the returned slice is `b','`.
    #[must_use]
    pub(crate) fn destroy_json_range(&self, lo: usize, hi: usize) -> Option<Bytes> {
        if lo >= hi {
            return None;
        }
        let &(start, _) = self.non_zero_spans.get(lo)?;
        let &(_, end) = self.non_zero_spans.get(hi.saturating_sub(1))?;
        self.destroy_json_arena.get(start..end)?;
        Some(self.destroy_json_arena.slice(start..end))
    }
}

/// Bounded LRU capacity for per-request loopback [`ErpcClient`] handles (`C5`).
const MAX_LOOPBACK_ERPC_CLIENTS: usize = 16;
/// Bounded LRU capacity for per-request loopback EIP-1898 [`ErpcForkDb`] handles (`C5`).
const MAX_LOOPBACK_FORK_DBS: usize = 8;

/// Failure constructing a loopback [`ErpcForkDb`] or its dedicated isolated [`ErpcClient`].
#[derive(Debug, thiserror::Error)]
pub(crate) enum LoopbackForkDbError {
    /// Failed building the dedicated loopback [`ErpcClient`].
    #[error("{0}")]
    Rpc(#[from] RpcError),
    /// Failed spawning the [`ErpcForkDb`] background RPC bridge thread.
    #[error("{0}")]
    Sim(#[from] SimError),
}

/// Complete cache key for per-request loopback EIP-1898 [`ErpcForkDb`] reuse.
///
/// Captures every [`ErpcConfig`] field (chain endpoints with RFC-3986 normalized URLs, endpoint
/// policy, path validation mode, connect timeout, request timeout) and every field of
/// [`SnapshotHeader`] so two distinct RPC endpoints, configs, blocks, or reorged headers can
/// never collide, while avoiding any allocation on cache hits and zero `.clone()` calls.
#[derive(Debug, PartialEq, Eq)]
struct LoopbackForkDbKey {
    endpoints: Vec<(Chain, String)>,
    allowlisted_hosts: Option<Vec<String>>,
    path_mode: PathValidationMode,
    connect_timeout: Duration,
    request_timeout: Duration,
    header: SnapshotHeader,
}

impl LoopbackForkDbKey {
    fn from_config(config: &ErpcConfig, header: SnapshotHeader) -> Self {
        let endpoints = config
            .endpoints()
            .iter()
            .map(|(&chain, url)| (chain, String::from(url.as_str())))
            .collect();
        let allowlisted_hosts = match config.policy() {
            ErpcEndpointPolicy::LoopbackOrClusterInternal => None,
            ErpcEndpointPolicy::AllowlistedHosts(hosts) => {
                Some(hosts.iter().map(|h| String::from(h.as_str())).collect())
            }
        };
        Self {
            endpoints,
            allowlisted_hosts,
            path_mode: config.path_mode(),
            connect_timeout: config.connect_timeout(),
            request_timeout: config.request_timeout(),
            header,
        }
    }

    fn matches(&self, config: &ErpcConfig, header: SnapshotHeader) -> bool {
        if self.header != header
            || self.path_mode != config.path_mode()
            || self.connect_timeout != config.connect_timeout()
            || self.request_timeout != config.request_timeout()
            || self.endpoints.len() != config.endpoints().len()
        {
            return false;
        }
        let endpoints_match = self
            .endpoints
            .iter()
            .zip(config.endpoints().iter())
            .all(|((c1, u1), (&c2, u2))| *c1 == c2 && u1.as_str() == u2.as_str());
        if !endpoints_match {
            return false;
        }
        match (&self.allowlisted_hosts, config.policy()) {
            (None, ErpcEndpointPolicy::LoopbackOrClusterInternal) => true,
            (Some(hosts), ErpcEndpointPolicy::AllowlistedHosts(other)) => {
                hosts.len() == other.len()
                    && hosts
                        .iter()
                        .zip(other.iter())
                        .all(|(a, b)| a.as_str() == b.as_str())
            }
            _ => false,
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
    observed_index: OnceLock<Arc<ObservedPositionIndex>>,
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
            observed_index: OnceLock::new(),
            encoded: OnceLock::new(),
        }
    }

    fn from_dto_preencoded(
        snapshot: PortfolioSnapshotDto,
        claim_graph: PortfolioClaimGraph,
    ) -> Self {
        let index = Arc::new(ObservedPositionIndex::from_snapshot(&snapshot));
        let observed_index = OnceLock::new();
        let _ = observed_index.set(index);
        let encoded_resp = Arc::new(EncodedJsonResponse::from_bytes(
            serialize_portfolio_dto_to_bytes(&snapshot)
                .unwrap_or_else(|_| Bytes::from_static(b"{}")),
        ));
        let encoded = OnceLock::new();
        let _ = encoded.set(encoded_resp);
        Self {
            backing: PortfolioBacking::Dto(Arc::new(snapshot)),
            claim_graph,
            observed_index,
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
            observed_index: OnceLock::new(),
            encoded,
        }
    }

    fn observed_index_arc(&self) -> Arc<ObservedPositionIndex> {
        Arc::clone(self.observed_index.get_or_init(|| {
            let dto = self.backing.dto_arc();
            Arc::new(ObservedPositionIndex::from_snapshot(dto.as_ref()))
        }))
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
    ///
    /// Immutability invariant: `runtime.registry()`, `protocol_modules`, `base_check_compile_options`,
    /// and `base_plan_compile_options` are strictly immutable after [`ApiState::new`] construction
    /// (zero interior mutability or setter APIs). `compile_env_fingerprint` binds all of them into
    /// every [`CompileCacheKey`].
    base_check_compile_options: CompileOptions,
    /// Cached immutable `CompileMode::Plan` options sharing the `Arc`-backed module corpus.
    base_plan_compile_options: CompileOptions,
    /// Immutable BLAKE3 fingerprint of verified protocol modules, contract registry, and base
    /// `CompileOptions` policy flags.
    compile_env_fingerprint: [u8; 32],
    /// Session-scoped, count- and byte-bounded Stage-1 HCL compile cache shared across
    /// `/v1/compile`, `/v1/plan`, `/v1/diff`, and `/v1/ws`.
    compile_cache: RwLock<BoundedCompileCache>,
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
    /// Bounded LRU cache (cap 16) of per-request loopback [`ErpcClient`] handles keyed by exact
    /// [`ErpcConfig`] equality.
    loopback_erpc_clients: Mutex<VecDeque<Arc<ErpcClient>>>,
    /// Bounded LRU cache (cap 8) of per-request loopback EIP-1898 [`ErpcForkDb`] handles keyed
    /// by exact `(ErpcConfig, SnapshotHeader)` equality, each owning a dedicated isolated
    /// [`ErpcClient`] for its background bridge runtime (`SPEC-03 §2.2`).
    loopback_fork_dbs: Mutex<VecDeque<(LoopbackForkDbKey, ErpcForkDb)>>,
    /// Write-epoch-keyed cache for `GET /readyz` `CrossChainSagaStore::verify_store_invariants()`.
    saga_readiness_cache: RwLock<Option<CachedSagaReadiness>>,
    /// Single-flight lock coalescing cold/post-write `GET /readyz` invariant verifications.
    saga_readiness_flight: Arc<AsyncMutex<()>>,
    /// Write-epoch-keyed pre-serialized JSON cache for `GET /v1/sagas`.
    sagas_list_cache: RwLock<Option<CachedSagasList>>,
    saga_details: RwLock<CachedSagaDetails>,
    /// Single-flight lock coalescing cold/post-write `GET /v1/sagas` table scans.
    sagas_list_flight: Arc<AsyncMutex<()>>,
    /// Detached `POST /v1/analyze` jobs and their recently finished results.
    analyze_jobs: AnalyzeJobs,
    plans: RwLock<BoundedMap<CachedPlan>>,
    executions: RwLock<BoundedMap<CachedExecution>>,
    /// Bounded record of offline-witness / unverified-guard `execution_id`s so `POST /v1/execute`
    /// returns explicit `422 HPM-SIM-UNVERIFIED` instead of generic 404.
    unverified_executions: RwLock<BoundedMap<String>>,
    /// Session-scoped latest review snapshots keyed by non-reversible BLAKE3 session slot key.
    latest_reviews: RwLock<BoundedMap<LatestReviewRecord>>,
    /// One weak slot. The last response to drop releases the JSON and filter string.
    filtered_portfolio: Mutex<Weak<FilteredPortfolio>>,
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
        let compile_env_fingerprint = compute_compile_env_fingerprint(
            &protocol_modules,
            runtime.registry(),
            &base_check_compile_options,
        );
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
                compile_env_fingerprint,
                compile_cache: RwLock::new(BoundedCompileCache::new(
                    MAX_COMPILE_CACHE_ENTRIES,
                    MAX_COMPILE_CACHE_ENTRY_BYTES,
                    MAX_COMPILE_CACHE_TOTAL_BYTES,
                )),
                protocol_catalog: OnceLock::new(),
                protocol_catalog_encoded: OnceLock::new(),
                metrics,
                events,
                otlp,
                started_at: Instant::now(),
                clock_override_unix_secs: AtomicU64::new(0),
                cpu_work_permits: Arc::new(Semaphore::new(cpu_permits)),
                loopback_erpc_clients: Mutex::new(VecDeque::with_capacity(
                    MAX_LOOPBACK_ERPC_CLIENTS,
                )),
                loopback_fork_dbs: Mutex::new(VecDeque::with_capacity(MAX_LOOPBACK_FORK_DBS)),
                saga_readiness_cache: RwLock::new(None),
                saga_readiness_flight: Arc::new(AsyncMutex::new(())),
                sagas_list_cache: RwLock::new(None),
                saga_details: RwLock::default(),
                sagas_list_flight: Arc::new(AsyncMutex::new(())),
                analyze_jobs: AnalyzeJobs::new(AnalyzeJobLimits::default()),
                plans: RwLock::new(BoundedMap::new(cache_cap)),
                executions: RwLock::new(BoundedMap::new(cache_cap)),
                unverified_executions: RwLock::new(BoundedMap::new(cache_cap)),
                latest_reviews: RwLock::new(BoundedMap::new(cache_cap)),
                filtered_portfolio: Mutex::new(Weak::new()),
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
    /// pre-serializing its JSON bytes and strong BLAKE3 `ETag`, refreshing the pre-indexed
    /// observed position table for `POST /v1/diff` outside the write lock, and clearing any
    /// previously attached accounting [`hpm_accounting::ClaimGraph`].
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

    /// Only upgrade the handle under the lock. Matching and serialization can run concurrently.
    pub(crate) fn active_filtered_portfolio(
        &self,
        snapshot: &Arc<PortfolioSnapshotDto>,
        chain: Option<Chain>,
        protocol: Option<&str>,
    ) -> Option<Bytes> {
        let active = self.inner.filtered_portfolio.lock().upgrade()?;
        (active.chain == chain
            && active.protocol.as_deref() == protocol
            && active.snapshot.ptr_eq(&Arc::downgrade(snapshot)))
        .then(|| Bytes::from_owner(FilteredBody(active)))
    }

    /// Concurrent misses may publish independently. A late writer can only match its own snapshot.
    pub(crate) fn share_filtered_portfolio(
        &self,
        snapshot: &Arc<PortfolioSnapshotDto>,
        chain: Option<Chain>,
        protocol: Option<String>,
        json: Vec<u8>,
    ) -> Bytes {
        let active = Arc::new(FilteredPortfolio {
            snapshot: Arc::downgrade(snapshot),
            chain,
            protocol,
            json,
        });
        let mut slot = Arc::downgrade(&active);
        core::mem::swap(&mut *self.inner.filtered_portfolio.lock(), &mut slot);
        Bytes::from_owner(FilteredBody(active))
    }

    /// Returns a zero-copy `Arc` handle to the pre-indexed observed positions for `POST /v1/diff`.
    #[must_use]
    pub(crate) fn observed_position_index(&self) -> Arc<ObservedPositionIndex> {
        let slot = {
            let guard = self.inner.portfolio.read();
            Arc::clone(&guard)
        };
        slot.observed_index_arc()
    }

    /// Looks up a cached `CrossChainSagaStore::verify_store_invariants` result matching `epoch`.
    #[must_use]
    pub(crate) fn cached_saga_readiness(&self, epoch: u64) -> Option<Result<(), Arc<str>>> {
        let guard = self.inner.saga_readiness_cache.read();
        guard
            .as_ref()
            .filter(|c| c.epoch == epoch)
            .map(|c| c.result.as_ref().map(|&()| ()).map_err(Arc::clone))
    }

    /// Stores a verified `CrossChainSagaStore::verify_store_invariants` result for `epoch`.
    pub(crate) fn store_saga_readiness(&self, epoch: u64, result: Result<(), Arc<str>>) {
        let mut guard = self.inner.saga_readiness_cache.write();
        if guard.as_ref().is_none_or(|c| epoch >= c.epoch) {
            *guard = Some(CachedSagaReadiness { epoch, result });
        }
    }

    /// Acquires the single-flight async mutex serializing cold `GET /readyz` invariant checks.
    pub(crate) async fn lock_saga_readiness_flight(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.inner.saga_readiness_flight)
            .lock_owned()
            .await
    }

    #[cfg(test)]
    pub(crate) fn try_lock_saga_readiness_flight(
        &self,
    ) -> Result<OwnedMutexGuard<()>, tokio::sync::TryLockError> {
        Arc::clone(&self.inner.saga_readiness_flight).try_lock_owned()
    }

    #[must_use]
    pub(crate) fn cached_saga_detail(&self, epoch: u64, saga_id: B256) -> Option<SagaRecordDto> {
        let guard = self.inner.saga_details.read();
        if guard.epoch != epoch {
            return None;
        }
        guard
            .records
            .iter()
            .find(|record| record.saga_id == saga_id)
            .map(SagaRecordDto::from_bridge)
    }

    pub(crate) fn remember_saga_detail(&self, epoch: u64, mut record: SagaRecord) {
        const CAPACITY: usize = 8;
        // This free-form string is not part of SagaRecordDto. Drop it outside the lock.
        record.status_note = None;
        let mut guard = self.inner.saga_details.write();
        // Recheck under the lock so a delayed worker cannot displace newer results.
        if self
            .runtime()
            .saga_store()
            .is_none_or(|store| store.write_epoch() != epoch)
        {
            return;
        }
        if epoch != guard.epoch {
            guard.records.clear();
            guard.epoch = epoch;
        }
        if guard.records.iter().any(|r| r.saga_id == record.saga_id) {
            return;
        }
        if guard.records.len() == CAPACITY {
            let _ = guard.records.pop_front();
        }
        guard.records.push_back(record);
    }

    /// Looks up a cached pre-serialized `GET /v1/sagas` JSON payload matching `epoch`.
    #[must_use]
    pub(crate) fn cached_sagas_list(&self, epoch: u64) -> Option<Bytes> {
        let guard = self.inner.sagas_list_cache.read();
        guard
            .as_ref()
            .filter(|c| c.epoch == epoch)
            .map(|c| Bytes::clone(&c.body))
    }

    /// Stores a pre-serialized `GET /v1/sagas` JSON payload for `epoch`.
    pub(crate) fn store_sagas_list(&self, epoch: u64, body: Bytes) {
        let mut guard = self.inner.sagas_list_cache.write();
        if guard.as_ref().is_none_or(|c| epoch >= c.epoch) {
            *guard = Some(CachedSagasList { epoch, body });
        }
    }

    /// Acquires the single-flight async mutex serializing cold `GET /v1/sagas` table scans.
    pub(crate) async fn lock_sagas_list_flight(&self) -> OwnedMutexGuard<()> {
        Arc::clone(&self.inner.sagas_list_flight).lock_owned().await
    }

    #[cfg(test)]
    pub(crate) fn try_lock_sagas_list_flight(
        &self,
    ) -> Result<OwnedMutexGuard<()>, tokio::sync::TryLockError> {
        Arc::clone(&self.inner.sagas_list_flight).try_lock_owned()
    }

    /// Acquires a bounded permit before offloading CPU-heavy HCL compilation or DAG planning onto
    /// Tokio's blocking thread pool.
    pub(crate) async fn acquire_cpu_permit(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.inner.cpu_work_permits)
            .acquire_owned()
            .await
            .ok()
    }

    /// Returns a cached per-request loopback [`ErpcClient`] matching `config` or constructs and
    /// inserts a new client into the bounded LRU cache (`cap = 16`).
    ///
    /// Client construction (`ErpcClient::new`) and any eviction/deduplication `Drop` run strictly
    /// outside the LRU mutex.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError`] if constructing a new [`ErpcClient`] fails on a cache miss.
    pub(crate) fn get_or_insert_loopback_erpc_client(
        &self,
        config: ErpcConfig,
    ) -> Result<Arc<ErpcClient>, RpcError> {
        self.get_or_insert_loopback_erpc_client_with(config, |cfg| {
            ErpcClient::new(cfg).map(Arc::new)
        })
    }

    fn get_or_insert_loopback_erpc_client_with<F>(
        &self,
        config: ErpcConfig,
        build: F,
    ) -> Result<Arc<ErpcClient>, RpcError>
    where
        F: FnOnce(ErpcConfig) -> Result<Arc<ErpcClient>, RpcError>,
    {
        {
            let mut cache = self.inner.loopback_erpc_clients.lock();
            if let Some(pos) = cache.iter().position(|client| *client.config() == config)
                && let Some(entry) = cache.remove(pos)
            {
                let shared = Arc::clone(&entry);
                cache.push_back(entry);
                return Ok(shared);
            }
        }

        // Construct outside `loopback_erpc_clients` lock so TLS/HTTP pool initialization never
        // stalls concurrent lookups for other loopback endpoints.
        let created = build(config)?;
        let mut evicted: Option<Arc<ErpcClient>> = None;
        let mut duplicate_new: Option<Arc<ErpcClient>> = None;
        let returned = {
            let mut cache = self.inner.loopback_erpc_clients.lock();
            if let Some(pos) = cache
                .iter()
                .position(|client| client.config() == created.config())
                && let Some(entry) = cache.remove(pos)
            {
                let shared = Arc::clone(&entry);
                cache.push_back(entry);
                duplicate_new = Some(created);
                shared
            } else {
                if cache.len() >= MAX_LOOPBACK_ERPC_CLIENTS {
                    evicted = cache.pop_front();
                }
                let shared = Arc::clone(&created);
                cache.push_back(created);
                shared
            }
        };
        // Drop evicted or redundant `ErpcClient` strictly outside the mutex lock.
        drop(evicted);
        drop(duplicate_new);
        Ok(returned)
    }

    /// Returns a cached EIP-1898 [`ErpcForkDb`] matching `(erpc_config, header)` via `O(1)`
    /// [`ErpcForkDb::share`], or spawns a fresh [`ErpcForkDb`] backed by a dedicated isolated
    /// [`ErpcClient`] (`SPEC-03 §2.2`) and caches it inside the bounded LRU pool (`cap = 8`).
    ///
    /// Live `M15` canonicality verification (`verify_header_canonical`) is NEVER cached or
    /// skipped: callers must resolve and verify `header` live before looking up this cache, and
    /// simulation still re-verifies header canonicality live against the returned DB.
    ///
    /// Dedicated client initialization, bridge spawn, and any eviction/deduplication `Drop` run
    /// strictly outside the LRU mutex.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackForkDbError`] if building the dedicated [`ErpcClient`] or spawning the
    /// [`ErpcForkDb`] background bridge fails on a cache miss.
    pub(crate) fn get_or_insert_loopback_fork_db(
        &self,
        erpc_config: ErpcConfig,
        header: SnapshotHeader,
    ) -> Result<ErpcForkDb, LoopbackForkDbError> {
        self.get_or_insert_loopback_fork_db_with(erpc_config, header, |cfg, hdr| {
            // Dedicated ErpcClient owns its own reqwest pool inside ErpcForkDb's OS thread
            // (strictly isolated from `loopback_erpc_clients` on the caller Tokio runtime).
            let dedicated = ErpcClient::new(cfg)?;
            let fork_db = ErpcForkDb::new(Arc::new(dedicated), hdr, BTreeMap::new())?;
            Ok(fork_db)
        })
    }

    fn get_or_insert_loopback_fork_db_with<F>(
        &self,
        erpc_config: ErpcConfig,
        header: SnapshotHeader,
        build: F,
    ) -> Result<ErpcForkDb, LoopbackForkDbError>
    where
        F: FnOnce(ErpcConfig, SnapshotHeader) -> Result<ErpcForkDb, LoopbackForkDbError>,
    {
        {
            let mut cache = self.inner.loopback_fork_dbs.lock();
            if let Some(pos) = cache
                .iter()
                .position(|(cached_key, _)| cached_key.matches(&erpc_config, header))
                && let Some(entry) = cache.remove(pos)
            {
                let shared = entry.1.share();
                cache.push_back(entry);
                return Ok(shared);
            }
        }

        // Snapshot key fields before moving `erpc_config` into `build` outside the lock so
        // client init or bridge thread spawn never stalls concurrent lookups for other headers.
        let key = LoopbackForkDbKey::from_config(&erpc_config, header);
        let created = build(erpc_config, header)?;
        let mut evicted: Option<(LoopbackForkDbKey, ErpcForkDb)> = None;
        let mut duplicate_new: Option<ErpcForkDb> = None;
        let returned = {
            let mut cache = self.inner.loopback_fork_dbs.lock();
            if let Some(pos) = cache.iter().position(|(cached_key, _)| *cached_key == key)
                && let Some(entry) = cache.remove(pos)
            {
                let shared = entry.1.share();
                cache.push_back(entry);
                duplicate_new = Some(created);
                shared
            } else {
                if cache.len() >= MAX_LOOPBACK_FORK_DBS {
                    evicted = cache.pop_front();
                }
                let shared = created.share();
                cache.push_back((key, created));
                shared
            }
        };
        // Drop evicted or redundant `ErpcForkDb` strictly outside the mutex lock so background
        // RPC bridge teardown never executes under `loopback_fork_dbs`.
        drop(evicted);
        drop(duplicate_new);
        Ok(returned)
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

    /// Returns `true` when compiling `source` under `mode` may read live workspace files beneath
    /// `contracts_dir` (`abi_file`, `runtime_bytecode_file`, or `AllowFilesystemFallback`) and
    /// therefore MUST bypass the Stage-1 compile cache on both lookup and insert.
    #[must_use]
    pub(crate) fn compile_may_read_live_files(
        &self,
        source: &str,
        input_bindings: &BTreeMap<String, String>,
        mode: CompileMode,
    ) -> bool {
        if self.base_compile_options(mode).module_resolution
            == ModuleResolutionPolicy::AllowFilesystemFallback
        {
            return true;
        }
        source_has_live_file_dependencies(source, input_bindings)
    }

    /// Builds a domain-separated, session-scoped [`CompileCacheKey`] bound to this [`ApiState`]'s
    /// immutable registry/options environment fingerprint.
    #[must_use]
    pub(crate) fn compile_cache_key(
        &self,
        session_key: &str,
        path: &str,
        source: &str,
        input_bindings: &BTreeMap<String, String>,
        mode: CompileMode,
    ) -> CompileCacheKey {
        CompileCacheKey::build(
            &self.inner.compile_env_fingerprint,
            session_key,
            path,
            source,
            input_bindings,
            mode,
        )
    }

    /// Looks up a session-scoped cached Stage-1 HCL compile artifact (O(1) `Arc::clone`).
    #[must_use]
    pub(crate) fn get_cached_compile(
        &self,
        key: &CompileCacheKey,
    ) -> Option<Arc<CachedCompileArtifact>> {
        let guard = self.inner.compile_cache.read();
        guard.get(key)
    }

    /// Inserts a Stage-1 HCL compile artifact into the bounded session-scoped compile cache if its
    /// accounted byte footprint fits within [`MAX_COMPILE_CACHE_ENTRY_BYTES`], evicting oldest
    /// entries as needed outside the write lock. Returns `true` iff the entry was cached.
    pub(crate) fn insert_cached_compile(
        &self,
        key: CompileCacheKey,
        artifact: Arc<CachedCompileArtifact>,
    ) -> bool {
        let (stored, evicted) = {
            let mut guard = self.inner.compile_cache.write();
            guard.insert(key, artifact)
        };
        drop(evicted);
        stored
    }

    /// Attaches lazily rendered `miette` JSON wire bytes to an existing cached compile entry
    /// (enforcing both per-entry and total byte budgets) and returns the wire bytes to send.
    #[must_use]
    pub(crate) fn attach_compile_miette_json(&self, key: &CompileCacheKey, bytes: Bytes) -> Bytes {
        let (out, evicted) = {
            let mut guard = self.inner.compile_cache.write();
            guard.attach_miette_json(key, bytes)
        };
        drop(evicted);
        out
    }

    /// Returns `(entry_count, total_accounted_bytes)` currently held in the compile cache.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn compile_cache_stats(&self) -> (usize, usize) {
        let guard = self.inner.compile_cache.read();
        (guard.entries.len(), guard.total_bytes)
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

    /// Returns lazily cached, immutable pre-serialized JSON wire bytes for `GET /v1/protocols`
    /// via O(1) `Bytes::clone` (byte-for-byte identical to `serde_json::to_vec(protocol_catalog)`).
    #[must_use]
    pub fn protocol_catalog_json_bytes(&self) -> Bytes {
        self.protocol_catalog_encoded().body_bytes()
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

    /// Borrows the detached `POST /v1/analyze` job table.
    pub(crate) fn analyze_jobs(&self) -> &AnalyzeJobs {
        &self.inner.analyze_jobs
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

/// Per-module compilation summary collected independently per worker and folded in strict
/// original-index order for deterministic catalog construction.
#[derive(Debug, Default, PartialEq, Eq)]
struct ModuleCompileSummary {
    verified_contracts: usize,
    protocol_slugs: Vec<String>,
    first_error_code: Option<hpm_domain::DiagCode>,
}

fn compile_single_protocol_module(
    path: &str,
    src: &str,
    contract_registry: &ContractRegistry,
    base_opts: &CompileOptions,
) -> ModuleCompileSummary {
    let outcome = compile_str(path, src, Some(contract_registry), base_opts);
    if outcome.diagnostics.has_errors() {
        let first_error_code = outcome
            .diagnostics
            .diagnostics
            .iter()
            .find(|d| d.severity == hpm_domain::Severity::Error)
            .map(|d| d.code);
        return ModuleCompileSummary {
            verified_contracts: 0,
            protocol_slugs: Vec::new(),
            first_error_code,
        };
    }
    if let Some(compiled) = outcome.program {
        let protocol_slugs = compiled
            .protocols
            .keys()
            .map(|slug| String::from(slug.as_str()))
            .collect();
        ModuleCompileSummary {
            verified_contracts: compiled.contracts.len(),
            protocol_slugs,
            first_error_code: None,
        }
    } else {
        ModuleCompileSummary::default()
    }
}

/// Compiles v1 HCL protocol modules in parallel across up to `max_workers` scoped threads using
/// lock-free `AtomicUsize` work-stealing, returning summaries placed into pre-indexed slots
/// (`0..work.len()`) for 100% deterministic catalog ordering and first-index error precedence.
fn compile_protocol_modules_with_workers(
    work: &[(&str, &str)],
    contract_registry: &ContractRegistry,
    base_opts: &CompileOptions,
    max_workers: usize,
) -> Vec<ModuleCompileSummary> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    if work.is_empty() {
        return Vec::new();
    }
    let worker_count = max_workers.min(work.len()).min(8);
    if work.len() <= 2 || worker_count <= 1 {
        return work
            .iter()
            .map(|&(path, src)| {
                compile_single_protocol_module(path, src, contract_registry, base_opts)
            })
            .collect();
    }

    let next_idx = AtomicUsize::new(0);
    let next_idx_ref = &next_idx;
    let mut ordered_slots: Vec<Option<ModuleCompileSummary>> =
        (0..work.len()).map(|_| None).collect();

    std::thread::scope(|scope| {
        let extra_threads = worker_count.saturating_sub(1);
        let mut handles = Vec::with_capacity(extra_threads);
        for _ in 0..extra_threads {
            handles.push(scope.spawn(move || {
                let mut local: Vec<(usize, ModuleCompileSummary)> = Vec::new();
                loop {
                    let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
                    let Some(&(path, src)) = work.get(idx) else {
                        break;
                    };
                    local.push((
                        idx,
                        compile_single_protocol_module(path, src, contract_registry, base_opts),
                    ));
                }
                local
            }));
        }

        // Main thread participates as worker 0 to avoid an idle caller thread.
        loop {
            let idx = next_idx_ref.fetch_add(1, Ordering::Relaxed);
            let Some(&(path, src)) = work.get(idx) else {
                break;
            };
            if let Some(slot) = ordered_slots.get_mut(idx) {
                *slot = Some(compile_single_protocol_module(
                    path,
                    src,
                    contract_registry,
                    base_opts,
                ));
            }
        }

        for handle in handles {
            if let Ok(worker_results) = handle.join() {
                for (idx, summary) in worker_results {
                    if let Some(slot) = ordered_slots.get_mut(idx) {
                        *slot = Some(summary);
                    }
                }
            }
        }
    });

    ordered_slots
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect()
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
    let mut compile_work: Vec<(&str, &str)> = Vec::with_capacity(protocol_modules.len());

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
            compile_work.push((entry.path.as_str(), src));
        }
        modules.push(ProtocolModuleDto::from_entry(entry));
    }

    let max_workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8);
    let summaries = compile_protocol_modules_with_workers(
        &compile_work,
        contract_registry,
        base_opts,
        max_workers,
    );
    let mut verified_contract_bindings_count = 0usize;
    for summary in summaries {
        verified_contract_bindings_count =
            verified_contract_bindings_count.saturating_add(summary.verified_contracts);
        for slug in summary.protocol_slugs {
            let _ = protocol_slugs.insert(slug);
        }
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

#[cfg(test)]
mod protocol_catalog_parallel_tests {
    use super::*;
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("workspace root")
            .to_path_buf()
    }

    #[test]
    fn parallel_workspace_catalog_matches_sequential_bit_for_bit() {
        let root = workspace_root();
        let modules = ProtocolModuleRegistry::load_from_workspace(&root)
            .expect("load workspace protocol modules");
        let registry = ContractRegistry::load_from_dir(&root.join("contracts"))
            .expect("load workspace contract registry");
        let base_opts = modules.build_compile_options(CompileMode::Check);

        let work: Vec<(&str, &str)> = modules
            .entries()
            .values()
            .filter(|entry| entry.kind != ProtocolModuleKind::Provider)
            .filter_map(|entry| {
                modules
                    .module_source(entry.path.as_str())
                    .map(|src| (entry.path.as_str(), src))
            })
            .collect();
        assert!(work.len() > 2, "workspace should have >2 v1 HCL modules");

        let seq = compile_protocol_modules_with_workers(&work, &registry, &base_opts, 1);
        let par4 = compile_protocol_modules_with_workers(&work, &registry, &base_opts, 4);
        let par8 = compile_protocol_modules_with_workers(&work, &registry, &base_opts, 8);
        assert_eq!(par4, seq, "4-worker parallel summary must match sequential");
        assert_eq!(par8, seq, "8-worker parallel summary must match sequential");

        // Also assert empty & <= 2 fast paths match sequential exactly.
        assert_eq!(
            compile_protocol_modules_with_workers(&[], &registry, &base_opts, 8),
            Vec::new()
        );
        if let Some(two) = work.get(..2) {
            assert_eq!(
                compile_protocol_modules_with_workers(two, &registry, &base_opts, 8),
                compile_protocol_modules_with_workers(two, &registry, &base_opts, 1),
            );
        }

        // Full catalog JSON must be byte-exact across repeated builds.
        let cat_a = build_protocol_catalog(&modules, &registry);
        let cat_b = build_protocol_catalog(&modules, &registry);
        let json_a = serde_json::to_vec(&cat_a).expect("serialize cat_a");
        let json_b = serde_json::to_vec(&cat_b).expect("serialize cat_b");
        assert_eq!(
            json_a, json_b,
            "parallel catalog JSON must be deterministic"
        );
    }

    #[test]
    fn parallel_preserves_deterministic_first_index_error_precedence() {
        let root = workspace_root();
        let modules = ProtocolModuleRegistry::load_from_workspace(&root)
            .expect("load workspace protocol modules");
        let registry = ContractRegistry::load_from_dir(&root.join("contracts"))
            .expect("load workspace contract registry");
        let base_opts = modules.build_compile_options(CompileMode::Check);

        let valid_pair = modules
            .entries()
            .values()
            .filter(|entry| entry.kind != ProtocolModuleKind::Provider)
            .find_map(|entry| {
                modules
                    .module_source(entry.path.as_str())
                    .map(|src| (entry.path.as_str(), src))
            })
            .expect("at least one v1 HCL module");

        let invalid_syntax = "workspace \"broken\" { unclosed";
        let invalid_unknown_attr = r#"
workspace "bad_attr" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.missing_asset
  owner           = "0x7A93c4e28B1F6D045E39A7c12D84F06b91e52A38"
}
"#;
        let mixed: Vec<(&str, &str)> = vec![
            valid_pair,
            ("bad_0.hcl", invalid_syntax),
            valid_pair,
            ("bad_1.hcl", invalid_unknown_attr),
            valid_pair,
            ("bad_2.hcl", invalid_syntax),
        ];

        let seq = compile_protocol_modules_with_workers(&mixed, &registry, &base_opts, 1);
        let par = compile_protocol_modules_with_workers(&mixed, &registry, &base_opts, 8);
        assert_eq!(par, seq, "mixed valid/invalid slot summaries must match");

        let seq_first_err = seq
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.first_error_code.map(|c| (i, c)));
        let par_first_err = par
            .iter()
            .enumerate()
            .find_map(|(i, s)| s.first_error_code.map(|c| (i, c)));
        assert_eq!(par_first_err, seq_first_err);
        assert_eq!(par_first_err.map(|(i, _)| i), Some(1));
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
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use alloy_primitives::{Address, B256};
    use axum::Json;
    use axum::routing::post;
    use hpm_domain::Chain;
    use hpm_rpc::{ErpcClient, ErpcConfig, ErpcEndpointPolicy, PathValidationMode, SnapshotHeader};
    use hpm_runtime::RuntimeConfig;
    use hpm_sim::{ErpcForkDb, SimBackendDb};
    use parking_lot::{Condvar, Mutex};
    use serde_json::{Value, json};
    use tokio::net::TcpListener;
    use url::Url;

    use super::{
        ApiState, LoopbackForkDbKey, MAX_LOOPBACK_ERPC_CLIENTS, MAX_LOOPBACK_FORK_DBS,
        default_base_usdc,
    };
    use crate::config::ApiConfig;

    fn test_api_state() -> ApiState {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let rt_cfg = RuntimeConfig::strict_defaults(default_base_usdc()).expect("runtime config");
        ApiState::from_workspace(&root, ApiConfig::default(), rt_cfg).expect("build test ApiState")
    }

    #[test]
    fn filtered_body_expires_with_last_slice_and_does_not_pin_a_replaced_snapshot() {
        let state = test_api_state();
        let snapshot = state.portfolio();
        let chain = Some(Chain::Base);
        let body = state.share_filtered_portfolio(&snapshot, chain, None, vec![1, 2, 3]);
        let tail = body.slice(1..);
        drop(body);
        assert!(
            state
                .active_filtered_portfolio(&snapshot, chain, None)
                .is_some()
        );
        assert!(
            test_api_state()
                .active_filtered_portfolio(&snapshot, chain, None)
                .is_none()
        );
        drop(tail);
        assert!(
            state
                .active_filtered_portfolio(&snapshot, chain, None)
                .is_none()
        );

        // Simulate an old request finishing serialization after a replacement.
        let old = Arc::downgrade(&snapshot);
        state.set_portfolio((*snapshot).clone());
        let late = state.share_filtered_portfolio(&snapshot, chain, None, vec![4]);
        drop(snapshot);
        assert!(old.upgrade().is_none());
        assert!(
            state
                .active_filtered_portfolio(&state.portfolio(), chain, None)
                .is_none()
        );
        assert_eq!(late.as_ref(), &[4]);
    }

    fn loopback_cfg(chain: Chain, port: u16) -> ErpcConfig {
        let url = Url::parse(&format!("http://127.0.0.1:{port}")).expect("parse loopback url");
        ErpcConfig::from_endpoints(
            BTreeMap::from([(chain, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("loopback erpc config")
    }

    #[test]
    fn unfiltered_encoded_response_shares_buffer_per_publication_and_updates_on_replacement() {
        let state = test_api_state();
        let initial_snap = state.portfolio();
        let first = state.portfolio_encoded().body_bytes();
        let second = state.portfolio_encoded().body_bytes();
        assert_eq!(first.as_ptr(), second.as_ptr());

        state.set_portfolio((*initial_snap).clone());
        let next = state.portfolio_encoded().body_bytes();
        let next_again = state.portfolio_encoded().body_bytes();
        assert_eq!(next.as_ptr(), next_again.as_ptr());
        assert_ne!(next.as_ptr(), first.as_ptr());
        assert_eq!(next.as_ref(), first.as_ref());
    }

    fn mk_header(
        chain: Chain,
        block_number: u64,
        block_hash: B256,
        parent_hash: B256,
        timestamp: u64,
    ) -> SnapshotHeader {
        SnapshotHeader {
            chain,
            block_number,
            block_hash,
            parent_hash,
            state_root: B256::ZERO,
            timestamp,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    struct StatefulMockCounters {
        block_hits: Arc<AtomicUsize>,
        code_hits: Arc<AtomicUsize>,
        reorg_hash: Arc<Mutex<Option<B256>>>,
    }

    async fn spawn_stateful_loopback_rpc(
        canonical_hash: B256,
        parent_hash: B256,
        code_hex: &'static str,
    ) -> (u16, StatefulMockCounters, tokio::task::JoinHandle<()>) {
        let block_hits = Arc::new(AtomicUsize::new(0));
        let code_hits = Arc::new(AtomicUsize::new(0));
        let reorg_hash: Arc<Mutex<Option<B256>>> = Arc::new(Mutex::new(None));
        let bh = Arc::clone(&block_hits);
        let ch = Arc::clone(&code_hits);
        let rh = Arc::clone(&reorg_hash);
        let parent_hex = format!("{parent_hash:#x}");

        let app = axum::Router::new().fallback(post(move |Json(req): Json<Value>| {
            let bh = Arc::clone(&bh);
            let ch = Arc::clone(&ch);
            let rh = Arc::clone(&rh);
            let parent_hex = parent_hex.clone();
            async move {
                let handle_one = |item: &Value| -> Value {
                    let id = item.get("id").cloned().unwrap_or_else(|| Value::from(1));
                    let method = item.get("method").and_then(Value::as_str).unwrap_or("");
                    match method {
                        "eth_getCode" => {
                            let _ = ch.fetch_add(1, Ordering::SeqCst);
                            json!({ "jsonrpc": "2.0", "id": id, "result": code_hex })
                        }
                        "eth_getBlockByNumber" => {
                            let _ = bh.fetch_add(1, Ordering::SeqCst);
                            let effective_hash = rh.lock().unwrap_or(canonical_hash);
                            let req_num = item
                                .get("params")
                                .and_then(Value::as_array)
                                .and_then(|arr| arr.first())
                                .and_then(Value::as_str)
                                .unwrap_or("0x64");
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "number": req_num,
                                    "hash": format!("{effective_hash:#x}"),
                                    "parentHash": parent_hex,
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
                                }
                            })
                        }
                        _ => json!({ "jsonrpc": "2.0", "id": id, "result": "0x0" }),
                    }
                };
                req.as_array().map_or_else(
                    || Json(handle_one(&req)),
                    |batch| Json(Value::Array(batch.iter().map(handle_one).collect())),
                )
            }
        }));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stateful loopback rpc");
        let port = listener.local_addr().expect("local addr").port();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            port,
            StatefulMockCounters {
                block_hits,
                code_hits,
                reorg_hash,
            },
            handle,
        )
    }

    #[test]
    fn loopback_erpc_clients_lru_hit_miss_config_keys_and_cap_16_eviction() {
        let state = test_api_state();

        // Hit on identical config (including URL normalization: trailing slash & host case).
        let cfg_a = loopback_cfg(Chain::Base, 18_500);
        let url_a_norm = Url::parse("http://127.0.0.1:18500/").expect("url trailing slash");
        let cfg_a_norm = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::Base, url_a_norm)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::AllowLocalForkPath,
        )
        .expect("norm cfg");
        let c1 = state
            .get_or_insert_loopback_erpc_client(cfg_a.clone())
            .expect("insert c1");
        let c2 = state
            .get_or_insert_loopback_erpc_client(cfg_a_norm)
            .expect("hit c2");
        assert!(
            Arc::ptr_eq(&c1, &c2),
            "identical normalized loopback config must reuse cached Arc<ErpcClient>"
        );

        // Different chain or different timeout knob must miss and construct a distinct client.
        let cfg_other_chain = loopback_cfg(Chain::Optimism, 18_500);
        let c_chain = state
            .get_or_insert_loopback_erpc_client(cfg_other_chain)
            .expect("insert other chain");
        assert!(
            !Arc::ptr_eq(&c1, &c_chain),
            "different chain on same port must not collide in loopback_erpc_clients"
        );
        let cfg_custom_timeout = cfg_a
            .clone()
            .with_timeouts(Duration::from_secs(3), Duration::from_secs(9));
        let c_timeout = state
            .get_or_insert_loopback_erpc_client(cfg_custom_timeout)
            .expect("insert custom timeout");
        assert!(
            !Arc::ptr_eq(&c1, &c_timeout),
            "different timeout configuration must not collide in loopback_erpc_clients"
        );

        // Fill remaining capacity to cap 16 with distinct ports 18_501..=18_513 (3 + 13 = 16).
        let mut inserted_by_port = BTreeMap::new();
        for offset in 1_u16..=13 {
            let port = 18_500_u16.saturating_add(offset);
            let client = state
                .get_or_insert_loopback_erpc_client(loopback_cfg(Chain::Base, port))
                .expect("fill cache to cap");
            let _ = inserted_by_port.insert(port, client);
        }
        assert_eq!(
            state.inner.loopback_erpc_clients.lock().len(),
            MAX_LOOPBACK_ERPC_CLIENTS,
            "loopback_erpc_clients must hold exactly MAX_LOOPBACK_ERPC_CLIENTS entries"
        );

        // Touch c1 (port 18_500, Chain::Base) to promote it to MRU so c_chain becomes LRU victim.
        let c1_promoted = state
            .get_or_insert_loopback_erpc_client(cfg_a.clone())
            .expect("promote c1");
        assert!(
            Arc::ptr_eq(&c1, &c1_promoted),
            "c1 must still be cached prior to overflow"
        );

        // Insert 17th distinct config -> evicts LRU victim (c_chain), retains c1 and cap 16.
        let _c_overflow = state
            .get_or_insert_loopback_erpc_client(loopback_cfg(Chain::Base, 18_600))
            .expect("overflow insert");
        assert_eq!(
            state.inner.loopback_erpc_clients.lock().len(),
            MAX_LOOPBACK_ERPC_CLIENTS,
            "loopback_erpc_clients must stay capped at MAX_LOOPBACK_ERPC_CLIENTS after eviction"
        );
        let c1_after = state
            .get_or_insert_loopback_erpc_client(cfg_a)
            .expect("c1 still resident");
        assert!(
            Arc::ptr_eq(&c1, &c1_after),
            "LRU-promoted c1 must survive cap-16 eviction"
        );
        let c_chain_rebuilt = state
            .get_or_insert_loopback_erpc_client(loopback_cfg(Chain::Optimism, 18_500))
            .expect("evicted c_chain rebuilt");
        assert!(
            !Arc::ptr_eq(&c_chain, &c_chain_rebuilt),
            "LRU victim c_chain must have been evicted and rebuilt on next miss"
        );
    }

    /// Two-phase, timeout-bounded, panic-aborting rendezvous for concurrent-miss tests.
    ///
    /// Unlike `std::sync::Barrier`, an unwind or timeout in either thread wakes its peer
    /// immediately instead of deadlocking `JoinHandle::join()`, and separating Phase 1 (both
    /// threads entered `build` outside the cache mutex) from Phase 2 (single leader performs
    /// `try_lock`) eliminates lookup-vs-`try_lock` and `try_lock`-vs-`try_lock` races.
    struct TwoThreadRendezvous {
        state: Mutex<RendezvousState>,
        cv: Condvar,
    }

    #[derive(Default)]
    struct RendezvousState {
        phase1: u8,
        phase2: u8,
        aborted: bool,
    }

    struct RendezvousAbortGuard<'a>(&'a TwoThreadRendezvous);

    impl Drop for RendezvousAbortGuard<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.abort();
            }
        }
    }

    impl TwoThreadRendezvous {
        fn new() -> Self {
            Self {
                state: Mutex::new(RendezvousState::default()),
                cv: Condvar::new(),
            }
        }

        const fn arm(&self) -> RendezvousAbortGuard<'_> {
            RendezvousAbortGuard(self)
        }

        fn abort(&self) {
            let mut st = self.state.lock();
            st.aborted = true;
            self.cv.notify_all();
        }

        fn arrive_phase(&self, phase: u8, timeout: Duration) -> Result<bool, &'static str> {
            let start = Instant::now();
            let mut st = self.state.lock();
            if st.aborted {
                return Err("peer thread aborted");
            }
            let count = if phase == 1 {
                st.phase1 = st.phase1.saturating_add(1);
                st.phase1
            } else {
                st.phase2 = st.phase2.saturating_add(1);
                st.phase2
            };
            if count >= 2 {
                self.cv.notify_all();
                return Ok(true);
            }
            loop {
                let current = if phase == 1 { st.phase1 } else { st.phase2 };
                if current >= 2 {
                    return Ok(false);
                }
                if st.aborted {
                    return Err("peer thread aborted");
                }
                let Some(remaining) = timeout.checked_sub(start.elapsed()) else {
                    st.aborted = true;
                    self.cv.notify_all();
                    return Err("timed out waiting for peer thread outside cache mutex");
                };
                if self.cv.wait_for(&mut st, remaining).timed_out() {
                    st.aborted = true;
                    self.cv.notify_all();
                    return Err("timed out waiting for peer thread outside cache mutex");
                }
            }
        }
    }

    #[test]
    fn loopback_erpc_clients_concurrent_miss_deduplicates_outside_lock() {
        let state = test_api_state();
        let dedup_cfg = loopback_cfg(Chain::ArbitrumOne, 18_700);
        let rendezvous = Arc::new(TwoThreadRendezvous::new());
        let build_count = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..2 {
            let st = state.share();
            let cfg_cl = dedup_cfg.clone();
            let rdv = Arc::clone(&rendezvous);
            let builds = Arc::clone(&build_count);
            handles.push(std::thread::spawn(move || {
                st.get_or_insert_loopback_erpc_client_with(cfg_cl, |cfg| {
                    let _guard = rdv.arm();
                    let is_leader = rdv.arrive_phase(1, Duration::from_secs(5)).expect(
                        "both threads must enter ErpcClient::new concurrently outside lock",
                    );
                    if is_leader {
                        assert!(
                            st.inner.loopback_erpc_clients.try_lock().is_some(),
                            "loopback_erpc_clients mutex must NOT be held during ErpcClient::new"
                        );
                    }
                    let _ = rdv
                        .arrive_phase(2, Duration::from_secs(5))
                        .expect("peer thread failed during loopback_erpc_clients lock check");
                    let _ = builds.fetch_add(1, Ordering::SeqCst);
                    ErpcClient::new(cfg).map(Arc::new)
                })
                .expect("concurrent erpc client build")
            }));
        }
        let results: Vec<Arc<ErpcClient>> = handles
            .into_iter()
            .map(|h| h.join().expect("join erpc thread"))
            .collect();
        let first = results.first().expect("first concurrent client");
        let second = results.get(1).expect("second concurrent client");
        assert_eq!(
            build_count.load(Ordering::SeqCst),
            2,
            "both threads should execute build outside lock concurrently"
        );
        assert!(
            Arc::ptr_eq(first, second),
            "concurrent miss must deduplicate onto one canonical cached Arc<ErpcClient>"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end LRU hit/miss, header-key isolation, and cap-8 eviction verification"
    )]
    async fn loopback_fork_dbs_lru_header_isolation_and_cap_8_eviction() {
        let hash_a = B256::repeat_byte(0xAA);
        let hash_b = B256::repeat_byte(0xBB);
        let parent = B256::repeat_byte(0x11);
        let (port, counters, srv) =
            spawn_stateful_loopback_rpc(hash_a, parent, "0x6001600052").await;
        let state = test_api_state();
        let cfg = loopback_cfg(Chain::Base, port);
        let contract = Address::repeat_byte(0x42);

        // 1. Same (cfg, SnapshotHeader) hits cache & shares warm ForkStateCache (1 code RPC).
        let h_a = mk_header(Chain::Base, 100, hash_a, parent, 1_700_000_000);
        let db1 = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_a)
            .expect("insert h_a");
        let db2 = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_a)
            .expect("hit h_a");
        let (c1, c2) = tokio::task::spawn_blocking(move || {
            let b1 = SimBackendDb::ErpcFork(db1);
            let b2 = SimBackendDb::ErpcFork(db2);
            (
                b1.runtime_codehash(contract).expect("code 1"),
                b2.runtime_codehash(contract).expect("code 2"),
            )
        })
        .await
        .expect("join shared fork check");
        assert!(c1.is_some(), "expected non-empty contract codehash");
        assert_eq!(
            c1, c2,
            "cached fork handles must observe identical codehash"
        );
        assert_eq!(
            counters.code_hits.load(Ordering::SeqCst),
            1,
            "same pinned header must share warm ForkStateCache via ErpcForkDb::share()"
        );

        // 2. Different block_hash and timestamp MUST miss cache.
        let h_diff_hash = mk_header(Chain::Base, 100, hash_b, parent, 1_700_000_000);
        let db_diff_hash = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_diff_hash)
            .expect("insert h_diff_hash");
        let _ = tokio::task::spawn_blocking(move || {
            SimBackendDb::ErpcFork(db_diff_hash)
                .runtime_codehash(contract)
                .expect("code diff hash")
        })
        .await
        .expect("join diff hash");
        assert_eq!(
            counters.code_hits.load(Ordering::SeqCst),
            2,
            "different block_hash must never collide with an existing fork DB cache entry"
        );
        let h_diff_ts = mk_header(Chain::Base, 100, hash_a, parent, 1_700_000_012);
        let _ = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_diff_ts)
            .expect("insert h_diff_ts");

        // 3. Cap-8 LRU eviction: fill remaining 5 entries (3 + 5 = 8), promote h_a, overflow.
        for offset in 1_u64..=5 {
            let hdr = mk_header(
                Chain::Base,
                100_u64.saturating_add(offset),
                B256::repeat_byte(u8::try_from(offset).expect("small offset")),
                parent,
                1_700_000_000_u64.saturating_add(offset),
            );
            let _ = state
                .get_or_insert_loopback_fork_db(cfg.clone(), hdr)
                .expect("fill fork cache to cap 8");
        }
        assert_eq!(
            state.inner.loopback_fork_dbs.lock().len(),
            MAX_LOOPBACK_FORK_DBS,
            "loopback_fork_dbs must hold exactly MAX_LOOPBACK_FORK_DBS (8) entries"
        );
        let _ = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_a)
            .expect("promote h_a");
        let h_overflow = mk_header(
            Chain::Base,
            200,
            B256::repeat_byte(0xCC),
            parent,
            1_700_000_200,
        );
        let _ = state
            .get_or_insert_loopback_fork_db(cfg.clone(), h_overflow)
            .expect("overflow insert");
        {
            let guard = state.inner.loopback_fork_dbs.lock();
            assert_eq!(
                guard.len(),
                MAX_LOOPBACK_FORK_DBS,
                "loopback_fork_dbs must remain capped at 8 after eviction"
            );
            assert!(
                guard.iter().any(|(k, _)| k.header == h_a),
                "LRU-promoted h_a must survive cap-8 eviction"
            );
            assert!(
                !guard.iter().any(|(k, _)| k.header == h_diff_hash),
                "LRU victim h_diff_hash must be evicted on 9th insert"
            );
        }

        // h_a is still warm (0 additional code RPC hits).
        let db_still_warm = state
            .get_or_insert_loopback_fork_db(cfg, h_a)
            .expect("h_a still warm");
        let _ = tokio::task::spawn_blocking(move || {
            SimBackendDb::ErpcFork(db_still_warm)
                .runtime_codehash(contract)
                .expect("h_a warm code")
        })
        .await
        .expect("join warm h_a");
        assert_eq!(
            counters.code_hits.load(Ordering::SeqCst),
            2,
            "surviving h_a must retain its warm ForkStateCache with 0 extra RPCs"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn loopback_fork_dbs_concurrent_miss_deduplicates_without_holding_lock() {
        let hash_race = B256::repeat_byte(0xDD);
        let parent = B256::repeat_byte(0x11);
        let (port, counters, srv) =
            spawn_stateful_loopback_rpc(hash_race, parent, "0x6001600052").await;
        let state = test_api_state();
        let cfg = loopback_cfg(Chain::Base, port);
        let contract = Address::repeat_byte(0x42);

        let h_race = mk_header(Chain::Base, 300, hash_race, parent, 1_700_000_300);
        let race_key = LoopbackForkDbKey::from_config(&cfg, h_race);
        let rendezvous = Arc::new(TwoThreadRendezvous::new());
        let build_calls = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let st = state.share();
            let cfg_cl = cfg.clone();
            let rdv = Arc::clone(&rendezvous);
            let builds = Arc::clone(&build_calls);
            threads.push(std::thread::spawn(move || {
                st.get_or_insert_loopback_fork_db_with(cfg_cl, h_race, |erpc_cfg, hdr| {
                    let _guard = rdv.arm();
                    let is_leader = rdv
                        .arrive_phase(1, Duration::from_secs(5))
                        .expect("both threads must enter ErpcForkDb build concurrently outside lock");
                    if is_leader {
                        assert!(
                            st.inner.loopback_fork_dbs.try_lock().is_some(),
                            "loopback_fork_dbs mutex must NOT be held during ErpcForkDb construction"
                        );
                    }
                    let _ = rdv
                        .arrive_phase(2, Duration::from_secs(5))
                        .expect("peer thread failed during loopback_fork_dbs lock check");
                    let _ = builds.fetch_add(1, Ordering::SeqCst);
                    let dedicated = ErpcClient::new(erpc_cfg)?;
                    let fork_db = ErpcForkDb::new(Arc::new(dedicated), hdr, BTreeMap::new())?;
                    Ok(fork_db)
                })
                .expect("concurrent fork db build")
            }));
        }
        let mut dbs: Vec<ErpcForkDb> = threads
            .into_iter()
            .map(|h| h.join().expect("join fork thread"))
            .collect();
        assert_eq!(
            build_calls.load(Ordering::SeqCst),
            2,
            "both threads should construct outside the LRU lock concurrently"
        );
        let entries_for_race = state
            .inner
            .loopback_fork_dbs
            .lock()
            .iter()
            .filter(|(k, _)| *k == race_key)
            .count();
        assert_eq!(
            entries_for_race, 1,
            "concurrent miss must store exactly one cache entry for the raced key"
        );
        let race_db_2 = dbs.pop().expect("second race db");
        let race_db_1 = dbs.pop().expect("first race db");
        tokio::task::spawn_blocking(move || {
            let _ = SimBackendDb::ErpcFork(race_db_1)
                .runtime_codehash(contract)
                .expect("race code 1");
            let _ = SimBackendDb::ErpcFork(race_db_2)
                .runtime_codehash(contract)
                .expect("race code 2");
        })
        .await
        .expect("join race code check");
        assert_eq!(
            counters.code_hits.load(Ordering::SeqCst),
            1,
            "both handles returned from a concurrent miss must share the winning ForkStateCache"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn loopback_fork_dbs_enforces_live_m15_canonicality_on_cached_hits_and_detects_reorg() {
        let canonical_hash = B256::repeat_byte(0x55);
        let parent = B256::repeat_byte(0x05);
        let (port, counters, srv) =
            spawn_stateful_loopback_rpc(canonical_hash, parent, "0x6001600052").await;
        let state = test_api_state();
        let cfg = loopback_cfg(Chain::Base, port);
        let hdr = mk_header(Chain::Base, 100, canonical_hash, parent, 1_700_000_000);

        let first = state
            .get_or_insert_loopback_fork_db(cfg.clone(), hdr)
            .expect("first fork db");
        let second = state
            .get_or_insert_loopback_fork_db(cfg.clone(), hdr)
            .expect("cached fork db");

        // M15 live canonicality verification MUST hit upstream RPC on EVERY cached handle.
        tokio::task::spawn_blocking(move || {
            SimBackendDb::ErpcFork(first)
                .verify_canonical_before_certification()
                .expect("m15 check 1");
            SimBackendDb::ErpcFork(second)
                .verify_canonical_before_certification()
                .expect("m15 check 2");
        })
        .await
        .expect("join m15 checks");
        assert_eq!(
            counters.block_hits.load(Ordering::SeqCst),
            2,
            "M15 live canonicality verification must execute live on every cached hit"
        );

        // Simulate upstream reorg: cached fork DB MUST fail closed immediately!
        *counters.reorg_hash.lock() = Some(B256::repeat_byte(0xEE));
        let cached_after_reorg = state
            .get_or_insert_loopback_fork_db(cfg, hdr)
            .expect("cached fork db after reorg");
        let reorg_res = tokio::task::spawn_blocking(move || {
            SimBackendDb::ErpcFork(cached_after_reorg).verify_canonical_before_certification()
        })
        .await
        .expect("join reorg check");
        assert!(
            reorg_res.is_err(),
            "cached loopback ErpcForkDb must fail closed on live M15 reorg"
        );
        assert_eq!(
            counters.block_hits.load(Ordering::SeqCst),
            3,
            "reorg check must perform a live eth_getBlockByNumber lookup"
        );

        srv.abort();
    }
}

#[cfg(test)]
mod compile_cache_tests {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SyntheticDiags {
        Clean,
        WithWarning,
    }

    fn synthetic_artifact(
        source_len: usize,
        json_len: usize,
        diags: SyntheticDiags,
    ) -> Arc<CachedCompileArtifact> {
        let has_diagnostics = diags == SyntheticDiags::WithWarning;
        let response_no_miette_json = Bytes::from(vec![b'x'; json_len]);
        let response_miette_json = OnceLock::new();
        if !has_diagnostics {
            let _ = response_miette_json.set(Bytes::clone(&response_no_miette_json));
        }
        Arc::new(CachedCompileArtifact {
            program: None,
            has_diagnostics,
            replayable_failure: false,
            diff_response: None,
            check_result: None,
            response_no_miette_json,
            base_bytes: source_len.saturating_add(json_len),
            response_miette_json,
        })
    }

    fn read_artifact(bindings_bytes: usize) -> (Arc<CachedCompileArtifact>, usize) {
        use hpm_domain::{AvailabilityProvenance, BoundaryId, Stage};
        use hpm_execution_ir::{ActionGraph, IrType};

        let source = r#"
workspace "cache" { schema_version = "1.0.0" }
input "unbound" { type = "uint256" }
contract "oracle" {
  chain = "base"
  address = "0x3333333333333333333333333333333333333333"
  runtime_bytecode = "0x608060405200"
  signatures = ["preview(uint256 amount) view returns (uint256)"]
}
read "price" {
  chain = "base"
  call = oracle::preview(1)
}
"#;
        let mut outcome = compile_str("test.hcl", source, None, &CompileOptions::default());
        let program = outcome.program.as_mut().expect("valid read");
        let mut node = program
            .ir
            .graph
            .nodes()
            .iter()
            .find(|node| node.provenance.has_snapshots())
            .cloned()
            .expect("read snapshot");
        node.provenance = node.provenance.with_boundary(BoundaryId(7));
        let mut graph = ActionGraph::new();
        let id = graph.push_node(node).expect("node");
        // Empty vectors with spare capacity still own the entire allocation.
        let provenance = AvailabilityProvenance {
            snapshot_ids: Vec::with_capacity(17),
            boundary_ids: Vec::with_capacity(23),
            in_tx_batch: None,
        };
        graph
            .push_value_with_provenance(id, IrType::Uint256, Stage::Const, provenance)
            .expect("value");
        program.ir.graph = graph;
        let response = CompileResponse::from_outcome(&outcome, source, None);
        let prior = size_of::<CachedCompileArtifact>()
            + size_of::<CompileCacheKey>()
            + source.len()
            + bindings_bytes
            + estimate_compile_response_dto_bytes(&response)
            + estimate_program_without_provenance(outcome.program.as_ref().expect("read"));
        let artifact = Arc::new(CachedCompileArtifact::from_outcome(
            outcome,
            "test.hcl",
            source,
            bindings_bytes,
            MietteRenderMode::Disabled,
        ));
        let prior = prior + artifact.check_result.as_ref().expect("frame").len();
        (artifact, prior)
    }

    #[test]
    fn compile_cache_charges_provenance_capacity_on_nodes_and_values() {
        use hpm_domain::{BoundaryId, SnapshotId};

        let (artifact, prior) = read_artifact(0);
        let program = artifact.program.as_ref().expect("typed inputs");
        let graph = &program.ir.graph;
        let node = &graph.nodes().first().expect("node").provenance;
        let value = &graph.values().first().expect("value").provenance;
        let provenance = (node.snapshot_ids.capacity() + value.snapshot_ids.capacity())
            * size_of::<SnapshotId>()
            + (node.boundary_ids.capacity() + value.boundary_ids.capacity())
                * size_of::<BoundaryId>();
        assert_eq!(artifact.base_bytes, prior + provenance);
        let room = MAX_COMPILE_CACHE_ENTRY_BYTES - prior;
        let full = read_artifact(room - provenance).0;
        assert_eq!(full.accounted_bytes(), MAX_COMPILE_CACHE_ENTRY_BYTES);
        assert!(full.plan_program().is_some());

        let compact = read_artifact(room - provenance + 1).0;
        assert!(compact.plan_program().is_none());
        assert!(compact.accounted_bytes() < MAX_COMPILE_CACHE_ENTRY_BYTES);
        let mut cache = BoundedCompileCache::new(
            1,
            MAX_COMPILE_CACHE_ENTRY_BYTES,
            MAX_COMPILE_CACHE_TOTAL_BYTES,
        );
        let key = CompileCacheKey([1; 32]);
        assert!(
            !cache.insert(key, read_artifact(room + 1).0).0,
            "already oversized before charging provenance"
        );

        // If the old charge was exactly at the cap, neither eager nor lazy rendering
        // may consume the space released by dropping the typed inputs.
        let rendered = Bytes::from_static(b"{}");
        let eager = read_artifact(room).0;
        assert!(eager.has_diagnostics);
        assert_eq!(eager.set_miette_json_once(rendered.clone()), rendered.len());
        assert!(!cache.insert(key, eager).0);
        assert!(cache.insert(key, read_artifact(room).0).0);
        let (reply, _) = cache.attach_miette_json(&key, rendered.clone());
        assert_eq!(reply, rendered);
        assert!(
            cache
                .get(&key)
                .expect("entry")
                .miette_json_bytes()
                .is_none()
        );
    }

    #[test]
    fn failed_compile_charges_one_shared_frame_and_evicts_at_the_byte_limit() {
        let source = r#"posiiton "café" {}"#;
        let path = "edit.hcl";
        let outcome = compile_str(path, source, None, &CompileOptions::default());
        assert!(outcome.diagnostics.has_errors());
        let response = CompileResponse::from_outcome(&outcome, source, None);
        let artifact = Arc::new(CachedCompileArtifact::from_outcome(
            outcome,
            path,
            source,
            0,
            MietteRenderMode::Disabled,
        ));
        assert!(artifact.program.is_none() && artifact.diff_response.is_none());
        let frame = artifact.check_frame().expect("check result");
        let body = &artifact.response_no_miette_json;
        assert!(frame.as_bytes().as_ptr_range().contains(&body.as_ptr()));
        assert_eq!(body.as_ref(), serde_json::to_vec(&response).expect("body"));
        let message = crate::handlers::streaming::WsServerMessage::CheckResult {
            result: Box::new(response),
        };
        assert_eq!(
            frame.as_str(),
            serde_json::to_string(&message).expect("frame")
        );

        let budget = size_of::<CachedCompileArtifact>()
            + size_of::<CompileCacheKey>()
            + source.len()
            + frame.len();
        assert_eq!(artifact.accounted_bytes(), budget);
        let mut cache = BoundedCompileCache::new(2, budget, budget);
        let first = CompileCacheKey([1; 32]);
        let second = CompileCacheKey([2; 32]);
        assert!(cache.insert(first, Arc::clone(&artifact)).0);
        assert!(cache.insert(second, artifact).0);
        assert!(cache.get(&first).is_none());
        assert!(cache.get(&second).is_some());
        assert_eq!(cache.total_bytes, budget);
    }

    #[test]
    fn failed_compile_replays_only_exact_small_diagnostics_from_the_shared_body() {
        let artifact = |source: &str, message: &str| {
            let path = "bad.hcl";
            let mut outcome = compile_str(path, source, None, &CompileOptions::default());
            assert!(outcome.diagnostics.has_errors());
            outcome
                .diagnostics
                .push(Diagnostic::new(hpm_domain::DiagCode::E1003, message));
            CachedCompileArtifact::from_outcome(
                outcome,
                path,
                source,
                0,
                MietteRenderMode::Disabled,
            )
        };
        let source = r#"posiiton "café" {}"#;
        let mut expected =
            compile_str("bad.hcl", source, None, &CompileOptions::default()).diagnostics;
        expected.push(Diagnostic::new(hpm_domain::DiagCode::E1003, "more detail"));
        assert_eq!(
            artifact(source, "more detail").failure_diagnostics(),
            Some(expected.diagnostics)
        );
        assert!(
            artifact(source, "Bearer synthetic_value_that_needs_redaction")
                .failure_diagnostics()
                .is_none()
        );
        assert!(
            artifact(source, &"x".repeat(16 * 1024))
                .failure_diagnostics()
                .is_none()
        );
        for token in ["use", "module"] {
            assert!(
                artifact(&format!("{source}\n# {token}"), "more detail")
                    .failure_diagnostics()
                    .is_none()
            );
        }
    }

    #[test]
    fn compile_cache_key_domain_separates_all_inputs_and_prevents_boundary_collisions() {
        let env_a = [0x11u8; 32];
        let env_b = [0x22u8; 32];
        let empty = BTreeMap::new();

        let base = CompileCacheKey::build(
            &env_a,
            "session-a",
            "strategy.hcl",
            "workspace \"a\" {}",
            &empty,
            CompileMode::Check,
        );
        let diff_env = CompileCacheKey::build(
            &env_b,
            "session-a",
            "strategy.hcl",
            "workspace \"a\" {}",
            &empty,
            CompileMode::Check,
        );
        let diff_session = CompileCacheKey::build(
            &env_a,
            "session-b",
            "strategy.hcl",
            "workspace \"a\" {}",
            &empty,
            CompileMode::Check,
        );
        let diff_mode = CompileCacheKey::build(
            &env_a,
            "session-a",
            "strategy.hcl",
            "workspace \"a\" {}",
            &empty,
            CompileMode::Plan,
        );
        let diff_path = CompileCacheKey::build(
            &env_a,
            "session-a",
            "other.hcl",
            "workspace \"a\" {}",
            &empty,
            CompileMode::Check,
        );
        let diff_source = CompileCacheKey::build(
            &env_a,
            "session-a",
            "strategy.hcl",
            "workspace \"b\" {}",
            &empty,
            CompileMode::Check,
        );

        assert_ne!(base, diff_env, "env fingerprint must separate keys");
        assert_ne!(base, diff_session, "session key must separate keys");
        assert_ne!(base, diff_mode, "compile mode must separate keys");
        assert_ne!(base, diff_path, "logical path must separate keys");
        assert_ne!(base, diff_source, "source text must separate keys");

        // Framing/boundary collision tests: length-prefixed hashing prevents ("a","bc") == ("ab","c").
        let p1 = CompileCacheKey::build(&env_a, "s", "a", "bc", &empty, CompileMode::Check);
        let p2 = CompileCacheKey::build(&env_a, "s", "ab", "c", &empty, CompileMode::Check);
        assert_ne!(p1, p2, "path/source boundary must be length-prefixed");

        let mut b1 = BTreeMap::new();
        let _ = b1.insert(String::from("a"), String::from("bc"));
        let mut b2 = BTreeMap::new();
        let _ = b2.insert(String::from("ab"), String::from("c"));
        let kb1 = CompileCacheKey::build(&env_a, "s", "p", "src", &b1, CompileMode::Check);
        let kb2 = CompileCacheKey::build(&env_a, "s", "p", "src", &b2, CompileMode::Check);
        let k_empty = CompileCacheKey::build(&env_a, "s", "p", "src", &empty, CompileMode::Check);
        assert_ne!(
            kb1, kb2,
            "binding key/value boundary must be length-prefixed"
        );
        assert_ne!(kb1, k_empty, "non-empty bindings must differ from empty");
    }

    #[test]
    fn bounded_compile_cache_enforces_entry_cap_byte_budget_and_oversized_bypass() {
        let env = [0x33u8; 32];
        let empty = BTreeMap::new();
        let mut cache = BoundedCompileCache::new(3, 500, 1_000);

        // 1. Oversized single entry (> max_entry_bytes = 500) must bypass cleanly.
        let k_huge = CompileCacheKey::build(&env, "s", "p", "huge", &empty, CompileMode::Check);
        let (stored_huge, _) =
            cache.insert(k_huge, synthetic_artifact(300, 201, SyntheticDiags::Clean));
        assert!(!stored_huge, "entry exceeding max_entry_bytes must bypass");
        assert_eq!(cache.entries.len(), 0);
        assert_eq!(cache.total_bytes, 0);

        // 2. Insert 3 entries of 300 B each (900 B <= 1000 B total, 3 <= 3 count).
        let k1 = CompileCacheKey::build(&env, "s", "p", "1", &empty, CompileMode::Check);
        let k2 = CompileCacheKey::build(&env, "s", "p", "2", &empty, CompileMode::Check);
        let k3 = CompileCacheKey::build(&env, "s", "p", "3", &empty, CompileMode::Check);
        assert!(
            cache
                .insert(k1, synthetic_artifact(100, 200, SyntheticDiags::Clean))
                .0
        );
        assert!(
            cache
                .insert(k2, synthetic_artifact(100, 200, SyntheticDiags::Clean))
                .0
        );
        assert!(
            cache
                .insert(
                    k3,
                    synthetic_artifact(100, 200, SyntheticDiags::WithWarning)
                )
                .0
        );
        assert_eq!(cache.entries.len(), 3);
        assert_eq!(cache.total_bytes, 900);

        // 3. Lazy miette attachment (150 B) pushes total to 1,050 B > 1,000 B -> evicts oldest k1!
        let (miette_out, evicted) = cache.attach_miette_json(&k3, Bytes::from(vec![b'm'; 150]));
        assert_eq!(miette_out.len(), 150);
        assert_eq!(evicted.len(), 1);
        assert!(cache.get(&k1).is_none(), "oldest entry k1 must be evicted");
        assert!(cache.get(&k2).is_some());
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.total_bytes, 750);
        assert_eq!(
            cache
                .get(&k3)
                .and_then(|a| a.miette_json_bytes())
                .map(|b| b.len()),
            Some(150)
        );

        // 4. Inserting a 450 B entry (750 + 450 = 1200 > 1000) evicts k2 cleanly.
        let k4 = CompileCacheKey::build(&env, "s", "p", "4", &empty, CompileMode::Check);
        let (stored_4, evicted_4) =
            cache.insert(k4, synthetic_artifact(200, 250, SyntheticDiags::Clean));
        assert!(stored_4);
        assert_eq!(evicted_4.len(), 1);
        assert!(cache.get(&k2).is_none());
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.total_bytes, 900);

        // 5. Lazy miette that would exceed per-entry cap (300 + 250 = 550 > 500) returns bytes
        //    without mutating cache or inflating total_bytes.
        let k5 = CompileCacheKey::build(&env, "s", "p", "5", &empty, CompileMode::Check);
        assert!(
            cache
                .insert(
                    k5,
                    synthetic_artifact(100, 200, SyntheticDiags::WithWarning)
                )
                .0
        );
        let bytes_before = cache.total_bytes;
        let (oversized_miette, _) = cache.attach_miette_json(&k5, Bytes::from(vec![b'z'; 250]));
        assert_eq!(oversized_miette.len(), 250);
        assert_eq!(cache.total_bytes, bytes_before);
        assert!(
            cache.get(&k5).and_then(|a| a.miette_json_bytes()).is_none(),
            "oversized lazy miette must not be stored"
        );
    }

    #[test]
    fn live_file_detector_respects_ident_boundaries_and_const_estimator_guards_depth() {
        let empty = BTreeMap::new();
        assert!(
            source_has_live_file_dependencies("contract \"x\" { abi_file = \"a.json\" }", &empty),
            "abi_file attribute must trigger live-file bypass"
        );
        assert!(
            source_has_live_file_dependencies(
                "contract \"x\" { runtime_bytecode_file = \"a.hex\" }",
                &empty,
            ),
            "runtime_bytecode_file attribute must trigger live-file bypass"
        );
        assert!(
            !source_has_live_file_dependencies("locals { my_abi_file_hash = \"0x00\" }", &empty,),
            "longer identifier containing abi_file must not false-positive"
        );

        // Deeply nested ConstValue::List beyond MAX_CONST_VALUE_BUDGET_DEPTH fails closed above cap.
        let mut nested = ConstValue::Null;
        for _ in 0..=MAX_CONST_VALUE_BUDGET_DEPTH {
            nested = ConstValue::List(vec![nested]);
        }
        assert!(
            estimate_const_value_bytes(&nested) > MAX_COMPILE_CACHE_ENTRY_BYTES,
            "excessive ConstValue nesting depth must fail closed above entry budget"
        );

        // Large string ConstValue reports >= its buffer capacity.
        let big = ConstValue::String(String::from_utf8(vec![b'a'; 128_000]).expect("ascii"));
        assert!(
            estimate_const_value_bytes(&big) >= 128_000,
            "ConstValue::String estimator must include heap capacity"
        );
    }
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

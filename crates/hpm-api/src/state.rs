//! Shared zero-`dyn`, zero-clone (`Arc`-backed) Axum application state (`SPEC-09 §4.1`).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use alloy_primitives::{Address, U256};
use bytes::Bytes;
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
use hpm_runtime::{HpmRuntime, RuntimeConfig};
use parking_lot::RwLock;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

use crate::config::ApiConfig;
use crate::dto::{
    CompileResponse, CompiledActionDto, CompiledContractCallDto, CompiledPositionDto,
    DiagnosticDto, DiagnosticLabelDto, ModuleDagEdgeDto, PlanApiResponse, PortfolioSnapshotDto,
    PositionDiffEntryDto, PositionNodeDto, ProtocolCatalogResponse, ProtocolModuleDto,
    RemediationDto, SimulateResponse, TextEditDto, UnsignedEip1559TxDto,
    VerifiedContractBindingDto,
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

/// Maximum number of cached Stage-1 HCL compile artifacts retained in memory per [`ApiState`].
pub(crate) const MAX_COMPILE_CACHE_ENTRIES: usize = 64;

/// Maximum accounted retained byte footprint (source + bindings + DTO + JSON wire bytes +
/// retained `CompiledProgram`, including `outputs` constants) of any single Stage-1 compile cache
/// entry (`2 MiB`); larger payloads bypass caching to prevent RAM exhaustion.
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

fn estimate_ir_bytes(ir: &hpm_execution_ir::ProgramIr) -> usize {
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

/// Conservatively estimates total retained inline + heap bytes of a [`CompiledProgram`],
/// including evaluated `outputs` constants, SSA IR graph, contracts, positions, calls, protocols,
/// mandates, and diagnostics.
#[expect(
    clippy::too_many_lines,
    reason = "field-by-field zero-clone memory accounting across all CompiledProgram collections"
)]
#[must_use]
pub(crate) fn estimate_compiled_program_bytes(program: &CompiledProgram) -> usize {
    let mut total = size_of::<CompiledProgram>()
        .saturating_add(program.workspace.name.capacity())
        .saturating_add(program.workspace.schema_version.capacity())
        .saturating_add(estimate_ir_bytes(&program.ir));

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
        .saturating_add(resp.diagnostics.schema_version.capacity())
        .saturating_add(
            resp.diagnostics
                .diagnostics
                .capacity()
                .saturating_mul(size_of::<DiagnosticDto>()),
        );

    for diag in &resp.diagnostics.diagnostics {
        total = total.saturating_add(estimate_diagnostic_dto_bytes(diag));
    }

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

/// Immutable cached Stage-1 HCL compilation artifact shared zero-copy across `POST /v1/compile`,
/// `POST /v1/plan`, `POST /v1/diff`, and `GET /v1/ws` within the same authenticated session.
#[derive(Debug)]
pub(crate) struct CachedCompileArtifact {
    /// Compiled program if Stage-1 compilation succeeded with zero errors.
    pub(crate) program: Option<Arc<CompiledProgram>>,
    /// `true` iff compilation emitted at least one error diagnostic.
    pub(crate) has_errors: bool,
    /// `true` iff compilation emitted any diagnostic (error, warning, or info).
    pub(crate) has_diagnostics: bool,
    /// Pre-built `CompileResponse` with `rendered_diagnostics: None`.
    pub(crate) response_no_miette: Arc<CompileResponse>,
    /// Pre-serialized JSON wire bytes for `POST /v1/compile` with `render_miette == false`.
    pub(crate) response_no_miette_json: Bytes,
    /// Base accounted retained byte footprint (struct overhead + source + input bindings +
    /// retained `CompileResponse` DTO + pre-serialized JSON wire bytes + retained `CompiledProgram`).
    base_bytes: usize,
    /// Lazily populated pre-serialized JSON wire bytes for `POST /v1/compile` with
    /// `render_miette == true`.
    response_miette_json: OnceLock<Bytes>,
}

impl CachedCompileArtifact {
    /// Builds a shared artifact from a freshly computed [`CompileOutcome`], accounting for all
    /// retained program, DTO, binding, and wire-JSON allocations in [`Self::accounted_bytes`].
    #[must_use]
    pub(crate) fn from_outcome(
        outcome: CompileOutcome,
        path: &str,
        source: &str,
        bindings_bytes: usize,
        render_mode: MietteRenderMode,
    ) -> Self {
        let has_errors = outcome.diagnostics.has_errors();
        let has_diagnostics = !outcome.diagnostics.diagnostics.is_empty();
        let response_no_miette = Arc::new(CompileResponse::from_outcome(&outcome, source, None));
        let response_no_miette_json = serde_json::to_vec(response_no_miette.as_ref())
            .map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from);
        let response_miette_json = OnceLock::new();
        if !has_diagnostics {
            let _ = response_miette_json.set(Bytes::clone(&response_no_miette_json));
        } else if render_mode == MietteRenderMode::UnicodeNoColor {
            let rendered = hpm_domain::SourceFile::new(hpm_domain::FileId(0), path, source)
                .ok()
                .map(|sf| render_envelope(&outcome.diagnostics, &sf, RenderTheme::UnicodeNoColor));
            let resp_m = CompileResponse::from_outcome(&outcome, source, rendered);
            let bytes =
                serde_json::to_vec(&resp_m).map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from);
            let _ = response_miette_json.set(bytes);
        }
        let program = if has_errors {
            None
        } else {
            outcome.program.map(Arc::new)
        };
        let dto_bytes = estimate_compile_response_dto_bytes(response_no_miette.as_ref());
        let program_bytes = program
            .as_deref()
            .map_or(0, estimate_compiled_program_bytes);
        let base_bytes = size_of::<Self>()
            .saturating_add(size_of::<CompileCacheKey>())
            .saturating_add(source.len())
            .saturating_add(bindings_bytes)
            .saturating_add(dto_bytes)
            .saturating_add(response_no_miette_json.len())
            .saturating_add(program_bytes);
        Self {
            program,
            has_errors,
            has_diagnostics,
            response_no_miette,
            response_no_miette_json,
            base_bytes,
            response_miette_json,
        }
    }

    /// Returns cached JSON bytes for `render_miette: true` if already rendered (O(1) `Bytes::clone`).
    #[must_use]
    pub(crate) fn miette_json_bytes(&self) -> Option<Bytes> {
        let bytes = self.response_miette_json.get()?;
        Some(Bytes::clone(bytes))
    }

    /// Returns the total accounted byte footprint of this artifact (base + extra `miette` bytes).
    #[must_use]
    pub(crate) fn accounted_bytes(&self) -> usize {
        let miette_extra = if self.has_diagnostics {
            self.response_miette_json.get().map_or(0, Bytes::len)
        } else {
            0
        };
        self.base_bytes.saturating_add(miette_extra)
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
        let new_entry_bytes = existing_entry.accounted_bytes.saturating_add(extra_len);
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
    destroy_json_arena: Vec<u8>,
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
            destroy_json_arena,
        }
    }

    #[must_use]
    pub(crate) const fn non_zero_len(&self) -> usize {
        self.non_zero_spans.len()
    }

    /// Returns the contiguous comma-prefixed JSON byte slice for non-zero entries `lo..hi`
    /// (`lo < hi <= non_zero_len()`). Byte 0 of the returned slice is `b','`.
    #[must_use]
    pub(crate) fn destroy_json_range(&self, lo: usize, hi: usize) -> Option<&[u8]> {
        if lo >= hi {
            return None;
        }
        let &(start, _) = self.non_zero_spans.get(lo)?;
        let &(_, end) = self.non_zero_spans.get(hi.saturating_sub(1))?;
        self.destroy_json_arena.get(start..end)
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
    protocol_catalog: Arc<ProtocolCatalogResponse>,
    /// Lazily pre-serialized immutable wire JSON bytes for `GET /v1/protocols`.
    protocol_catalog_json: OnceLock<Bytes>,
    metrics: Arc<ApiMetrics>,
    events: EventBus,
    otlp: OtlpSpanExporter,
    started_at: Instant,
    /// Optional server-side clock override (`0` = real wall clock; NEVER controllable over HTTP!).
    clock_override_unix_secs: AtomicU64,
    /// Bounded concurrency semaphore guarding CPU-bound `spawn_blocking` HCL compilation/planning.
    cpu_work_permits: Arc<Semaphore>,
    /// Write-epoch-keyed cache for `GET /readyz` `CrossChainSagaStore::verify_store_invariants()`.
    saga_readiness_cache: RwLock<Option<CachedSagaReadiness>>,
    /// Single-flight lock coalescing cold/post-write `GET /readyz` invariant verifications.
    saga_readiness_flight: Arc<AsyncMutex<()>>,
    /// Write-epoch-keyed pre-serialized JSON cache for `GET /v1/sagas`.
    sagas_list_cache: RwLock<Option<CachedSagasList>>,
    /// Single-flight lock coalescing cold/post-write `GET /v1/sagas` table scans.
    sagas_list_flight: Arc<AsyncMutex<()>>,
    plans: RwLock<BoundedMap<CachedPlan>>,
    executions: RwLock<BoundedMap<CachedExecution>>,
    /// Bounded record of offline-witness / unverified-guard `execution_id`s so `POST /v1/execute`
    /// returns explicit `422 HPM-SIM-UNVERIFIED` instead of generic 404.
    unverified_executions: RwLock<BoundedMap<String>>,
    /// Session-scoped latest review snapshots keyed by non-reversible BLAKE3 session slot key.
    latest_reviews: RwLock<BoundedMap<LatestReviewRecord>>,
    portfolio: RwLock<(
        Arc<PortfolioSnapshotDto>,
        Arc<ObservedPositionIndex>,
        PortfolioClaimGraph,
    )>,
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
        let compile_env_fingerprint = compute_compile_env_fingerprint(
            &protocol_modules,
            runtime.registry(),
            &base_check_compile_options,
        );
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
        let default_observed_index = Arc::new(ObservedPositionIndex::default());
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
                protocol_catalog,
                protocol_catalog_json: OnceLock::new(),
                metrics,
                events,
                otlp,
                started_at: Instant::now(),
                clock_override_unix_secs: AtomicU64::new(0),
                cpu_work_permits: Arc::new(Semaphore::new(cpu_permits)),
                saga_readiness_cache: RwLock::new(None),
                saga_readiness_flight: Arc::new(AsyncMutex::new(())),
                sagas_list_cache: RwLock::new(None),
                sagas_list_flight: Arc::new(AsyncMutex::new(())),
                plans: RwLock::new(BoundedMap::new(cache_cap)),
                executions: RwLock::new(BoundedMap::new(cache_cap)),
                unverified_executions: RwLock::new(BoundedMap::new(cache_cap)),
                latest_reviews: RwLock::new(BoundedMap::new(cache_cap)),
                portfolio: RwLock::new((
                    default_portfolio,
                    default_observed_index,
                    PortfolioClaimGraph::Absent,
                )),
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
    /// clearing any previously attached accounting [`hpm_accounting::ClaimGraph`] and refreshing
    /// the pre-indexed observed position table for `POST /v1/diff`.
    pub fn set_portfolio(&self, snapshot: PortfolioSnapshotDto) {
        let observed_index = Arc::new(ObservedPositionIndex::from_snapshot(&snapshot));
        let next = (
            Arc::new(snapshot),
            observed_index,
            PortfolioClaimGraph::Absent,
        );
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
        let observed_index = Arc::new(ObservedPositionIndex::from_snapshot(&snapshot));
        let graph = hpm_accounting::ValidatedClaimGraph::validate(claim_graph)
            .map_or(PortfolioClaimGraph::Invalid, |validated| {
                PortfolioClaimGraph::Validated(Arc::new(validated))
            });
        let next = (Arc::new(snapshot), observed_index, graph);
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
        let graph = match &guard.2 {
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
        (Arc::clone(&guard.0), guard.2.share())
    }

    /// Returns a zero-copy `Arc` handle to the pre-indexed observed positions for `POST /v1/diff`.
    #[must_use]
    pub(crate) fn observed_position_index(&self) -> Arc<ObservedPositionIndex> {
        let guard = self.inner.portfolio.read();
        Arc::clone(&guard.1)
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

    /// Returns lazily cached, immutable pre-serialized JSON wire bytes for `GET /v1/protocols`
    /// via O(1) `Bytes::clone` (byte-for-byte identical to `serde_json::to_vec(protocol_catalog)`).
    #[must_use]
    pub fn protocol_catalog_json_bytes(&self) -> Bytes {
        let cached = self.inner.protocol_catalog_json.get_or_init(|| {
            serde_json::to_vec(self.inner.protocol_catalog.as_ref())
                .map_or_else(|_| Bytes::from_static(b"{}"), Bytes::from)
        });
        Bytes::clone(cached)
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
        let response_no_miette = Arc::new(CompileResponse {
            schema_version: String::from(SCHEMA_VERSION),
            success: true,
            program_id: None,
            diagnostics: crate::dto::DiagnosticEnvelopeDto {
                schema_version: String::from(SCHEMA_VERSION),
                error_count: 0,
                warning_count: usize::from(has_diagnostics),
                diagnostics: Vec::new(),
            },
            rendered_diagnostics: None,
            workspace: None,
            positions: Vec::new(),
            actions: Vec::new(),
            contract_calls: Vec::new(),
            protocols_used: Vec::new(),
        });
        let response_no_miette_json = Bytes::from(vec![b'x'; json_len]);
        let response_miette_json = OnceLock::new();
        if !has_diagnostics {
            let _ = response_miette_json.set(Bytes::clone(&response_no_miette_json));
        }
        Arc::new(CachedCompileArtifact {
            program: None,
            has_errors: false,
            has_diagnostics,
            response_no_miette,
            response_no_miette_json,
            base_bytes: source_len.saturating_add(json_len),
            response_miette_json,
        })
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

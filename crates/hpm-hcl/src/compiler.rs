//! Multi-pass Stage-1 HCL compiler lowering validated HCL2 files to `hpm-execution-ir`.
//!
//! Performs semantic checking, economic-unit `Quantity<AssetId>` & receipt-standard (`FC-04`)
//! validation, closed availability lattice enforcement, risk-mandate gating, and deterministic
//! typed SSA lowering with canonical BLAKE3 `ProgramId` derivation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use alloy_dyn_abi::DynSolValue;
use alloy_json_abi::StateMutability;
use alloy_primitives::{Address, B256, I256, U256};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, Availability, AvailabilityProvenance, BatchId,
    BorrowAuthority, BoundaryId, Bps, CanonicalWriter, Chain, DependencyKind, DiagCode, Diagnostic,
    DiagnosticEnvelope, DiagnosticLabel, EffectSet, ExecutionTarget, HealthBand, MandateMode,
    MetamorphicPolicy, PositionId, ProgramId, ProtocolArchetype, ProtocolId, Quantity,
    RawCalldataPolicy, ReceiptStandard, RiskMandate, SCHEMA_VERSION, SnapshotId, SourceFile,
    SourceSpan, Stage, Sym, YieldComponentKind,
};
use hpm_execution_ir::{
    AccessMode, ActionGraph, BackendCapFlags, CustodyDomain, DebtDirection, EntitlementEffect,
    IrNode, IrOp, IrType, NodeId, ProgramIr, ResourceAccess, ResourceKey, ValueId,
    backend_capabilities,
};
use hpm_registry::ContractRegistry;
use smallvec::SmallVec;

use crate::ast::{ActionKind, AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind};
use crate::contracts::{
    CallContext, CompiledContract, ContractResolveCtx, ContractSource, compile_contract_block,
    const_value_to_dyn_sol_value, resolve_abi_call,
};
use crate::eval::{
    ActionOutputIndex, ActionOutputSlot, AssetDef, ConstMapIndexCache, ConstValue, EvalEnv,
    EvalPayload, EvalScope, ScopedKey, SsaEvalSink, TypedValue, asset_mismatch_diag,
    dep_kind_for_provenance, eval_expr_in_scope, eval_expr_ssa_in_scope, is_descriptor_ref,
    is_null_const, join_provenance, materialize_value_in_graph, parse_decimal_to_u256,
    parse_raw_u256,
};
use crate::module_cache::CompiledModuleCache;
use crate::parser::{ParseOutput, parse_source};
use crate::schema::{
    BlockLabel, allowed_attrs_for_block, check_allowed_attributes, check_legacy_string_call,
    default_receipt_standard_for_protocol, parse_chain_slug, parse_checked_address,
    parse_execution_target, parse_protocol_archetype, parse_protocol_slug, parse_receipt_standard,
    parse_yield_component_kind, protocol_requires_fungible_input, report_stray_top_level_attrs,
    require_single_label,
};
use crate::template::{ModuleArena, ScheduledBlock, expand_uses_pass, load_modules_pass};
use crate::v2::{SchemaGeneration, compile_v2};

/// Compilation mode determining whether unbound `input`/`var` parameters emit warning `W2005`
/// (`Check`) or hard error `E2006` (`Plan`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-mode compiler diagnostic policy replacing a boolean flag"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CompileMode {
    /// Offline static check (`hpm check`): unbound inputs produce `W2005` + `ParamHole`.
    #[default]
    Check,
    /// Plan compilation (`hpm plan`): unbound inputs fail closed with `E2006`.
    Plan,
}

/// Opt-in policy for external offchain swap quote providers (e.g., `1inch` v6; `SPEC-01 §5.2`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed external-quote opt-in switch replacing a boolean flag"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExternalQuotePolicy {
    /// Default fail-closed: `router = "one_inch_v6"` emits `E4021`.
    #[default]
    Disallowed,
    /// Explicitly enabled (`--allow-external-quote`): allowed in Stage 2 + mandatory REVM sim.
    Allowed,
}

/// Policy controlling how `module` source paths are resolved during Stage-1 compilation (`R2-M8`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-mode module source resolution policy replacing a boolean flag"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ModuleResolutionPolicy {
    /// Resolve from `CompileOptions.modules` first, falling back to symlink-confined filesystem
    /// reads beneath `CompileOptions.contracts_dir`.
    #[default]
    AllowFilesystemFallback,
    /// Strictly resolve `module` imports ONLY from `CompileOptions.modules` (disables all
    /// filesystem fallback — mandatory for registry-backed `ProtocolModuleRegistry` compilation).
    RegistryOnly,
}

/// Compiler options for Stage-1 compilation (zero `bool` fields).
#[derive(Clone, Debug, Default)]
pub struct CompileOptions {
    /// `Check` (`W2005` for unbound inputs) vs. `Plan` (`E2006` for unbound inputs).
    pub mode: CompileMode,
    /// Whether external swap quote providers (`one_inch_v6`) are permitted.
    pub external_quotes: ExternalQuotePolicy,
    /// Whether unregistered `module` sources may fall back to the local filesystem (`R2-M8`).
    pub module_resolution: ModuleResolutionPolicy,
    /// CLI/API input parameter bindings (`input.<name>` / `var.<name>`).
    pub input_bindings: BTreeMap<String, String>,
    /// Optional base directory for resolving `abi_file` / `runtime_bytecode_file` / `module` paths.
    pub contracts_dir: Option<PathBuf>,
    /// Optional in-memory `module.source` -> HCL text registry for deterministic tests & API calls.
    pub modules: BTreeMap<String, String>,
    /// Optional zero-copy shared virtual module registry (`Arc`-shared across compiles; queried
    /// as fallback after `modules`).
    pub shared_virtual_modules: Option<Arc<BTreeMap<String, String>>>,
}

impl CompileOptions {
    /// Looks up an in-memory module source by canonical relative `path`, checking `modules` first
    /// and falling back to `shared_virtual_modules`.
    #[must_use]
    pub fn get_module(&self, path: &str) -> Option<&str> {
        self.modules
            .get(path)
            .or_else(|| {
                self.shared_virtual_modules
                    .as_ref()
                    .and_then(|shared| shared.get(path))
            })
            .map(String::as_str)
    }
}

/// Parsed top-level `workspace` / `portfolio` configuration metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceMetadata {
    /// Workspace or portfolio name.
    pub name: String,
    /// Schema version string (`"1.0.0"`).
    pub schema_version: String,
    /// Default onchain execution backend (`Weiroll`, `Makina`, `Multicall3`, `RawCalldata`).
    pub default_backend: ExecutionTarget,
    /// Cross-chain async orchestration strategy.
    pub async_strategy: AsyncExecutionStrategy,
    /// Optional default portfolio base currency.
    pub base_currency: Option<AssetId>,
    /// Optional default beneficial owner address.
    pub default_owner: Option<Address>,
}

impl Default for WorkspaceMetadata {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            schema_version: SCHEMA_VERSION.to_owned(),
            default_backend: ExecutionTarget::Weiroll,
            async_strategy: AsyncExecutionStrategy::ParallelPreAsync,
            base_currency: None,
            default_owner: None,
        }
    }
}

/// Compiled position metadata in the explicit recursive composition forest (`SPEC-01 §7`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledPosition {
    /// Validated logical position identifier.
    pub id: PositionId,
    /// Optional parent position identifier (`None` for root funding layer).
    pub parent: Option<PositionId>,
    /// Zero-based nesting depth (`0` = root).
    pub layer_depth: u8,
    /// Chain on which this position lives.
    pub chain: Chain,
    /// Beneficial owner address (`Address::ZERO` if bound via symbolic input param).
    pub owner: Address,
    /// Protocol identifier (if built-in Top-50 protocol).
    pub protocol: Option<ProtocolId>,
    /// Declarative protocol slug (populated for BOTH built-in AND custom `.hcl`-only protocols).
    pub protocol_slug: Option<String>,
    /// Optional underlying protocol wrapped by a vault wrapper (e.g., `beefy_clm` over `aerodrome_slipstream`).
    pub underlying_protocol: Option<ProtocolId>,
    /// Explicit base denominator currency.
    pub base_currency: AssetId,
    /// Semantic layer classification (`"base_asset"`, `"lst_lrt"`, `"clmm_vault_wrapper"`, etc.).
    pub layer_kind: String,
    /// Receipt standard (`Erc20Fungible`, `Erc4626Share`, `Erc721Nft`, etc.).
    pub receipt_standard: ReceiptStandard,
    /// Receipt asset identifier.
    pub receipt_asset: AssetId,
    /// Optional pool/vault contract address.
    pub pool_address: Option<Address>,
    /// Optional bytes32 pool/market identifier (e.g., Uniswap v4 `PoolId`).
    pub pool_id: Option<B256>,
    /// Deterministic unique custody root hash for claim-graph anti-double-counting (`FC-09`).
    pub custody_root: B256,
    /// Source declaration span.
    pub span: SourceSpan,
}

/// Optional declarative RPC discovery descriptor inside a `protocol "<slug>" { discovery { ... } }` block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompiledProtocolDiscovery {
    /// Factory/registry contract references or slugs used for event/state discovery.
    pub factories: Vec<String>,
    /// Event names / signatures watched during RPC log discovery.
    pub events: Vec<String>,
    /// Optional probe classification hint (e.g., `"erc4626_valuation"`, `"clmm_position"`).
    pub probe_kind: Option<String>,
    /// Manifest contract `registry_ref` identifiers associated with discovery.
    pub registry_refs: Vec<String>,
}

/// Declarative protocol metadata compiled from an HCL `protocol "<slug>" { ... }` block.
///
/// Allows both Top-50 protocols AND brand-new third-party/custom protocols (zero Rust enum variant
/// required!) to declare their archetype, supported chains, receipt standard, yield attribution,
/// dependency graph, fungible-input requirement (`E3023`), and optional discovery descriptors in HCL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledProtocol {
    /// Canonical protocol slug (block label, e.g. `"pendle_v4"` or `"acme_delta_vault"`).
    pub slug: String,
    /// Built-in [`ProtocolId`] if `slug` corresponds to a cataloged Top-50 protocol (`None` for custom `.hcl` protocols).
    pub builtin_id: Option<ProtocolId>,
    /// Optional human-readable display name.
    pub display_name: Option<String>,
    /// Optional semantic version string.
    pub version: Option<String>,
    /// Canonical [`ProtocolArchetype`].
    pub archetype: ProtocolArchetype,
    /// Supported EVM chains.
    pub chains: Vec<Chain>,
    /// Default receipt standard emitted by positions on this protocol.
    pub receipt_standard: ReceiptStandard,
    /// Yield & fee attribution components produced by this protocol.
    pub yield_kinds: Vec<YieldComponentKind>,
    /// Upstream protocol module slugs this protocol depends on.
    pub depends_on: Vec<String>,
    /// Whether this protocol requires strictly fungible ERC-20/ERC-4626 input shares (`FC-04`, `E3023`).
    pub requires_fungible_input: bool,
    /// Optional declarative RPC discovery block.
    pub discovery: Option<CompiledProtocolDiscovery>,
    /// Declaration source span.
    pub span: SourceSpan,
}

/// Typed constant or dynamic SSA argument bound to a [`CompiledContractCall`] (`R2-M9`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed ABI call argument value ontology matching Solidity primitive and dynamic SSA values"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledCallArgValue {
    /// Constant EVM address (`address`).
    Address(Address),
    /// Constant unsigned 256-bit integer (`uint*`, `Quantity`, `Bps`).
    Uint256(U256),
    /// Constant signed 256-bit integer (`int*`, `Tick`).
    Int256(I256),
    /// Constant boolean (`bool`).
    Bool(bool),
    /// Constant 32-byte word (`bytes32`).
    Bytes32(B256),
    /// Constant byte sequence (`bytes` / `string`).
    Bytes(Vec<u8>),
    /// Runtime SSA value produced by an earlier IR node.
    Dynamic(ValueId),
}

/// Single resolved ABI argument attached to a [`CompiledContractCall`] (`R2-M9`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledCallArg {
    /// Canonical Solidity ABI parameter type (e.g. `"address"`, `"uint256"`).
    pub abi_type: String,
    /// Materialized SSA value handle in `ProgramIr::graph`.
    pub value_id: ValueId,
    /// Resolved constant or dynamic SSA value.
    pub value: CompiledCallArgValue,
}

/// Executable onchain call metadata preserved 1:1 from HCL `call` blocks into Stage-1 output (`R2-M9`).
///
/// Preserves target address, selector, payable `native_value`, typed arguments, and static
/// ABI-encoded calldata so downstream lowering executes the exact HCL-declared calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledContractCall {
    /// Corresponding `IrOp::ContractCall` node ID in `ProgramIr::graph`.
    pub node_id: NodeId,
    /// Action label (`call.<name>`).
    pub label: String,
    /// Target EVM chain.
    pub chain: Chain,
    /// Verified target contract address.
    pub target: Address,
    /// Scoped contract alias in `CompiledProgram::contracts`.
    pub contract_alias: String,
    /// ABI function name (`None` for policy-gated raw calldata).
    pub method_name: Option<String>,
    /// 4-byte Solidity function selector (`None` for raw calldata).
    pub selector: Option<[u8; 4]>,
    /// Payable native ETH value in wei (`U256::ZERO` when non-payable or dynamic).
    pub native_value: U256,
    /// Optional materialized SSA `ValueId` for `value` (committed into `ProgramId`).
    pub native_value_input: Option<ValueId>,
    /// Ordered ABI call arguments with exact Solidity types and constant/SSA values.
    pub args: Vec<CompiledCallArg>,
    /// Complete ABI-encoded calldata (`selector || abi.encode(args)`) when all args are static
    /// compile-time constants (`None` if any argument is dynamic SSA).
    pub encoded_calldata: Option<Vec<u8>>,
}

/// Evaluated top-level HCL `output "<name>" { value = ... }` block (`SPEC-01`, `#448`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledOutput {
    /// Output block label.
    pub name: String,
    /// Optional human-readable description from `description = "..."`.
    pub description: Option<String>,
    /// Semantic IR type of the evaluated expression.
    pub ty: IrType,
    /// Concrete Stage-0 constant value (`None` when the expression is symbolic).
    pub const_value: Option<ConstValue>,
    /// Declaration source span.
    pub span: SourceSpan,
}

/// Complete Stage-1 compilation artifact (`SPEC-01 §8.1`).
#[derive(Clone, Debug)]
pub struct CompiledProgram {
    /// Canonical domain-separated BLAKE3 program identity (`context = "hpm.dev/v1/compiled-program"`).
    pub program_id: ProgramId,
    /// Typed SSA execution IR (`hpm-execution-ir::ProgramIr`).
    pub ir: ProgramIr,
    /// Workspace / portfolio metadata.
    pub workspace: WorkspaceMetadata,
    /// Compiled declared assets keyed by HCL identifier.
    pub assets: BTreeMap<String, AssetDef>,
    /// Compiled contracts keyed by HCL alias.
    pub contracts: BTreeMap<String, CompiledContract>,
    /// Compiled declarative protocol blocks keyed by protocol slug.
    pub protocols: BTreeMap<String, CompiledProtocol>,
    /// Compiled positions in declaration order.
    pub positions: Vec<CompiledPosition>,
    /// Compiled risk mandates keyed by HCL label.
    pub mandates: BTreeMap<String, RiskMandate>,
    /// Compiled onchain `call` descriptors preserving target, payable value, args, and calldata.
    pub contract_calls: Vec<CompiledContractCall>,
    /// Evaluated top-level `output "<name>"` blocks keyed by label.
    pub outputs: BTreeMap<String, CompiledOutput>,
    /// Non-blocking warnings/notes (empty or warnings only when compilation succeeds).
    pub diagnostics: DiagnosticEnvelope,
}

impl CompiledProgram {
    /// Looks up the [`CompiledContractCall`] metadata bound to SSA `node_id` in `O(log C)`.
    #[must_use]
    pub fn contract_call_for_node(&self, node_id: NodeId) -> Option<&CompiledContractCall> {
        let idx = self
            .contract_calls
            .binary_search_by_key(&node_id, |c| c.node_id)
            .ok()?;
        self.contract_calls.get(idx)
    }

    /// Computes the checked sum of constant payable `native_value` across all compiled `call` nodes.
    #[must_use]
    pub fn total_contract_call_native_value(&self) -> Option<U256> {
        let mut total = U256::ZERO;
        for call in &self.contract_calls {
            total = total.checked_add(call.native_value)?;
        }
        Some(total)
    }
}

/// Result of compiling an HCL source file: always returns accumulated canonical diagnostics, plus
/// `Some(CompiledProgram)` iff zero `Severity::Error` diagnostics occurred.
#[derive(Clone, Debug)]
pub struct CompileOutcome {
    /// Compiled program when zero error diagnostics were emitted.
    pub program: Option<CompiledProgram>,
    /// Complete canonically sorted diagnostics (errors, warnings, and notes).
    pub diagnostics: DiagnosticEnvelope,
}

impl CompileOutcome {
    /// Converts into `Result<CompiledProgram, DiagnosticEnvelope>`.
    ///
    /// # Errors
    ///
    /// Returns the canonically sorted [`DiagnosticEnvelope`] if any error occurred.
    pub fn into_result(self) -> Result<CompiledProgram, DiagnosticEnvelope> {
        match self.program {
            Some(p) => Ok(p),
            None => Err(self.diagnostics),
        }
    }
}

/// Compiles `source` and returns the schema 1.x outcome.
///
/// The file's `workspace.schema_version` selects the compiler (design §2.3). A schema 2.0.0
/// strategy yields its diagnostics and never a program here; [`crate::compile_any`] returns both
/// kinds.
#[must_use]
pub fn compile_source(
    source: &SourceFile,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcome {
    let parsed = parse_source(source);
    match SchemaGeneration::of(&parsed.arena) {
        SchemaGeneration::V1 => compile_parsed(parsed, registry, options),
        SchemaGeneration::V2 { version_span } => {
            compile_v2(parsed, version_span, registry, options).into_v1_outcome()
        }
    }
}

/// Runs the full 6-pass Stage-1 HCL compiler over a parsed schema 1.x file.
pub(crate) fn compile_parsed(
    parsed: ParseOutput,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
) -> CompileOutcome {
    compile_parsed_returning_arena(parsed, registry, options, None).0
}

/// Runs the full 6-pass Stage-1 HCL compiler over a parsed schema 1.x file and moves the root
/// [`AstArena`] back to the caller with zero cloning.
pub(crate) fn compile_parsed_returning_arena(
    parsed: ParseOutput,
    registry: Option<&ContractRegistry>,
    options: &CompileOptions,
    module_cache: Option<&CompiledModuleCache>,
) -> (CompileOutcome, AstArena) {
    // Pass 1 & 2 (span-preserving parse with multi-block recovery) produced `parsed`.
    let mut diagnostics = parsed.diagnostics;

    // Report any stray top-level attributes cleanly as schema errors (`E1001`).
    report_stray_top_level_attrs(&parsed.arena, &mut diagnostics);

    // Pre-pass: gather assets from root so `use`/`module` parameter expressions can reference `asset.*`.
    let block_hint = parsed.arena.block_count();
    let mut state = CompilerState::new(registry, options, block_hint);
    state.collect_assets_in_arena(&parsed.arena, &mut diagnostics);

    // Pass 3a.1: Recursive content-addressed module loading (with diamond dedup + exported templates).
    let loaded = load_modules_pass(
        parsed.arena,
        &options.modules,
        options.shared_virtual_modules.as_deref(),
        module_cache,
        options.contracts_dir.as_deref(),
        options.module_resolution,
        &state.env,
        &mut diagnostics,
    );
    let module_singleton_count = loaded.module_singleton_blocks.len();

    // Index assets declared in imported modules BEFORE expanding `use` blocks so `use` params can
    // reference module-exported assets cleanly.
    state.collect_scheduled_assets(
        &loaded.arenas,
        &loaded.module_singleton_blocks,
        &mut diagnostics,
    );

    // Pass 3a.2: Parameterized template `use` expansion across modules and root.
    let expansion = expand_uses_pass(loaded, &state.env, &mut diagnostics);
    state.template_digests = expansion.module_digests;
    let expanded_block_hint = expansion.blocks.len();
    state.positions_ordered.reserve(expanded_block_hint / 4);
    state.contract_calls.reserve(expanded_block_hint / 4);

    // Collect any additional assets introduced by `use` template expansions (skipping the module
    // singleton prefix already collected above).
    state.collect_scheduled_assets(
        &expansion.arenas,
        expansion
            .blocks
            .get(module_singleton_count..)
            .unwrap_or(&[]),
        &mut diagnostics,
    );

    // Pass 3b: Declarative `protocol` blocks, Workspace/Portfolio, Risk Mandates, Inputs, and Locals.
    state.compile_protocols(&expansion.arenas, &expansion.blocks, &mut diagnostics);
    state.compile_workspace_and_mandates(&expansion.arenas, &expansion.blocks, &mut diagnostics);
    state.compile_inputs(&expansion.arenas, &expansion.blocks, &mut diagnostics);
    state.compile_locals(&expansion.arenas, &expansion.blocks, &mut diagnostics);

    // Pass 4: Contracts (Modes A/B/C + 6-kind ProxyVerificationMode + SELFDESTRUCT/EIP-7702 checks).
    state.compile_contracts(&expansion.arenas, &expansion.blocks, &mut diagnostics);

    // Pass 5a: Nested position forest validation (cycle check + FC-04 ERC-721/ERC-20 standard check).
    state.compile_positions(&expansion.arenas, &expansion.blocks, &mut diagnostics);

    // Pass 5b: Stage-2 `read` blocks + Stage-3 action blocks + `output` blocks -> SSA IR.
    state.compile_reads_actions_and_outputs(&expansion.arenas, &expansion.blocks, &mut diagnostics);

    let root_arena = expansion
        .arenas
        .into_iter()
        .next()
        .map_or_else(AstArena::new, ModuleArena::into_owned_or_default);

    // Pass 6: Verify DAG acyclicity (`topo_order`) & compute deterministic BLAKE3 `ProgramId`.
    if let Err(err) = state.graph.topo_order() {
        diagnostics.push(Diagnostic::new(
            DiagCode::E2003,
            format!("compiled SSA action graph contains a cycle: {err}"),
        ));
    }

    diagnostics.sort_canonical();

    if diagnostics.has_errors() {
        return (
            CompileOutcome {
                program: None,
                diagnostics,
            },
            root_arena,
        );
    }

    let mandate_hash = state.compute_combined_mandate_hash();
    let mut ir = ProgramIr::new(state.graph, mandate_hash);
    for (alias, contract) in &state.contracts {
        ir.contract_digests
            .insert(alias.clone(), contract.commitment_digest);
    }
    ir.template_digests = state.template_digests;
    let program_id = ir.compute_program_id();

    let compiled = CompiledProgram {
        program_id,
        ir,
        workspace: state.workspace,
        assets: state.env.assets,
        contracts: state.contracts,
        protocols: state.protocols,
        positions: state.positions_ordered,
        mandates: state.mandates,
        contract_calls: state.contract_calls,
        outputs: state.outputs,
        diagnostics: diagnostics.clone(),
    };

    (
        CompileOutcome {
            program: Some(compiled),
            diagnostics,
        },
        root_arena,
    )
}

type SavedBlockScope = (
    Option<Arc<BTreeMap<String, TypedValue>>>,
    Option<Arc<str>>,
    Option<Arc<str>>,
);

struct CompilerState<'a> {
    registry: Option<&'a ContractRegistry>,
    options: &'a CompileOptions,
    workspace: WorkspaceMetadata,
    env: EvalEnv,
    locals: BTreeMap<String, Arc<TypedValue>>,
    action_output_index: ActionOutputIndex,
    map_index_cache: ConstMapIndexCache,
    active_overlay: Option<Arc<BTreeMap<String, TypedValue>>>,
    active_prefix: Option<Arc<str>>,
    active_module_ns: Option<Arc<str>>,
    contracts: BTreeMap<String, CompiledContract>,
    protocols: BTreeMap<String, CompiledProtocol>,
    mandates: BTreeMap<String, RiskMandate>,
    mandate_custom_protocols: BTreeMap<String, BTreeSet<String>>,
    mandate_spans: BTreeMap<String, SourceSpan>,
    positions_by_name: BTreeMap<String, usize>,
    positions_ordered: Vec<CompiledPosition>,
    action_names_seen: BTreeMap<String, SourceSpan>,
    graph: ActionGraph,
    template_digests: BTreeMap<String, B256>,
    outputs: BTreeMap<String, CompiledOutput>,
    batch_ids: BTreeMap<Chain, BTreeMap<String, BatchId>>,
    next_batch_id: u32,
    next_bridge_boundary_id: u32,
    next_receipt_boundary_id: u32,
    node_batch_map: BTreeMap<NodeId, BatchId>,
    boundary_producer_batch: BTreeMap<BoundaryId, BatchId>,
    deferred_read_locals: Vec<DeferredLocal>,
    borrow_cap_const_totals: BTreeMap<(String, AssetId), U256>,
    borrow_cap_sym_totals: BTreeMap<(String, AssetId), ValueId>,
    contract_calls: Vec<CompiledContractCall>,
}

#[derive(Clone, Copy)]
struct PositionView {
    position_index: usize,
    chain: Chain,
    owner: Address,
    protocol: Option<ProtocolId>,
    base_currency: AssetId,
    receipt_standard: ReceiptStandard,
    receipt_asset: AssetId,
    pool_address: Option<Address>,
    pool_id: Option<B256>,
    custody_root: B256,
}

impl CompiledPosition {
    const fn action_view(&self, position_index: usize) -> PositionView {
        PositionView {
            position_index,
            chain: self.chain,
            owner: self.owner,
            protocol: self.protocol,
            base_currency: self.base_currency,
            receipt_standard: self.receipt_standard,
            receipt_asset: self.receipt_asset,
            pool_address: self.pool_address,
            pool_id: self.pool_id,
            custody_root: self.custody_root,
        }
    }
}

struct DeferredLocal {
    name: String,
    arena_idx: usize,
    expr_id: ExprId,
    param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
}

impl<'a> CompilerState<'a> {
    fn new(
        registry: Option<&'a ContractRegistry>,
        options: &'a CompileOptions,
        block_hint: usize,
    ) -> Self {
        let initial_cap = (block_hint / 4).min(256);
        Self {
            registry,
            options,
            workspace: WorkspaceMetadata::default(),
            env: EvalEnv::default(),
            locals: BTreeMap::new(),
            action_output_index: BTreeMap::new(),
            map_index_cache: ConstMapIndexCache::new(),
            active_overlay: None,
            active_prefix: None,
            active_module_ns: None,
            contracts: BTreeMap::new(),
            protocols: BTreeMap::new(),
            mandates: BTreeMap::new(),
            mandate_custom_protocols: BTreeMap::new(),
            mandate_spans: BTreeMap::new(),
            positions_by_name: BTreeMap::new(),
            positions_ordered: Vec::with_capacity(initial_cap),
            action_names_seen: BTreeMap::new(),
            graph: ActionGraph::new(),
            template_digests: BTreeMap::new(),
            outputs: BTreeMap::new(),
            batch_ids: BTreeMap::new(),
            next_batch_id: 1,
            next_bridge_boundary_id: 1,
            next_receipt_boundary_id: 0x8000_0001,
            node_batch_map: BTreeMap::new(),
            boundary_producer_batch: BTreeMap::new(),
            deferred_read_locals: Vec::new(),
            borrow_cap_const_totals: BTreeMap::new(),
            borrow_cap_sym_totals: BTreeMap::new(),
            contract_calls: Vec::with_capacity(initial_cap),
        }
    }

    fn default_chain(&self) -> Chain {
        self.workspace
            .base_currency
            .map_or(Chain::EthereumMainnet, |a| a.chain)
    }

    fn eval_scope(&self) -> EvalScope<'_> {
        EvalScope::with_context(
            &self.env,
            &self.action_output_index,
            self.active_overlay.as_deref(),
            self.active_prefix.as_deref(),
            self.active_module_ns.as_deref(),
        )
        .with_compiler_locals(&self.locals)
        .with_map_cache(&self.map_index_cache)
        .with_workspace_owner(self.workspace.default_owner)
    }

    fn eval_ssa(
        &mut self,
        arena: &AstArena,
        expr_id: ExprId,
        default_chain: Chain,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<TypedValue> {
        let scope = EvalScope::with_context(
            &self.env,
            &self.action_output_index,
            self.active_overlay.as_deref(),
            self.active_prefix.as_deref(),
            self.active_module_ns.as_deref(),
        )
        .with_compiler_locals(&self.locals)
        .with_map_cache(&self.map_index_cache)
        .with_workspace_owner(self.workspace.default_owner);
        let mut sink = SsaEvalSink {
            graph: &mut self.graph,
            default_chain,
        };
        eval_expr_ssa_in_scope(arena, expr_id, scope, &mut sink, diagnostics)
    }

    fn insert_input(&mut self, name: String, val: TypedValue) {
        if self.env.inputs.insert(name, val).is_some() {
            self.map_index_cache.clear();
        }
    }

    fn insert_local(&mut self, name: String, val: Arc<TypedValue>) {
        if self.locals.insert(name, val).is_some() {
            self.map_index_cache.clear();
        }
    }

    fn swap_overlay(
        &mut self,
        next: Option<&Arc<BTreeMap<String, TypedValue>>>,
    ) -> Option<Arc<BTreeMap<String, TypedValue>>> {
        core::mem::replace(&mut self.active_overlay, next.map(Arc::clone))
    }

    fn swap_block_scope(&mut self, sb: &ScheduledBlock) -> SavedBlockScope {
        let prev_overlay = core::mem::replace(
            &mut self.active_overlay,
            sb.param_bindings.as_ref().map(Arc::clone),
        );
        let prev_prefix = core::mem::replace(
            &mut self.active_prefix,
            sb.instance_prefix.as_ref().map(Arc::clone),
        );
        let prev_mod_ns = core::mem::replace(
            &mut self.active_module_ns,
            sb.module_namespace.as_ref().map(Arc::clone),
        );
        (prev_overlay, prev_prefix, prev_mod_ns)
    }

    fn restore_block_scope(&mut self, saved: SavedBlockScope) {
        self.active_overlay = saved.0;
        self.active_prefix = saved.1;
        self.active_module_ns = saved.2;
    }

    fn resolve_contract_scoped(&self, raw_alias: &str) -> Option<&CompiledContract> {
        if let Some(p) = self.active_prefix.as_deref() {
            let key = ScopedKey::join_underscore(p, raw_alias);
            if let Some(c) = self.contracts.get(key.as_str()) {
                return Some(c);
            }
        }
        if let Some(ns) = self.active_module_ns.as_deref() {
            let key = ScopedKey::join_underscore(ns, raw_alias);
            if let Some(c) = self.contracts.get(key.as_str()) {
                return Some(c);
            }
        }
        self.contracts.get(raw_alias)
    }

    fn resolve_position_view_scoped(&self, raw_name: &str) -> Option<PositionView> {
        if let Some(p) = self.active_prefix.as_deref() {
            let key = ScopedKey::join_underscore(p, raw_name);
            if let Some(&idx) = self.positions_by_name.get(key.as_str()) {
                return self
                    .positions_ordered
                    .get(idx)
                    .map(|pos| pos.action_view(idx));
            }
        }
        if let Some(ns) = self.active_module_ns.as_deref() {
            let key = ScopedKey::join_underscore(ns, raw_name);
            if let Some(&idx) = self.positions_by_name.get(key.as_str()) {
                return self
                    .positions_ordered
                    .get(idx)
                    .map(|pos| pos.action_view(idx));
            }
        }
        self.positions_by_name.get(raw_name).and_then(|&idx| {
            self.positions_ordered
                .get(idx)
                .map(|pos| pos.action_view(idx))
        })
    }

    fn position_protocol_slug(&self, pos: PositionView) -> Option<&str> {
        self.positions_ordered
            .get(pos.position_index)
            .and_then(|p| p.protocol_slug.as_deref())
    }

    fn resolve_contract_scoped_with_alias(
        &self,
        raw_alias: &str,
    ) -> Option<(String, &CompiledContract)> {
        if let Some(p) = self.active_prefix.as_deref() {
            let key = ScopedKey::join_underscore(p, raw_alias);
            if let Some((k, c)) = self.contracts.get_key_value(key.as_str()) {
                return Some((String::from(k.as_str()), c));
            }
        }
        if let Some(ns) = self.active_module_ns.as_deref() {
            let key = ScopedKey::join_underscore(ns, raw_alias);
            if let Some((k, c)) = self.contracts.get_key_value(key.as_str()) {
                return Some((String::from(k.as_str()), c));
            }
        }
        self.contracts
            .get(raw_alias)
            .map(|c| (String::from(raw_alias), c))
    }

    fn resolve_action_protocol(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        pos_opt: Option<PositionView>,
        chain: Chain,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ResolvedActionProtocol> {
        let pos_builtin = pos_opt.and_then(|p| p.protocol);
        let pos_slug: Option<&str> = pos_opt.and_then(|p| self.position_protocol_slug(p));

        if let Some(pos) = pos_opt
            && let Some((raw_chain, chain_span)) =
                attr_string(arena, block, "chain", self.eval_scope(), diagnostics)
        {
            let explicit_chain = parse_chain_slug(&raw_chain, chain_span, diagnostics)?;
            if explicit_chain != pos.chain {
                let pos_id = self
                    .positions_ordered
                    .get(pos.position_index)
                    .map_or("<position>", |p| p.id.as_str());
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "{} \"{}\" specifies `chain = \"{explicit_chain}\"`, which conflicts with position `{pos_id}` on chain `{}`",
                            ctx.verb, ctx.name, pos.chain
                        ),
                    )
                    .with_span(chain_span),
                );
                return None;
            }
        }

        let (builtin, slug) = if let Some((raw_slug, slug_span)) =
            attr_string(arena, block, "protocol", self.eval_scope(), diagnostics)
        {
            let explicit_builtin = if let Some(declared) = self.protocols.get(raw_slug.as_str()) {
                declared.builtin_id
            } else {
                Some(parse_protocol_slug(&raw_slug, slug_span, diagnostics)?)
            };

            if let Some(pos) = pos_opt
                && (pos_builtin.is_some() || pos_slug.is_some())
            {
                let protocols_match = match (pos_builtin, explicit_builtin) {
                    (Some(pb), Some(eb)) => {
                        pb == eb
                            && match (
                                pos_slug.and_then(|s| self.protocols.get(s)),
                                self.protocols.get(raw_slug.as_str()),
                            ) {
                                (Some(pd), Some(ed)) => pd.slug == ed.slug,
                                _ => true,
                            }
                    }
                    (None, None) => pos_slug == Some(raw_slug.as_str()),
                    _ => false,
                };
                if !protocols_match {
                    self.emit_action_protocol_conflict(
                        pos,
                        pos_builtin,
                        pos_slug,
                        &raw_slug,
                        slug_span,
                        ctx,
                        diagnostics,
                    );
                    return None;
                }
            }

            let canonical_slug = pos_slug
                .filter(|ps| self.protocols.contains_key(*ps))
                .map_or(raw_slug, String::from);
            (explicit_builtin, Some(canonical_slug))
        } else {
            let resolved_slug = pos_slug
                .map(String::from)
                .or_else(|| pos_builtin.map(|p| format!("{p}")));
            (pos_builtin, resolved_slug)
        };

        let descriptor = slug.as_deref().and_then(|s| self.protocols.get(s));
        if let Some(desc) = descriptor
            && !desc.chains.is_empty()
            && !desc.chains.contains(&chain)
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E5002,
                    format!(
                        "{} \"{}\" targets chain `{chain}`, which is not supported by declared protocol `{}`",
                        ctx.verb, ctx.name, desc.slug
                    ),
                )
                .with_span(block.ident_span),
            );
            return None;
        }

        let requires_fungible_input = descriptor.map_or_else(
            || builtin.is_some_and(protocol_requires_fungible_input),
            |desc| desc.requires_fungible_input,
        );

        Some(ResolvedActionProtocol {
            builtin,
            slug,
            requires_fungible_input,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "diagnostic emitter formatting action-vs-position protocol conflict with dual spans"
    )]
    fn emit_action_protocol_conflict(
        &self,
        pos: PositionView,
        pos_builtin: Option<ProtocolId>,
        pos_slug: Option<&str>,
        explicit_slug: &str,
        slug_span: SourceSpan,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let pos_meta = self.positions_ordered.get(pos.position_index);
        let pos_id = pos_meta.map_or("<position>", |p| p.id.as_str());
        let pos_proto_display = pos_slug
            .map(String::from)
            .or_else(|| pos_builtin.map(|p| format!("{p}")))
            .unwrap_or_else(|| String::from("<unknown>"));
        let mut diag = Diagnostic::new(
            DiagCode::E3004,
            format!(
                "{} \"{}\" specifies `protocol = \"{explicit_slug}\"`, which conflicts with position `{pos_id}` protocol `{pos_proto_display}`",
                ctx.verb, ctx.name
            ),
        )
        .with_span(slug_span)
        .with_label(DiagnosticLabel {
            span: slug_span,
            message: format!(
                "explicit action protocol `{explicit_slug}` conflicts with position `{pos_id}` (`{pos_proto_display}`)"
            ),
            is_primary: true,
        });
        if let Some(pm) = pos_meta {
            diag = diag.with_label(DiagnosticLabel {
                span: pm.span,
                message: format!(
                    "position `{pos_id}` declared with protocol `{pos_proto_display}` here"
                ),
                is_primary: false,
            });
        }
        diagnostics.push(diag);
    }

    fn collect_scheduled_assets(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        for sb in blocks {
            if let Some(arena) = arenas.get(sb.arena_idx)
                && let Some(block) = arena.get_block(sb.block_id)
                && block.kind == BlockKind::Asset
                && (sb.arena_idx != 0 || sb.instance_prefix.is_some())
            {
                let prev = self.swap_block_scope(sb);
                self.compile_asset_block(arena, block, sb.instance_prefix.as_deref(), diagnostics);
                self.restore_block_scope(prev);
            }
        }
    }

    fn resolve_position_protocol(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        scope: EvalScope<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> (Option<ProtocolId>, Option<String>, Option<ProtocolId>) {
        let (protocol, protocol_slug) =
            if let Some((s, sp)) = attr_string(arena, block, "protocol", scope, diagnostics) {
                if let Some(declared) = self.protocols.get(&s) {
                    (declared.builtin_id, Some(s))
                } else if let Some(id) = parse_protocol_slug(&s, sp, diagnostics) {
                    (Some(id), Some(s))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
        let underlying_protocol = attr_string(arena, block, "underlying_proto", scope, diagnostics)
            .and_then(|(s, sp)| {
                self.protocols.get(&s).map_or_else(
                    || parse_protocol_slug(&s, sp, diagnostics),
                    |declared| declared.builtin_id,
                )
            });
        (protocol, protocol_slug, underlying_protocol)
    }

    fn compile_protocols(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            if block.kind != BlockKind::Protocol {
                continue;
            }
            let prev = self.swap_block_scope(sb);
            self.compile_single_protocol(arena, block, diagnostics);
            self.restore_block_scope(prev);
        }
    }

    fn compile_single_protocol(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((slug, label_span)) = require_single_label(arena, block, "protocol", diagnostics)
        else {
            return;
        };
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "protocol",
                name: slug,
            },
            allowed_attrs_for_block(BlockKind::Protocol),
            diagnostics,
        );
        if let Some(prev) = self.protocols.get(slug) {
            diagnostics.push(duplicate_decl_diag("protocol", slug, label_span, prev.span));
            return;
        }

        let scope = self.eval_scope();
        let archetype = if let Some((raw_arch, sp)) =
            attr_string(arena, block, "archetype", scope, diagnostics)
        {
            parse_protocol_archetype(&raw_arch, sp, diagnostics)
        } else {
            diagnostics.push(missing_attr_diag(
                "archetype",
                &format!("protocol \"{slug}\""),
                block.ident_span,
            ));
            None
        };

        let chains = parse_protocol_chains(arena, block, scope, diagnostics);
        let builtin_id = ProtocolId::from_tag(match slug {
            "lido_wsteth" => "lido",
            "pendle_v2" | "pendle" => "pendle_v4",
            other => other,
        })
        .ok();

        let receipt_standard = if let Some((raw_std, sp)) =
            attr_string(arena, block, "receipt_standard", scope, diagnostics)
        {
            parse_receipt_standard(&raw_std, sp, diagnostics)
                .unwrap_or(ReceiptStandard::Erc20Fungible)
        } else if let Some(id) = builtin_id {
            default_receipt_standard_for_protocol(id)
        } else {
            ReceiptStandard::Erc20Fungible
        };

        let yield_kinds = parse_protocol_yield_kinds(arena, block, scope, diagnostics);
        let depends_on = parse_string_list_attr(arena, block, "depends_on", scope, diagnostics);
        let requires_fungible_input =
            attr_bool(arena, block, "requires_fungible_input", scope, diagnostics)
                .unwrap_or_else(|| builtin_id.is_some_and(protocol_requires_fungible_input));
        let display_name =
            attr_string(arena, block, "display_name", scope, diagnostics).map(|(s, _)| s);
        let version = attr_string(arena, block, "version", scope, diagnostics).map(|(s, _)| s);
        let discovery = parse_protocol_discovery(arena, block, scope, diagnostics);

        let Some(archetype) = archetype else {
            return;
        };

        self.protocols.insert(
            String::from(slug),
            CompiledProtocol {
                slug: String::from(slug),
                builtin_id,
                display_name,
                version,
                archetype,
                chains,
                receipt_standard,
                yield_kinds,
                depends_on,
                requires_fungible_input,
                discovery,
                span: block.span,
            },
        );
    }

    fn alloc_batch_id(&mut self, chain: Chain, batch_name: &str) -> BatchId {
        if let Some(chain_batches) = self.batch_ids.get(&chain)
            && let Some(&id) = chain_batches.get(batch_name)
        {
            return id;
        }
        let id = BatchId(self.next_batch_id);
        self.next_batch_id = self.next_batch_id.saturating_add(1);
        self.batch_ids
            .entry(chain)
            .or_default()
            .insert(batch_name.to_owned(), id);
        id
    }

    /// Allocates a canonical async bridge `BoundaryId` (`1, 2, ...`) strictly for real
    /// cross-chain `IrOp::Bridge` nodes so compiler and Pass 5 share 1:1 producer/consumer IDs.
    fn alloc_bridge_boundary_id(&mut self, producer_batch: BatchId) -> BoundaryId {
        let id = BoundaryId(self.next_bridge_boundary_id);
        self.next_bridge_boundary_id = self.next_bridge_boundary_id.saturating_add(1);
        self.boundary_producer_batch.insert(id, producer_batch);
        id
    }

    /// Allocates a non-bridge same-chain receipt-log barrier ID (disjoint namespace from bridge
    /// `BoundaryId`s) for `AfterReceipt` event outputs so same-tx swaps/deposits never shift
    /// bridge boundary numbering.
    fn alloc_receipt_boundary_id(&mut self, producer_batch: BatchId) -> BoundaryId {
        let id = BoundaryId(self.next_receipt_boundary_id);
        self.next_receipt_boundary_id = self.next_receipt_boundary_id.saturating_add(1);
        self.boundary_producer_batch.insert(id, producer_batch);
        id
    }

    fn default_metamorphic_policy(&self) -> MetamorphicPolicy {
        if self
            .mandates
            .values()
            .any(|m| m.metamorphic == MetamorphicPolicy::AllowExplicitlyWaived)
        {
            MetamorphicPolicy::AllowExplicitlyWaived
        } else {
            MetamorphicPolicy::RejectSelfDestruct
        }
    }

    fn compute_combined_mandate_hash(&self) -> B256 {
        let mut w = CanonicalWriter::new("hpm.dev/v1/program-mandates");
        w.write_u32(u32::try_from(self.mandates.len()).unwrap_or(u32::MAX));
        for (name, mandate) in &self.mandates {
            w.write_str(name).write_b256(mandate.canonical_hash());
        }
        if !self.mandate_custom_protocols.is_empty() {
            w.write_u32(u32::try_from(self.mandate_custom_protocols.len()).unwrap_or(u32::MAX));
            for (name, custom) in &self.mandate_custom_protocols {
                w.write_str(name)
                    .write_u32(u32::try_from(custom.len()).unwrap_or(u32::MAX));
                for slug in custom {
                    w.write_str(slug);
                }
            }
        }
        w.finalize()
    }

    fn collect_assets_in_arena(&mut self, arena: &AstArena, diagnostics: &mut DiagnosticEnvelope) {
        for &bid in &arena.top_blocks {
            if let Some(block) = arena.get_block(bid)
                && block.kind == BlockKind::Asset
            {
                self.compile_asset_block(arena, block, None, diagnostics);
            }
        }
    }

    fn compile_asset_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        prefix: Option<&str>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((raw_name, label_span)) = require_single_label(arena, block, "asset", diagnostics)
        else {
            return;
        };
        let name = prefix_name(prefix, raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "asset",
                name: &name,
            },
            allowed_attrs_for_block(BlockKind::Asset),
            diagnostics,
        );
        if let Some(prev) = self.env.assets.get(&name) {
            diagnostics.push(duplicate_decl_diag("asset", &name, label_span, prev.span));
            return;
        }

        let scope = self.eval_scope();
        let chain = attr_string(arena, block, "chain", scope, diagnostics)
            .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics));
        let decimals = parse_asset_decimals(arena, block, &name, scope, diagnostics);
        let asset_mode = if arena
            .find_attr(block, "native")
            .and_then(|a| eval_expr_in_scope(arena, a.value, scope, diagnostics))
            .is_some_and(|v| matches!(v.as_const(), Some(ConstValue::Bool(true))))
        {
            AssetDeclMode::Native
        } else {
            AssetDeclMode::Token
        };
        let addr_opt = parse_asset_address(arena, block, scope, diagnostics);

        if !validate_asset_required_attrs(arena, block, &name, asset_mode, diagnostics) {
            return;
        }

        let (Some(chain), Some(decimals)) = (chain, decimals) else {
            return;
        };
        let asset_id = match asset_mode {
            AssetDeclMode::Native => AssetId::native(chain),
            AssetDeclMode::Token => {
                let Some(addr) = addr_opt else {
                    return;
                };
                AssetId::erc20(chain, addr)
            }
        };

        let symbol = attr_string(arena, block, "symbol", scope, diagnostics).map(|(s, _)| s);
        let receipt_standard = if let Some((std_str, std_sp)) =
            attr_string(arena, block, "receipt_standard", scope, diagnostics)
        {
            parse_receipt_standard(&std_str, std_sp, diagnostics)
                .unwrap_or(ReceiptStandard::Erc20Fungible)
        } else if asset_mode == AssetDeclMode::Native {
            ReceiptStandard::Native
        } else {
            ReceiptStandard::Erc20Fungible
        };

        self.env.assets.insert(
            name.clone(),
            AssetDef {
                name,
                asset_id,
                decimals,
                symbol,
                receipt_standard,
                span: block.span,
            },
        );
    }

    fn compile_workspace_and_mandates(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let mut workspace_state = WorkspacePresence::Unseen;
        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            match block.kind {
                BlockKind::Workspace | BlockKind::Portfolio => {
                    let prev = self.swap_block_scope(sb);
                    self.compile_workspace_block(arena, block, &mut workspace_state, diagnostics);
                    self.restore_block_scope(prev);
                }
                BlockKind::RiskMandate => {
                    let prev = self.swap_block_scope(sb);
                    self.compile_risk_mandate_block(arena, block, diagnostics);
                    self.restore_block_scope(prev);
                    crate::v2::refuse_in_v1(arena, block, diagnostics);
                }
                BlockKind::Unknown(sym) => {
                    let bad_kw = arena.resolve(sym).unwrap_or("<unknown>");
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E1001,
                            format!("unknown top-level block `{bad_kw}`"),
                        )
                        .with_span(block.ident_span)
                        .with_label(DiagnosticLabel {
                            span: block.ident_span,
                            message: format!("`{bad_kw}` is not a valid HPM block keyword"),
                            is_primary: true,
                        }),
                    );
                }
                _ => crate::v2::refuse_in_v1(arena, block, diagnostics),
            }
        }
        for arena in arenas {
            crate::v2::refuse_nested_compounds_in_v1(arena, diagnostics);
        }
    }

    fn compile_workspace_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        workspace_state: &mut WorkspacePresence,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let kw = arena.resolve(block.ident).unwrap_or("workspace");
        let Some((name, label_span)) = require_single_label(arena, block, kw, diagnostics) else {
            return;
        };
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named { kind: kw, name },
            allowed_attrs_for_block(block.kind),
            diagnostics,
        );
        if *workspace_state == WorkspacePresence::Seen {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2001,
                    format!("duplicate `{kw}` / `workspace` block `{name}`"),
                )
                .with_span(label_span),
            );
            return;
        }
        *workspace_state = WorkspacePresence::Seen;
        self.workspace.name = name.to_owned();
        if let Some((ver, span)) = attr_string(
            arena,
            block,
            "schema_version",
            self.eval_scope(),
            diagnostics,
        ) {
            match crate::v2::foreign_schema_version(&ver, span) {
                Some(refusal) => diagnostics.push(refusal),
                None => self.workspace.schema_version = ver,
            }
        }
        if let Some((backend_s, sp)) = attr_string(
            arena,
            block,
            "default_backend",
            self.eval_scope(),
            diagnostics,
        ) && let Some(target) = parse_execution_target(&backend_s, sp, diagnostics)
        {
            self.workspace.default_backend = target;
        }
        if let Some((strat_s, sp)) = attr_string(
            arena,
            block,
            "async_strategy",
            self.eval_scope(),
            diagnostics,
        ) {
            match strat_s.as_str() {
                "parallel_pre_async" => {
                    self.workspace.async_strategy = AsyncExecutionStrategy::ParallelPreAsync;
                }
                "sequential_source_first" => {
                    self.workspace.async_strategy = AsyncExecutionStrategy::SequentialSourceFirst;
                }
                other => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            format!("unknown `async_strategy` `{other}`"),
                        )
                        .with_span(sp),
                    );
                }
            }
        }
        if let Some(bc_attr) = arena.find_attr(block, "base_currency")
            && let Some(val) =
                eval_expr_in_scope(arena, bc_attr.value, self.eval_scope(), diagnostics)
        {
            if let Some(ConstValue::AssetRef { asset_id, .. }) = val.as_const() {
                self.workspace.base_currency = Some(*asset_id);
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        "`base_currency` must evaluate to a declared `asset.<name>` reference",
                    )
                    .with_span(val.span),
                );
            }
        }
        if let Some(addr) =
            parse_optional_address_attr(arena, block, "owner", self.eval_scope(), diagnostics)
        {
            self.workspace.default_owner = Some(addr);
        }
    }

    fn compile_risk_mandate_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((name, label_span)) =
            require_single_label(arena, block, "risk_mandate", diagnostics)
        else {
            return;
        };
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "risk_mandate",
                name,
            },
            allowed_attrs_for_block(BlockKind::RiskMandate),
            diagnostics,
        );
        if let Some(&prev) = self.mandate_spans.get(name) {
            diagnostics.push(duplicate_decl_diag("risk_mandate", name, label_span, prev));
            return;
        }

        let scope = self.eval_scope();
        let chains = parse_mandate_chains(arena, block, scope, diagnostics);
        let (protocols, custom_protocols) =
            parse_mandate_protocols(arena, block, scope, &self.protocols, diagnostics);
        let max_slippage_bps = attr_bps(arena, block, "max_slippage_bps", scope, diagnostics)
            .unwrap_or_else(|| Bps::new(50).unwrap_or(Bps::ZERO));
        let max_drain_bps = attr_bps(arena, block, "max_drain_bps", scope, diagnostics)
            .unwrap_or_else(|| Bps::new(100).unwrap_or(Bps::ZERO));
        let mode = parse_mandate_mode(arena, block, scope, diagnostics);
        let raw_calldata =
            if attr_bool(arena, block, "allow_raw_calldata", scope, diagnostics) == Some(true) {
                RawCalldataPolicy::Allowed
            } else {
                RawCalldataPolicy::Disallowed
            };
        let metamorphic =
            if attr_bool(arena, block, "allow_metamorphic", scope, diagnostics) == Some(true) {
                MetamorphicPolicy::AllowExplicitlyWaived
            } else {
                MetamorphicPolicy::RejectSelfDestruct
            };

        let Some(health) = parse_mandate_health(arena, block, name, scope, diagnostics) else {
            return;
        };

        self.mandate_spans.insert(String::from(name), block.span);
        if !custom_protocols.is_empty() {
            self.mandate_custom_protocols
                .insert(String::from(name), custom_protocols);
        }
        self.mandates.insert(
            String::from(name),
            RiskMandate {
                name: String::from(name),
                chains,
                protocols,
                max_slippage_bps,
                max_drain_bps,
                health,
                mode,
                raw_calldata,
                metamorphic,
            },
        );
    }

    fn compile_inputs(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        // Root, module and template assets are all final for this pass.
        let mut decimals = InputDecimals::default();
        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            if !matches!(block.kind, BlockKind::Input | BlockKind::Var) {
                continue;
            }
            let prev = self.swap_block_scope(sb);
            self.compile_single_input(arena, block, sb, &mut decimals, diagnostics);
            self.restore_block_scope(prev);
        }
    }

    fn compile_single_input(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        sb: &ScheduledBlock,
        decimals: &mut InputDecimals,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let kw = arena.resolve(block.ident).unwrap_or("input");
        let Some((raw_name, label_span)) = require_single_label(arena, block, kw, diagnostics)
        else {
            return;
        };
        let name = prefix_name(sb.instance_prefix.as_deref(), raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: kw,
                name: &name,
            },
            allowed_attrs_for_block(block.kind),
            diagnostics,
        );
        if let Some(prev) = self.env.inputs.get(&name) {
            diagnostics.push(duplicate_decl_diag(kw, &name, label_span, prev.span));
            return;
        }

        let Some((type_str, sp)) =
            attr_string(arena, block, "type", self.eval_scope(), diagnostics)
        else {
            diagnostics.push(missing_attr_diag(
                "type",
                &format!("{kw} \"{name}\""),
                block.ident_span,
            ));
            return;
        };
        let Some(declared_ty) =
            parse_input_type_expr(&type_str, sp, self.eval_scope(), diagnostics)
        else {
            return;
        };
        let bytes_mode = if type_str.trim() == "bytes" {
            BytesBindingMode::HexBytes
        } else {
            BytesBindingMode::Utf8String
        };

        if let Some(bound_raw) = self.options.input_bindings.get(&name) {
            if let Some(val) = parse_bound_input_value(
                bound_raw,
                declared_ty,
                bytes_mode,
                label_span,
                |asset| decimals.get(asset, &self.env.assets),
                diagnostics,
            ) {
                self.insert_input(name, val);
            }
            return;
        }

        if let Some(tpl_bound) = sb
            .param_bindings
            .as_deref()
            .and_then(|bindings| bindings.get(raw_name))
        {
            if check_type_compat_val(declared_ty, tpl_bound, label_span, diagnostics) {
                self.insert_input(name, tpl_bound.clone());
            }
            return;
        }

        if let Some(def_attr) = arena.find_attr(block, "default") {
            if let Some(val) =
                eval_expr_in_scope(arena, def_attr.value, self.eval_scope(), diagnostics)
                && check_type_compat_val(declared_ty, &val, label_span, diagnostics)
            {
                self.insert_input(name, val);
            }
            return;
        }

        self.emit_unbound_input_param(kw, name, declared_ty, label_span, block.span, diagnostics);
    }

    fn emit_unbound_input_param(
        &mut self,
        kw: &str,
        name: String,
        declared_ty: IrType,
        label_span: SourceSpan,
        block_span: SourceSpan,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let diag_code = match self.options.mode {
            CompileMode::Check => DiagCode::W2005,
            CompileMode::Plan => DiagCode::E2006,
        };
        diagnostics.push(
            Diagnostic::new(
                diag_code,
                format!("unbound {kw} parameter `{name}` (no default and no CLI binding)"),
            )
            .with_span(label_span)
            .with_label(DiagnosticLabel {
                span: label_span,
                message: "parameter remains symbolic ParamHole until bound".to_owned(),
                is_primary: true,
            })
            .with_help(format!(
                "supply `--var {name}=<value>` or add a `default` attribute"
            )),
        );

        let chain = self
            .workspace
            .base_currency
            .map_or(Chain::EthereumMainnet, |a| a.chain);
        if let Ok(nid) = self.graph.push_node(IrNode {
            id: NodeId(0),
            label: format!("param.{name}"),
            chain,
            op: IrOp::ParamHole { name: name.clone() },
            inputs: SmallVec::new(),
            outputs: SmallVec::new(),
            stage: Stage::Const,
            availability: Availability::Const,
            provenance: AvailabilityProvenance::const_empty(),
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::PURE),
            custody: None,
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            source_span: Some(block_span),
        }) && let Ok(vid) = self.graph.push_value_with_provenance(
            nid,
            declared_ty,
            Stage::Const,
            AvailabilityProvenance::const_empty(),
        ) {
            self.insert_input(
                name.clone(),
                TypedValue {
                    payload: EvalPayload::ParamHole {
                        name,
                        value_id: vid,
                    },
                    ty: declared_ty,
                    abi_type: None,
                    stage: Stage::Const,
                    availability: Availability::Const,
                    provenance: AvailabilityProvenance::const_empty(),
                    effects: EffectSet::from_bits(EffectSet::PURE),
                    span: label_span,
                },
            );
        }
    }

    fn compile_locals(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let pending = collect_pending_locals(arenas, blocks, diagnostics);
        let mut deps_map: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (name, item) in &pending {
            if let Some(arena) = arenas.get(item.arena_idx) {
                let mut refs: Vec<&str> = Vec::new();
                collect_local_refs(arena, item.expr_id, &mut refs);
                refs.sort_unstable();
                refs.dedup();
                deps_map.insert(name.as_str(), refs);
            }
        }

        let mut visit: BTreeMap<&str, LocalVisit> = BTreeMap::new();
        let mut order: Vec<&str> = Vec::with_capacity(pending.len());
        let mut stack: Vec<&str> = Vec::new();

        for name in pending.keys() {
            let name_str = name.as_str();
            if !visit.contains_key(name_str) {
                dfs_locals(
                    name_str,
                    &deps_map,
                    &pending,
                    &mut visit,
                    &mut stack,
                    &mut order,
                    diagnostics,
                );
            }
        }

        let default_chain = self.default_chain();
        let mut deferred_names: BTreeSet<&str> = BTreeSet::new();
        for name in order {
            let Some(item) = pending.get(name) else {
                continue;
            };
            let Some(arena) = arenas.get(item.arena_idx) else {
                continue;
            };
            let depends_on_deferred = deps_map
                .get(name)
                .is_some_and(|ds| ds.iter().any(|d| deferred_names.contains(d)));
            if expr_references_read(arena, item.expr_id) || depends_on_deferred {
                deferred_names.insert(name);
                self.deferred_read_locals.push(DeferredLocal {
                    name: name.to_owned(),
                    arena_idx: item.arena_idx,
                    expr_id: item.expr_id,
                    param_bindings: item.param_bindings.as_ref().map(Arc::clone),
                });
                continue;
            }
            let prev_overlay = self.swap_overlay(item.param_bindings.as_ref());
            if let Some(val) = self.eval_scope().collection_alias(arena, item.expr_id) {
                self.insert_local(name.to_owned(), val);
            } else if let Some(val) = self.eval_ssa(arena, item.expr_id, default_chain, diagnostics)
            {
                self.insert_local(name.to_owned(), Arc::new(val));
            }
            self.active_overlay = prev_overlay;
        }
    }

    fn flush_deferred_read_locals(
        &mut self,
        arenas: &[ModuleArena],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        if self.deferred_read_locals.is_empty() {
            return;
        }
        let deferred = core::mem::take(&mut self.deferred_read_locals);
        let default_chain = self.default_chain();
        for item in deferred {
            let Some(arena) = arenas.get(item.arena_idx) else {
                continue;
            };
            let prev_overlay = core::mem::replace(&mut self.active_overlay, item.param_bindings);
            if let Some(val) = self.eval_ssa(arena, item.expr_id, default_chain, diagnostics) {
                self.insert_local(item.name, Arc::new(val));
            }
            self.active_overlay = prev_overlay;
        }
    }

    fn compile_contracts(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let ctx = ContractResolveCtx {
            registry: self.registry,
            contracts_dir: self.options.contracts_dir.as_deref(),
            metamorphic_policy: self.default_metamorphic_policy(),
        };

        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            if block.kind != BlockKind::Contract {
                continue;
            }
            let prev = self.swap_block_scope(sb);
            let compiled =
                compile_contract_block(arena, block, self.eval_scope(), &ctx, diagnostics);
            self.restore_block_scope(prev);

            if let Some(mut c) = compiled {
                c.alias = prefix_name(sb.instance_prefix.as_deref(), &c.alias);
                if let Some(prev) = self.contracts.get(&c.alias) {
                    diagnostics.push(duplicate_decl_diag("contract", &c.alias, c.span, prev.span));
                } else {
                    self.contracts.insert(c.alias.clone(), c);
                }
            }
        }
    }

    fn compile_positions(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let mut raw_positions: Vec<RawPosition> = Vec::with_capacity(blocks.len() / 4);
        let mut seen: BTreeMap<String, SourceSpan> = BTreeMap::new();

        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            if block.kind != BlockKind::Position {
                continue;
            }
            if let Some(raw) = self.parse_position_block(arena, block, sb, &mut seen, diagnostics) {
                raw_positions.push(raw);
            }
        }

        self.validate_position_forest(&raw_positions, diagnostics);
    }

    fn parse_position_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        sb: &ScheduledBlock,
        seen: &mut BTreeMap<String, SourceSpan>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<RawPosition> {
        if arena.find_attr(block, "type").is_some() {
            // A schema 2.0.0 position: `refuse_in_v1` reports it once (`E1203`).
            return None;
        }
        let (raw_name, label_span) = require_single_label(arena, block, "position", diagnostics)?;
        let name = prefix_name(sb.instance_prefix.as_deref(), raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "position",
                name: &name,
            },
            allowed_attrs_for_block(BlockKind::Position),
            diagnostics,
        );
        if let Some(&prev) = seen.get(&name) {
            diagnostics.push(duplicate_decl_diag("position", &name, label_span, prev));
            return None;
        }

        let prev = self.swap_block_scope(sb);
        let parsed = self.extract_position_fields(arena, block, &name, sb, diagnostics);
        self.restore_block_scope(prev);

        let raw = parsed?;
        validate_position_chain_alignment(&raw, diagnostics);
        seen.insert(raw.name.clone(), label_span);
        self.env.positions.insert(
            raw.name.clone(),
            (raw.receipt_asset, raw.receipt_standard, block.span),
        );
        Some(raw)
    }

    fn extract_position_fields(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        name: &str,
        sb: &ScheduledBlock,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<RawPosition> {
        let scope = self.eval_scope();
        let chain = attr_string(arena, block, "chain", scope, diagnostics)
            .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics));
        if arena.find_attr(block, "chain").is_none() {
            diagnostics.push(missing_attr_diag(
                "chain",
                &format!("position \"{name}\""),
                block.ident_span,
            ));
        }

        let owner = resolve_owner_attr(
            arena,
            block,
            scope,
            self.workspace.default_owner,
            diagnostics,
        );
        let (protocol, protocol_slug, underlying_protocol) =
            self.resolve_position_protocol(arena, block, scope, diagnostics);

        let base_currency = resolve_asset_attr(arena, block, "base_currency", scope, diagnostics)
            .map(|(a, _)| a)
            .or(self.workspace.base_currency);
        if base_currency.is_none() {
            diagnostics.push(missing_attr_diag(
                "base_currency",
                &format!("position \"{name}\""),
                block.ident_span,
            ));
        }

        let receipt_asset_res =
            resolve_asset_attr(arena, block, "receipt_asset", scope, diagnostics);
        if arena.find_attr(block, "receipt_asset").is_none() {
            diagnostics.push(missing_attr_diag(
                "receipt_asset",
                &format!("position \"{name}\""),
                block.ident_span,
            ));
        }

        let layer_kind = attr_string(arena, block, "layer_kind", scope, diagnostics)
            .map_or_else(|| String::from("position"), |(s, _)| s);
        let custom_default_std = protocol_slug
            .as_deref()
            .and_then(|slug| self.protocols.get(slug))
            .map(|p| p.receipt_standard);
        let receipt_standard = resolve_position_receipt_standard(
            arena,
            block,
            protocol,
            custom_default_std,
            receipt_asset_res,
            scope,
            diagnostics,
        );
        let pool_address =
            parse_optional_address_attr(arena, block, "pool_address", scope, diagnostics);
        let pool_id = self.eval_optional_bytes32_attr(
            arena,
            block,
            "pool_id",
            chain.unwrap_or(Chain::EthereumMainnet),
            diagnostics,
        );
        let scope = self.eval_scope();
        let parent_name = arena.find_attr(block, "parent").and_then(|a| {
            let (raw_parent, sp) = extract_position_ref_name(arena, a.value, scope, diagnostics)?;
            Some((
                raw_parent,
                sb.instance_prefix.as_deref().map(String::from),
                sb.module_namespace.as_deref().map(String::from),
                sp,
            ))
        });

        let (Some(chain), Some(base_currency), Some((receipt_asset, _))) =
            (chain, base_currency, receipt_asset_res)
        else {
            return None;
        };

        Some(RawPosition {
            name: String::from(name),
            parent_ref: parent_name,
            chain,
            owner,
            protocol,
            protocol_slug,
            underlying_protocol,
            base_currency,
            layer_kind,
            receipt_standard,
            receipt_asset,
            pool_address,
            pool_id,
            span: block.span,
        })
    }

    fn validate_position_forest(
        &mut self,
        raw_positions: &[RawPosition],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let resolved_parents = resolve_position_parents(raw_positions);
        let depths = compute_position_depths(raw_positions, &resolved_parents, diagnostics);

        for (idx, pos) in raw_positions.iter().enumerate() {
            let depth = depths.get(idx).copied().unwrap_or(0);

            if let Some(&ResolvedPositionParent::Found {
                idx: p_idx,
                span: parent_ref_span,
            }) = resolved_parents.get(idx)
                && let Some(parent_pos) = raw_positions.get(p_idx)
                && parent_pos.receipt_standard == ReceiptStandard::Erc721Nft
            {
                let needs_fungible = pos.protocol.is_some_and(protocol_requires_fungible_input)
                    || pos
                        .protocol_slug
                        .as_deref()
                        .and_then(|slug| self.protocols.get(slug))
                        .is_some_and(|p| p.requires_fungible_input);
                if needs_fungible {
                    let proto_label = pos.protocol_slug.as_deref().unwrap_or("protocol");
                    diagnostics.push(incompatible_receipt_standard_diag_label(
                        &pos.name,
                        proto_label,
                        &parent_pos.name,
                        parent_pos.receipt_standard,
                        parent_ref_span,
                        parent_pos.span,
                    ));
                }
            }

            let Ok(id) = PositionId::new(pos.name.as_str()) else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("invalid position identifier `{}`", pos.name),
                    )
                    .with_span(pos.span),
                );
                continue;
            };
            let parent = match resolved_parents.get(idx) {
                Some(&ResolvedPositionParent::Found { idx: p_idx, .. }) => raw_positions
                    .get(p_idx)
                    .and_then(|p| PositionId::new(p.name.as_str()).ok()),
                Some(ResolvedPositionParent::Missing { name, .. }) => {
                    PositionId::new(name.as_str()).ok()
                }
                Some(ResolvedPositionParent::None) | None => None,
            };
            let custody_root =
                compute_custody_root(&pos.name, pos.chain, pos.owner, pos.receipt_asset);

            let compiled = CompiledPosition {
                id,
                parent,
                layer_depth: depth,
                chain: pos.chain,
                owner: pos.owner,
                protocol: pos.protocol,
                protocol_slug: pos.protocol_slug.as_deref().map(String::from),
                underlying_protocol: pos.underlying_protocol,
                base_currency: pos.base_currency,
                layer_kind: String::from(pos.layer_kind.as_str()),
                receipt_standard: pos.receipt_standard,
                receipt_asset: pos.receipt_asset,
                pool_address: pos.pool_address,
                pool_id: pos.pool_id,
                custody_root,
                span: pos.span,
            };
            let pos_idx = self.positions_ordered.len();
            self.positions_by_name
                .insert(String::from(pos.name.as_str()), pos_idx);
            self.positions_ordered.push(compiled);
        }
    }

    fn compile_reads_actions_and_outputs(
        &mut self,
        arenas: &[ModuleArena],
        blocks: &[ScheduledBlock],
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        // Compile all `read` blocks first (Stage 2), then actions (Stage 3), then `output`s.
        // Wait: preserve source order for actions AND allow reads that wrongly reference a prior
        // action to trigger `E4003` cleanly!
        for sb in blocks {
            let Some(arena) = arenas.get(sb.arena_idx) else {
                continue;
            };
            let Some(block) = arena.get_block(sb.block_id) else {
                continue;
            };
            let prev = self.swap_block_scope(sb);
            match block.kind {
                BlockKind::Read => {
                    self.compile_read_block(
                        arena,
                        block,
                        sb.instance_prefix.as_deref(),
                        diagnostics,
                    );
                }
                BlockKind::Action(kind) => {
                    self.flush_deferred_read_locals(arenas, diagnostics);
                    self.compile_action_block(
                        arena,
                        block,
                        kind,
                        sb.instance_prefix.as_deref(),
                        diagnostics,
                    );
                }
                BlockKind::Output => {
                    self.flush_deferred_read_locals(arenas, diagnostics);
                    self.compile_output_block(arena, block, diagnostics);
                }
                _ => {}
            }
            self.restore_block_scope(prev);
        }
        self.flush_deferred_read_locals(arenas, diagnostics);
    }

    fn compile_read_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        prefix: Option<&str>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((raw_name, label_span)) = require_single_label(arena, block, "read", diagnostics)
        else {
            return;
        };
        let name = prefix_name(prefix, raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "read",
                name: &name,
            },
            allowed_attrs_for_block(BlockKind::Read),
            diagnostics,
        );
        if let Some(prev) = self.env.reads.get(&name) {
            diagnostics.push(duplicate_decl_diag(
                "read",
                &name,
                label_span,
                prev.producer_span,
            ));
            return;
        }

        let scope = self.eval_scope();
        let chain = attr_string(arena, block, "chain", scope, diagnostics)
            .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics));
        let max_staleness = attr_u64(arena, block, "max_staleness_blocks", scope, diagnostics)
            .map_or(2, |(n, _)| n);

        let Some((contract_sym, method_sym, name_span, args)) =
            self.parse_namespaced_call_attr(arena, block, "read", &name, diagnostics)
        else {
            return;
        };
        let contract_alias = arena.resolve(contract_sym).unwrap_or("");
        let method_name = arena.resolve(method_sym).unwrap_or("");
        let Some((contract_chain, contract_address)) = self
            .resolve_contract_scoped(contract_alias)
            .map(|c| (c.chain, c.address))
        else {
            return;
        };

        let effective_chain = chain.unwrap_or(contract_chain);
        if contract_chain != effective_chain {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3020,
                    format!(
                        "`read \"{name}\"` declares chain `{effective_chain}`, but contract `{contract_alias}` lives on `{contract_chain}`"
                    ),
                )
                .with_span(block.span),
            );
            return;
        }

        let Some(arg_vals) = self.eval_read_args(arena, args, &name, effective_chain, diagnostics)
        else {
            return;
        };

        let Some(contract) = self.resolve_contract_scoped(contract_alias) else {
            return;
        };
        let Some(resolved) = resolve_abi_call(
            contract,
            method_name,
            &arg_vals,
            CallContext::ReadOnly,
            name_span,
            diagnostics,
        ) else {
            return;
        };

        let mut input_vids: SmallVec<[ValueId; 4]> = SmallVec::new();
        for val in &arg_vals {
            if let Some(vid) = self.materialize_input_value(val, effective_chain, diagnostics) {
                input_vids.push(vid);
            }
        }

        let out_ty = resolved.outputs.first().copied().unwrap_or(IrType::Uint256);
        let out_abi_type = resolved
            .output_sol_types
            .first()
            .map(|t| t.sol_type_name().into_owned());
        self.emit_read_node(EmitReadNodeArgs {
            name,
            chain: effective_chain,
            target: contract_address,
            selector: resolved.selector,
            max_staleness,
            out_ty,
            out_abi_type,
            input_vids,
            span: block.span,
        });
    }

    fn eval_read_args(
        &mut self,
        arena: &AstArena,
        args: crate::ast::RangeSlice,
        read_name: &str,
        chain: Chain,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<SmallVec<[TypedValue; 4]>> {
        let mut arg_vals: SmallVec<[TypedValue; 4]> = SmallVec::new();

        for &arg_id in arena.expr_list(args) {
            let val = self.eval_ssa(arena, arg_id, chain, diagnostics)?;
            if val.stage == Stage::Transaction {
                diagnostics.push(read_on_tx_diag(read_name, &val));
                return None;
            }
            arg_vals.push(val);
        }
        Some(arg_vals)
    }

    fn emit_read_node(&mut self, args: EmitReadNodeArgs) {
        let snapshot_id = compute_snapshot_id(&args.name, args.chain, args.target, args.selector);
        let mut prov = AvailabilityProvenance::snapshot(snapshot_id);
        let mut edge_producers: SmallVec<[NodeId; 4]> = SmallVec::new();
        for &vid in &args.input_vids {
            if let Some(v) = self.graph.get_value(vid) {
                let _ = prov.merge_from(&v.provenance);
                edge_producers.push(v.producer);
            }
        }
        let avail = prov.primary_availability();
        let Ok(nid) = self.graph.push_node(IrNode {
            id: NodeId(0),
            label: format!("read.{}", args.name),
            chain: args.chain,
            op: IrOp::OffchainRead {
                target: args.target,
                selector: args.selector,
                max_staleness_blocks: args.max_staleness,
            },
            inputs: args.input_vids,
            outputs: SmallVec::new(),
            stage: Stage::Snapshot,
            availability: avail,
            provenance: prov.clone(),
            execution_target: None,
            batch_id: None,
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::CHAIN_READ),
            custody: None,
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            source_span: Some(args.span),
        }) else {
            return;
        };

        for producer in edge_producers {
            let _ = self
                .graph
                .push_edge(producer, nid, DependencyKind::SnapshotGuard);
        }

        if let Ok(vid) =
            self.graph
                .push_value_with_provenance(nid, args.out_ty, Stage::Snapshot, prov.clone())
        {
            if let Some(ref abi_sig) = args.out_abi_type {
                let _ = self.graph.set_value_abi_type(vid, abi_sig.as_str());
            }
            self.env.reads.insert(
                args.name,
                ActionOutputSlot {
                    value_id: vid,
                    ty: args.out_ty,
                    abi_type: args.out_abi_type,
                    stage: Stage::Snapshot,
                    availability: avail,
                    provenance: prov,
                    receipt_standard: None,
                    producer_span: args.span,
                },
            );
        }
    }

    fn parse_namespaced_call_attr(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        block_verb: &str,
        block_name: &str,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(Sym, Sym, SourceSpan, crate::ast::RangeSlice)> {
        let Some(call_attr) = arena.find_attr(block, "call") else {
            diagnostics.push(missing_attr_diag(
                "call",
                &format!("{block_verb} \"{block_name}\""),
                block.ident_span,
            ));
            return None;
        };
        if check_legacy_string_call(arena, call_attr.value, diagnostics) {
            return None;
        }
        let call_expr = arena.get_expr(call_attr.value)?;
        let ExprKind::FuncCall {
            ns: Some(ns_sym),
            name: method_sym,
            name_span,
            args,
        } = call_expr.kind
        else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1105,
                    format!(
                        "`{block_verb} \"{block_name}\".call` must use namespaced syntax `contract::method(...)`"
                    ),
                )
                .with_span(call_expr.span),
            );
            return None;
        };

        let contract_alias = arena.resolve(ns_sym).unwrap_or("");
        if crate::parser::is_refused_namespace(contract_alias) {
            return None;
        }
        if self.resolve_contract_scoped(contract_alias).is_none() {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2002,
                    format!(
                        "`{block_verb} \"{block_name}\"` references unknown contract `{contract_alias}`"
                    ),
                )
                .with_span(call_expr.span),
            );
            return None;
        }
        Some((ns_sym, method_sym, name_span, args))
    }

    fn compile_action_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        kind: ActionKind,
        prefix: Option<&str>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let verb = kind.keyword();
        let Some((raw_name, label_span)) = require_single_label(arena, block, verb, diagnostics)
        else {
            return;
        };
        let name = prefix_name(prefix, raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: verb,
                name: &name,
            },
            allowed_attrs_for_block(BlockKind::Action(kind)),
            diagnostics,
        );
        if let Some(&prev) = self.action_names_seen.get(&name) {
            diagnostics.push(duplicate_decl_diag(verb, &name, label_span, prev));
            return;
        }
        self.action_names_seen.insert(name.clone(), label_span);

        let scope = self.eval_scope();
        if let Some(when_attr) = arena.find_attr(block, "when") {
            let Some(val) = eval_expr_in_scope(arena, when_attr.value, scope, diagnostics) else {
                return;
            };
            match val.as_const() {
                Some(ConstValue::Bool(true)) => {}
                Some(ConstValue::Bool(false)) => return,
                _ => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            format!(
                                "`when` guard on {verb} \"{name}\" must evaluate to a compile-time `bool`"
                            ),
                        )
                        .with_span(when_attr.span),
                    );
                    return;
                }
            }
        }
        let backend = attr_string(arena, block, "backend", scope, diagnostics)
            .and_then(|(s, sp)| parse_execution_target(&s, sp, diagnostics))
            .unwrap_or(self.workspace.default_backend);
        let explicit_batch = attr_string(arena, block, "atomic_batch", scope, diagnostics)
            .or_else(|| attr_string(arena, block, "batch", scope, diagnostics))
            .map(|(s, _)| s);

        let ctx = ActionBuildCtx {
            verb,
            name: &name,
            backend,
            explicit_batch: explicit_batch.as_deref(),
        };

        match kind {
            ActionKind::Swap => self.lower_swap(arena, block, &ctx, diagnostics),
            ActionKind::Bridge => self.lower_bridge(arena, block, &ctx, diagnostics),
            ActionKind::Deposit => self.lower_deposit(arena, block, &ctx, diagnostics),
            ActionKind::Update => self.lower_update(arena, block, &ctx, diagnostics),
            ActionKind::Withdraw => self.lower_withdraw(arena, block, &ctx, diagnostics),
            ActionKind::Claim => self.lower_claim(arena, block, &ctx, diagnostics),
            ActionKind::Borrow => self.lower_borrow(arena, block, &ctx, diagnostics),
            ActionKind::Repay => self.lower_repay(arena, block, &ctx, diagnostics),
            ActionKind::Call => self.lower_call(arena, block, &ctx, diagnostics),
        }
    }

    fn lower_swap(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((chain, asset_in, asset_out)) =
            parse_swap_assets(arena, block, ctx.name, self.eval_scope(), diagnostics)
        else {
            return;
        };

        let Some((amount_val, amount_mode)) = self.eval_swap_amount(
            arena,
            block,
            ctx.name,
            chain,
            asset_in,
            asset_out,
            diagnostics,
        ) else {
            return;
        };

        let scope = self.eval_scope();
        let Some(effects) = resolve_swap_router_effects(
            arena,
            block,
            ctx.name,
            self.options.external_quotes,
            scope,
            diagnostics,
        ) else {
            return;
        };

        let explicit_slip =
            attr_bps_with_span(arena, block, "max_slippage_bps", scope, diagnostics)
                .or_else(|| attr_bps_with_span(arena, block, "slippage_bps", scope, diagnostics));
        let min_amount_out = match self.resolve_swap_min_amount_out(
            arena,
            block,
            ctx.name,
            chain,
            asset_out,
            amount_mode,
            &amount_val,
            diagnostics,
        ) {
            ParsedSwapMinOut::Absent | ParsedSwapMinOut::Deferred => None,
            ParsedSwapMinOut::Bound(raw) => Some(raw),
            ParsedSwapMinOut::Invalid => return,
        };
        let MandateCheckOutcome::Allowed {
            max_slippage_bps: mandate_cap,
        } = self.enforce_action_mandate(
            arena,
            block,
            ActionMandateCheck::new(ctx.verb, ctx.name, chain).with_slippage(explicit_slip),
            diagnostics,
        )
        else {
            return;
        };
        let max_slippage_bps =
            explicit_slip.map_or_else(|| mandate_cap.unwrap_or(50), |(b, _)| b.raw());

        let batch_id = self.alloc_batch_id(chain, ctx.explicit_batch.unwrap_or("default"));
        if !self.check_input_availability(&amount_val, batch_id, ctx, diagnostics) {
            return;
        }

        let mut inputs = SmallVec::new();
        if let Some(vid) = self.materialize_input_value(&amount_val, chain, diagnostics) {
            inputs.push(vid);
        }

        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let resources = build_swap_resources(chain, owner, asset_in);

        let Some(nid) = self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("swap.{}", ctx.name),
                chain,
                backend: ctx.backend,
                batch_id,
                produced_boundary: None,
                op: IrOp::Swap {
                    asset_in,
                    asset_out,
                    max_slippage_bps,
                    min_amount_out,
                },
                inputs,
                effects,
                custody: Some(CustodyDomain {
                    chain,
                    owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources,
                entitlements: SmallVec::new(),
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_swap_outputs(ctx.name, nid, batch_id, asset_out, block.span);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "evaluates mutually exclusive swap amount_in/amount_out and validates economic unit"
    )]
    fn eval_swap_amount(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        name: &str,
        chain: Chain,
        asset_in: AssetId,
        asset_out: AssetId,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(TypedValue, SwapAmountMode)> {
        let in_attr = arena.find_attr(block, "amount_in");
        let out_attr = arena.find_attr(block, "amount_out");
        let (amount_attr, expected_asset, mode) = match (in_attr, out_attr) {
            (Some(_), Some(out_a)) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E1004,
                        format!("swap \"{name}\" cannot specify both `amount_in` and `amount_out`"),
                    )
                    .with_span(out_a.span),
                );
                return None;
            }
            (Some(a), None) => (a, asset_in, SwapAmountMode::ExactIn),
            (None, Some(a)) => (a, asset_out, SwapAmountMode::ExactOut),
            (None, None) => {
                diagnostics.push(missing_attr_diag(
                    "amount_in` or `amount_out",
                    &format!("swap \"{name}\""),
                    block.ident_span,
                ));
                return None;
            }
        };
        let amount_val = self.eval_ssa(arena, amount_attr.value, chain, diagnostics)?;
        if !check_quantity_asset(&amount_val, expected_asset, block.ident_span, diagnostics) {
            return None;
        }
        Some((amount_val, mode))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "resolves swap min_amount_out and verifies consistency with exact amount_out"
    )]
    fn resolve_swap_min_amount_out(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        swap_name: &str,
        chain: Chain,
        asset_out: AssetId,
        amount_mode: SwapAmountMode,
        amount_val: &TypedValue,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> ParsedSwapMinOut {
        let parsed = self.eval_optional_swap_min_amount_out(
            arena,
            block,
            swap_name,
            chain,
            asset_out,
            diagnostics,
        );
        if let ParsedSwapMinOut::Bound(raw) = parsed
            && !check_swap_exact_out_floor(
                arena,
                block,
                swap_name,
                amount_mode,
                amount_val,
                Some(raw),
                diagnostics,
            )
        {
            return ParsedSwapMinOut::Invalid;
        }
        parsed
    }

    fn eval_optional_bytes32_attr(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        key: &str,
        chain: Chain,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<B256> {
        let attr = arena.find_attr(block, key)?;
        let val = self.eval_ssa(arena, attr.value, chain, diagnostics)?;
        if val.stage != Stage::Const {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    format!("attribute `{key}` must be a Stage-0 constant `bytes32(...)` value"),
                )
                .with_span(val.span),
            );
            return None;
        }
        if val.ty != IrType::Bytes32 {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("attribute `{key}` must evaluate to a `bytes32(...)` value"),
                )
                .with_span(val.span),
            );
            return None;
        }
        if let Some(ConstValue::Bytes32(word)) = val.as_const() {
            return Some(*word);
        }
        if self.options.mode == CompileMode::Plan {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    format!(
                        "attribute `{key}` must resolve to a concrete Stage-0 constant `bytes32(...)` in plan mode"
                    ),
                )
                .with_span(val.span),
            );
        }
        None
    }

    /// Evaluates an optional Stage-0 `min_amount_out` attribute on a `swap` block, accepting
    /// type-checked Stage-0 `ParamHole` inputs in `CompileMode::Check` and requiring concrete
    /// resolution in `CompileMode::Plan`.
    fn eval_optional_swap_min_amount_out(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        swap_name: &str,
        chain: Chain,
        asset_out: AssetId,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> ParsedSwapMinOut {
        let Some(attr) = arena.find_attr(block, "min_amount_out") else {
            return ParsedSwapMinOut::Absent;
        };
        let Some(val) = self.eval_ssa(arena, attr.value, chain, diagnostics) else {
            return ParsedSwapMinOut::Invalid;
        };
        if val.stage != Stage::Const {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4002,
                    format!(
                        "swap \"{swap_name}\" `min_amount_out` must be a Stage-0 constant `Quantity<{asset_out}>`"
                    ),
                )
                .with_span(val.span),
            );
            return ParsedSwapMinOut::Invalid;
        }
        match val.ty {
            IrType::Quantity { asset } if asset == asset_out => {}
            IrType::Quantity { asset } => {
                diagnostics.push(asset_mismatch_diag(
                    asset_out,
                    asset,
                    block.ident_span,
                    val.span,
                ));
                return ParsedSwapMinOut::Invalid;
            }
            _ => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "swap \"{swap_name}\" `min_amount_out` must evaluate to `Quantity<{asset_out}>`, got `{:?}`",
                            val.ty
                        ),
                    )
                    .with_span(val.span),
                );
                return ParsedSwapMinOut::Invalid;
            }
        }
        if let Some(ConstValue::Quantity(qty)) = val.as_const() {
            return ParsedSwapMinOut::Bound(qty.raw());
        }
        if self.options.mode == CompileMode::Check {
            return ParsedSwapMinOut::Deferred;
        }
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E4002,
                format!(
                    "swap \"{swap_name}\" `min_amount_out` must resolve to a concrete Stage-0 constant `Quantity<{asset_out}>` in plan mode"
                ),
            )
            .with_span(val.span),
        );
        ParsedSwapMinOut::Invalid
    }

    fn register_swap_outputs(
        &mut self,
        name: &str,
        nid: NodeId,
        batch_id: BatchId,
        asset_out: AssetId,
        span: SourceSpan,
    ) {
        let out_ty = IrType::Quantity { asset: asset_out };
        self.register_action_output(ActionOutputSpec {
            verb: "swap",
            action_name: name,
            output_name: "amount_out",
            producer: nid,
            ty: out_ty,
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: span,
        });
        let boundary = self.alloc_receipt_boundary_id(batch_id);
        let after_receipt = Availability::AfterReceipt(boundary);
        self.register_action_output(ActionOutputSpec {
            verb: "swap",
            action_name: name,
            output_name: "event_amount_out",
            producer: nid,
            ty: out_ty,
            availability: after_receipt,
            receipt_standard: None,
            producer_span: span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "swap",
            action_name: name,
            output_name: "balance_delta",
            producer: nid,
            ty: out_ty,
            availability: after_receipt,
            receipt_standard: None,
            producer_span: span,
        });
    }

    fn lower_bridge(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(ep) =
            parse_bridge_endpoints(arena, block, ctx.name, self.eval_scope(), diagnostics)
        else {
            return;
        };
        let Some(amount_attr) = arena.find_attr(block, "amount") else {
            diagnostics.push(missing_attr_diag(
                "amount",
                &format!("bridge \"{}\"", ctx.name),
                block.ident_span,
            ));
            return;
        };
        let Some(amount_val) = self.eval_ssa(arena, amount_attr.value, ep.src_chain, diagnostics)
        else {
            return;
        };
        if !check_quantity_asset(&amount_val, ep.asset_in, block.ident_span, diagnostics) {
            return;
        }

        let protocol = attr_string(arena, block, "protocol", self.eval_scope(), diagnostics)
            .and_then(|(s, sp)| parse_protocol_slug(&s, sp, diagnostics))
            .unwrap_or(ProtocolId::AcrossV3);

        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, ep.src_chain).with_protocol(protocol),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) || matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, ep.dst_chain).with_protocol(protocol),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }

        let batch_id = self.alloc_batch_id(ep.src_chain, ctx.explicit_batch.unwrap_or("default"));
        if !self.check_input_availability(&amount_val, batch_id, ctx, diagnostics) {
            return;
        }

        let mut inputs = SmallVec::new();
        if let Some(vid) = self.materialize_input_value(&amount_val, ep.src_chain, diagnostics) {
            inputs.push(vid);
        }

        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let mut resources = SmallVec::new();
        resources.push(ResourceAccess {
            key: ResourceKey::WalletBalance {
                chain: ep.src_chain,
                owner,
                asset: ep.asset_in,
            },
            mode: AccessMode::Write,
        });

        let bridge_boundary = self.alloc_bridge_boundary_id(batch_id);
        let Some(nid) = self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("bridge.{}", ctx.name),
                chain: ep.src_chain,
                backend: ctx.backend,
                batch_id,
                produced_boundary: Some(bridge_boundary),
                op: IrOp::Bridge {
                    protocol,
                    dest_chain: ep.dst_chain,
                    asset_in: ep.asset_in,
                    asset_out: ep.asset_out,
                },
                inputs,
                effects: EffectSet::from_bits(EffectSet::BRIDGE_QUOTE | EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain: ep.src_chain,
                    owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources,
                entitlements: SmallVec::new(),
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_bridge_outputs(
            ctx.name,
            nid,
            batch_id,
            bridge_boundary,
            ep.asset_out,
            block.span,
        );
    }

    fn register_bridge_outputs(
        &mut self,
        name: &str,
        nid: NodeId,
        batch_id: BatchId,
        boundary: BoundaryId,
        asset_out: AssetId,
        span: SourceSpan,
    ) {
        let after_receipt = Availability::AfterReceipt(boundary);
        let out_ty = IrType::Quantity { asset: asset_out };
        self.register_action_output(ActionOutputSpec {
            verb: "bridge",
            action_name: name,
            output_name: "dest_amount",
            producer: nid,
            ty: out_ty,
            availability: after_receipt,
            receipt_standard: None,
            producer_span: span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "bridge",
            action_name: name,
            output_name: "expected_dest_amount",
            producer: nid,
            ty: out_ty,
            availability: after_receipt,
            receipt_standard: None,
            producer_span: span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "bridge",
            action_name: name,
            output_name: "bridge_tx_id",
            producer: nid,
            ty: IrType::Bytes32,
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: span,
        });
    }

    fn lower_deposit(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let pos_opt = self.lookup_optional_position(arena, block, ctx, diagnostics);
        let Some(chain) = self.resolve_deposit_chain(arena, block, pos_opt, ctx, diagnostics)
        else {
            return;
        };
        let Some(resolved_proto) =
            self.resolve_action_protocol(arena, block, pos_opt, chain, ctx, diagnostics)
        else {
            return;
        };
        let scope = self.eval_scope();
        let slip = attr_bps_with_span(arena, block, "slippage_bps", scope, diagnostics);
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, chain)
                    .with_resolved_protocol(&resolved_proto)
                    .with_slippage(slip),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let target_addr = position_target_address(pos_opt);
        let batch_id = self.alloc_batch_id(chain, ctx.explicit_batch.unwrap_or("default"));
        let owner = pos_opt
            .map(|p| p.owner)
            .or(self.workspace.default_owner)
            .unwrap_or(Address::ZERO);

        let proto_label = resolved_proto.slug.as_deref().unwrap_or("deposit");
        let mut inputs: SmallVec<[ValueId; 4]> = SmallVec::new();
        let mut resources: SmallVec<[ResourceAccess; 4]> = SmallVec::new();
        let dep_ctx = DepositInputCtx {
            chain,
            requires_fungible_input: resolved_proto.requires_fungible_input,
            protocol_label: proto_label,
            owner,
            target_addr,
            batch_id,
            action: ctx,
            ident_span: block.ident_span,
        };
        if !self.collect_deposit_inputs(
            arena,
            block,
            &dep_ctx,
            &mut inputs,
            &mut resources,
            diagnostics,
        ) {
            return;
        }

        // Custom zero-Rust `.hcl` protocols MUST NOT silently fall back to `ProtocolId::Weth` in
        // IR (`R2-M9`): policy & `E3023` checks ran above; custom protocols lower via typed `call`
        // templates in their `.hcl` modules!
        let Some(protocol) = resolve_builtin_or_reject_custom(
            &resolved_proto,
            ProtocolId::Weth,
            ctx,
            block.ident_span,
            diagnostics,
        ) else {
            return;
        };

        let (receipt_asset, receipt_std, entitlements) =
            deposit_receipt_and_entitlements(pos_opt, ctx.name, chain, owner, protocol);

        let args = EmitActionNodeArgs {
            label: format!("deposit.{}", ctx.name),
            chain,
            backend: ctx.backend,
            batch_id,
            produced_boundary: None,
            op: IrOp::Deposit {
                protocol,
                target: target_addr,
                pool_id: pos_opt.and_then(|p| p.pool_id),
            },
            inputs,
            effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
            custody: Some(CustodyDomain {
                chain,
                owner,
                scope_tag: "eoa".to_owned(),
            }),
            resources,
            entitlements,
            span: block.span,
        };
        let Some(nid) = self.emit_action_node(args, diagnostics) else {
            return;
        };

        self.register_deposit_outputs(DepositOutputsSpec {
            name: ctx.name,
            nid,
            chain,
            batch_id,
            receipt_asset,
            receipt_std,
            span: block.span,
        });
    }

    fn lookup_optional_position(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<PositionView> {
        let (p_name, sp) = arena.find_attr(block, "position").and_then(|a| {
            extract_position_ref_name(arena, a.value, self.eval_scope(), diagnostics)
        })?;
        let Some(pos) = self.resolve_position_view_scoped(&p_name) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2002,
                    format!(
                        "{} \"{}\" references unknown position `{p_name}`",
                        ctx.verb, ctx.name
                    ),
                )
                .with_span(sp),
            );
            return None;
        };
        Some(pos)
    }

    fn resolve_deposit_chain(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        pos_opt: Option<PositionView>,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<Chain> {
        if let Some(pos) = pos_opt {
            return Some(pos.chain);
        }
        if let Some((s, sp)) = attr_string(arena, block, "chain", self.eval_scope(), diagnostics) {
            return parse_chain_slug(&s, sp, diagnostics);
        }
        diagnostics.push(missing_attr_diag(
            "position` or `chain",
            &format!("deposit \"{}\"", ctx.name),
            block.ident_span,
        ));
        None
    }

    fn collect_deposit_inputs(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        dep: &DepositInputCtx<'_>,
        inputs: &mut SmallVec<[ValueId; 4]>,
        resources: &mut SmallVec<[ResourceAccess; 4]>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        let assets_attr_opt = arena.find_attr(block, "assets");
        let amount_attr_opt = arena.find_attr(block, "amount");
        if let (Some(_), Some(amount_attr)) = (assets_attr_opt, amount_attr_opt) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1004,
                    format!(
                        "`deposit \"{}\"` cannot specify both `assets` and `amount`",
                        dep.action.name
                    ),
                )
                .with_span(amount_attr.span),
            );
            return false;
        }
        if let Some(assets_attr) = assets_attr_opt {
            return self.collect_deposit_assets_map(
                arena,
                assets_attr.value,
                dep,
                inputs,
                resources,
                diagnostics,
            );
        }
        if let Some(amount_attr) = amount_attr_opt {
            return self.collect_deposit_single_amount(
                arena,
                block,
                amount_attr,
                dep,
                inputs,
                resources,
                diagnostics,
            );
        }
        diagnostics.push(missing_attr_diag(
            "assets",
            &format!("deposit \"{}\"", dep.action.name),
            block.ident_span,
        ));
        false
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single-amount deposit validation checks asset chain, quantity type, receipt standard, availability, and resources"
    )]
    fn collect_deposit_single_amount(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        amount_attr: &crate::ast::AttrNode,
        dep: &DepositInputCtx<'_>,
        inputs: &mut SmallVec<[ValueId; 4]>,
        resources: &mut SmallVec<[ResourceAccess; 4]>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        let Some(val) = self.eval_ssa(arena, amount_attr.value, dep.chain, diagnostics) else {
            return false;
        };
        if is_descriptor_ref(&val) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`amount` on `deposit \"{}\"` must be a typed quantity, not an asset/position reference",
                        dep.action.name
                    ),
                )
                .with_span(val.span),
            );
            return false;
        }
        if let Some((expected_asset, expected_std)) =
            resolve_asset_attr(arena, block, "asset", self.eval_scope(), diagnostics)
        {
            if expected_asset.chain != dep.chain {
                diagnostics.push(asset_mismatch_diag(
                    AssetId::native(dep.chain),
                    expected_asset,
                    block.ident_span,
                    amount_attr.span,
                ));
                return false;
            }
            if !check_quantity_or_share_asset(&val, expected_asset, block.ident_span, diagnostics)
                || !check_deposit_receipt_standard(
                    dep,
                    expected_asset,
                    expected_std,
                    None,
                    &val,
                    block.ident_span,
                    diagnostics,
                )
            {
                return false;
            }
            push_deposit_asset_resources(dep, expected_asset, resources);
        } else if !check_untagged_deposit_amount(
            &val,
            dep,
            block.ident_span,
            resources,
            diagnostics,
        ) {
            return false;
        }
        if !self.check_input_availability(&val, dep.batch_id, dep.action, diagnostics) {
            return false;
        }
        if let Some(vid) = self.materialize_input_value(&val, dep.chain, diagnostics) {
            inputs.push(vid);
        }
        true
    }

    fn collect_deposit_assets_map(
        &mut self,
        arena: &AstArena,
        assets_expr_id: ExprId,
        dep: &DepositInputCtx<'_>,
        inputs: &mut SmallVec<[ValueId; 4]>,
        resources: &mut SmallVec<[ResourceAccess; 4]>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        let Some(assets_expr) = arena.get_expr(assets_expr_id) else {
            return false;
        };
        let ExprKind::Object(entries_range) = assets_expr.kind else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`deposit.assets` must be an object map `{ (asset.<name>) = <amount>, ... }`",
                )
                .with_span(assets_expr.span),
            );
            return false;
        };
        let entries = arena.object_entries(entries_range);
        if entries.is_empty() {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`deposit.assets` map must declare at least one asset amount",
                )
                .with_span(assets_expr.span),
            );
            return false;
        }
        for entry in entries {
            let Some((key_asset, key_std, key_pos_name)) = resolve_asset_map_key(
                arena,
                entry.key,
                entry.key_span,
                self.eval_scope(),
                diagnostics,
            ) else {
                return false;
            };
            let Some(val) = self.eval_ssa(arena, entry.value, dep.chain, diagnostics) else {
                return false;
            };
            if key_asset.chain != dep.chain {
                diagnostics.push(asset_mismatch_diag(
                    AssetId::native(dep.chain),
                    key_asset,
                    dep.ident_span,
                    entry.key_span,
                ));
                return false;
            }
            if !check_quantity_or_share_asset(&val, key_asset, entry.key_span, diagnostics) {
                return false;
            }
            if !check_deposit_receipt_standard(
                dep,
                key_asset,
                key_std,
                key_pos_name.as_deref(),
                &val,
                entry.key_span,
                diagnostics,
            ) {
                return false;
            }
            if !self.check_input_availability(&val, dep.batch_id, dep.action, diagnostics) {
                return false;
            }
            if let Some(vid) = self.materialize_input_value(&val, dep.chain, diagnostics) {
                inputs.push(vid);
            }
            push_deposit_asset_resources(dep, key_asset, resources);
        }
        true
    }

    fn register_deposit_outputs(&mut self, spec: DepositOutputsSpec<'_>) {
        let receipt_ty = if spec.receipt_std == ReceiptStandard::Erc721Nft {
            match spec.receipt_asset.kind {
                AssetKind::Erc20(collection) => IrType::ReceiptNft {
                    chain: spec.chain,
                    collection,
                },
                AssetKind::Native => IrType::Uint256,
            }
        } else {
            IrType::Shares {
                vault: spec.receipt_asset,
            }
        };

        self.register_action_output(ActionOutputSpec {
            verb: "deposit",
            action_name: spec.name,
            output_name: "receipt_shares",
            producer: spec.nid,
            ty: receipt_ty,
            availability: Availability::InTx(spec.batch_id),
            receipt_standard: Some(spec.receipt_std),
            producer_span: spec.span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "deposit",
            action_name: spec.name,
            output_name: "position_token_id",
            producer: spec.nid,
            ty: receipt_ty,
            availability: Availability::InTx(spec.batch_id),
            receipt_standard: Some(spec.receipt_std),
            producer_span: spec.span,
        });
        let boundary = self.alloc_receipt_boundary_id(spec.batch_id);
        self.register_action_output(ActionOutputSpec {
            verb: "deposit",
            action_name: spec.name,
            output_name: "event_shares",
            producer: spec.nid,
            ty: receipt_ty,
            availability: Availability::AfterReceipt(boundary),
            receipt_standard: Some(spec.receipt_std),
            producer_span: spec.span,
        });
    }

    fn lower_update(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(pos) = self.resolve_required_position(arena, block, ctx, diagnostics) else {
            return;
        };
        let Some(resolved_proto) =
            self.resolve_action_protocol(arena, block, Some(pos), pos.chain, ctx, diagnostics)
        else {
            return;
        };
        let scope = self.eval_scope();
        let slip = attr_bps_with_span(arena, block, "max_slippage_bps", scope, diagnostics);
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, pos.chain)
                    .with_resolved_protocol(&resolved_proto)
                    .with_slippage(slip),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        if !validate_update_attrs(arena, block, ctx.name, scope, diagnostics) {
            return;
        }
        let Some(protocol) = resolve_builtin_or_reject_custom(
            &resolved_proto,
            ProtocolId::AerodromeSlipstream,
            ctx,
            block.ident_span,
            diagnostics,
        ) else {
            return;
        };
        let target = pos.pool_address.unwrap_or(Address::ZERO);
        let batch_id = self.alloc_batch_id(pos.chain, ctx.explicit_batch.unwrap_or("default"));

        let mut resources = SmallVec::new();
        if pos.receipt_standard == ReceiptStandard::Erc721Nft {
            resources.push(ResourceAccess {
                key: ResourceKey::ClmmTokenId {
                    chain: pos.chain,
                    nft_manager: target,
                    token_id: U256::ZERO,
                },
                mode: AccessMode::Write,
            });
        }

        let Some(nid) = self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("update.{}", ctx.name),
                chain: pos.chain,
                backend: ctx.backend,
                batch_id,
                produced_boundary: None,
                op: IrOp::Update {
                    protocol,
                    target,
                    pool_id: pos.pool_id,
                },
                inputs: SmallVec::new(),
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain: pos.chain,
                    owner: pos.owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources,
                entitlements: SmallVec::new(),
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_action_output(ActionOutputSpec {
            verb: "update",
            action_name: ctx.name,
            output_name: "updated_liquidity",
            producer: nid,
            ty: IrType::Uint256,
            availability: Availability::InTx(batch_id),
            receipt_standard: Some(pos.receipt_standard),
            producer_span: block.span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "update",
            action_name: ctx.name,
            output_name: "new_token_id",
            producer: nid,
            ty: IrType::Uint256,
            availability: Availability::InTx(batch_id),
            receipt_standard: Some(pos.receipt_standard),
            producer_span: block.span,
        });
    }

    fn lower_withdraw(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(pos) = self.resolve_required_position(arena, block, ctx, diagnostics) else {
            return;
        };
        let Some(resolved_proto) =
            self.resolve_action_protocol(arena, block, Some(pos), pos.chain, ctx, diagnostics)
        else {
            return;
        };
        let slip = attr_bps_with_span(arena, block, "slippage_bps", self.eval_scope(), diagnostics);
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, pos.chain)
                    .with_resolved_protocol(&resolved_proto)
                    .with_slippage(slip),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let Some(protocol) = resolve_builtin_or_reject_custom(
            &resolved_proto,
            ProtocolId::Weth,
            ctx,
            block.ident_span,
            diagnostics,
        ) else {
            return;
        };
        let target = pos.pool_address.unwrap_or(Address::ZERO);
        let batch_id = self.alloc_batch_id(pos.chain, ctx.explicit_batch.unwrap_or("default"));

        let Some(inputs) =
            self.collect_withdraw_inputs(arena, block, pos, batch_id, ctx, diagnostics)
        else {
            return;
        };

        let mut entitlements = SmallVec::new();
        entitlements.push(EntitlementEffect::Dispose {
            custody_root: pos.custody_root,
            asset: pos.receipt_asset,
        });

        let Some(nid) = self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("withdraw.{}", ctx.name),
                chain: pos.chain,
                backend: ctx.backend,
                batch_id,
                produced_boundary: None,
                op: IrOp::Withdraw { protocol, target },
                inputs,
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain: pos.chain,
                    owner: pos.owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources: SmallVec::new(),
                entitlements,
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_action_output(ActionOutputSpec {
            verb: "withdraw",
            action_name: ctx.name,
            output_name: "received_amount",
            producer: nid,
            ty: IrType::Quantity {
                asset: pos.base_currency,
            },
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "withdraw",
            action_name: ctx.name,
            output_name: "remaining_shares",
            producer: nid,
            ty: IrType::Shares {
                vault: pos.receipt_asset,
            },
            availability: Availability::InTx(batch_id),
            receipt_standard: Some(pos.receipt_standard),
            producer_span: block.span,
        });
    }

    fn collect_withdraw_inputs(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        pos: PositionView,
        batch_id: BatchId,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<SmallVec<[ValueId; 4]>> {
        let mut inputs = SmallVec::new();
        let amount_attr = arena.find_attr(block, "amount");
        let shares_attr = arena.find_attr(block, "shares");
        if let (Some(_), Some(s_attr)) = (amount_attr, shares_attr) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1004,
                    format!(
                        "`withdraw \"{}\"` cannot specify both `amount` and `shares`",
                        ctx.name
                    ),
                )
                .with_span(s_attr.span),
            );
            return None;
        }
        if let Some(a) = amount_attr.or(shares_attr) {
            let val = self.eval_ssa(arena, a.value, pos.chain, diagnostics)?;
            if !validate_withdraw_amount(&val, pos.chain, ctx.name, block.ident_span, diagnostics) {
                return None;
            }
            if !self.check_input_availability(&val, batch_id, ctx, diagnostics) {
                return None;
            }
            if let Some(vid) = self.materialize_input_value(&val, pos.chain, diagnostics) {
                inputs.push(vid);
            }
        }
        Some(inputs)
    }

    fn lower_claim(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let pos_opt = self.lookup_optional_position(arena, block, ctx, diagnostics);
        if arena.find_attr(block, "position").is_some() && pos_opt.is_none() {
            return;
        }

        let scope = self.eval_scope();
        let chain = pos_opt
            .map(|p| p.chain)
            .or_else(|| {
                attr_string(arena, block, "chain", scope, diagnostics)
                    .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics))
            })
            .unwrap_or(Chain::EthereumMainnet);
        let Some(resolved_proto) =
            self.resolve_action_protocol(arena, block, pos_opt, chain, ctx, diagnostics)
        else {
            return;
        };
        let gauge = parse_optional_address_attr(arena, block, "gauge", scope, diagnostics)
            .unwrap_or(Address::ZERO);
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, chain)
                    .with_resolved_protocol(&resolved_proto),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let Some(protocol) = resolve_builtin_or_reject_custom(
            &resolved_proto,
            ProtocolId::AerodromeV2,
            ctx,
            block.ident_span,
            diagnostics,
        ) else {
            return;
        };

        let Some(claimed_ty) = resolve_claim_output_type(
            arena,
            block,
            chain,
            ctx.name,
            self.eval_scope(),
            diagnostics,
        ) else {
            return;
        };

        let batch_id = self.alloc_batch_id(chain, ctx.explicit_batch.unwrap_or("default"));
        let owner = pos_opt
            .map(|p| p.owner)
            .or(self.workspace.default_owner)
            .unwrap_or(Address::ZERO);

        let Some(nid) = self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("claim.{}", ctx.name),
                chain,
                backend: ctx.backend,
                batch_id,
                produced_boundary: None,
                op: IrOp::Claim { protocol, gauge },
                inputs: SmallVec::new(),
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain,
                    owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources: SmallVec::new(),
                entitlements: SmallVec::new(),
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_action_output(ActionOutputSpec {
            verb: "claim",
            action_name: ctx.name,
            output_name: "claimed_amount",
            producer: nid,
            ty: claimed_ty,
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
    }

    fn lower_borrow(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(active_mandate) = self.enforce_borrow_mandate(arena, block, ctx.name, diagnostics)
        else {
            return;
        };
        let Some((protocol, chain, asset, market)) =
            parse_debt_action_target(arena, block, ctx, self.eval_scope(), diagnostics)
        else {
            return;
        };
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, chain).with_protocol(protocol),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let Some(amount_attr) = arena.find_attr(block, "amount") else {
            diagnostics.push(missing_attr_diag(
                "amount",
                &format!("borrow \"{}\"", ctx.name),
                block.ident_span,
            ));
            return;
        };
        let Some(amount_val) = self.eval_ssa(arena, amount_attr.value, chain, diagnostics) else {
            return;
        };
        if !check_quantity_asset(&amount_val, asset, block.ident_span, diagnostics) {
            return;
        }

        let batch_id = self.alloc_batch_id(chain, ctx.explicit_batch.unwrap_or("default"));
        if !self.check_input_availability(&amount_val, batch_id, ctx, diagnostics) {
            return;
        }
        let Some(amount_vid) = self.materialize_input_value(&amount_val, chain, diagnostics) else {
            return;
        };
        let mut inputs = SmallVec::new();
        inputs.push(amount_vid);
        match self.enforce_borrow_cap(
            &BorrowCapCheckCtx {
                mandate: &active_mandate,
                action_name: ctx.name,
                chain,
                asset,
                amount_val: &amount_val,
                amount_vid,
                action_span: block.ident_span,
            },
            diagnostics,
        ) {
            BorrowCapOutcome::Violated => return,
            BorrowCapOutcome::Unconstrained => {}
            BorrowCapOutcome::Guarded(guard_vid) => inputs.push(guard_vid),
        }

        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let Some(nid) = self.emit_debt_node(
            EmitDebtNodeArgs {
                verb: "borrow",
                name: ctx.name,
                chain,
                backend: ctx.backend,
                batch_id,
                owner,
                protocol,
                market,
                asset,
                direction: DebtDirection::Increase,
                inputs,
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_action_output(ActionOutputSpec {
            verb: "borrow",
            action_name: ctx.name,
            output_name: "borrowed",
            producer: nid,
            ty: IrType::Quantity { asset },
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "borrow",
            action_name: ctx.name,
            output_name: "debt_delta",
            producer: nid,
            ty: IrType::Debt { asset },
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
    }

    fn enforce_borrow_mandate(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        action_name: &str,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ActiveBorrowMandate> {
        let (mandate, m_span) = match self.resolve_governing_mandate(arena, block, diagnostics) {
            MandateLookup::Found(m, sp) => (m, sp),
            MandateLookup::UnknownExplicit | MandateLookup::Ambiguous => return None,
            MandateLookup::NotDeclared => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E5002,
                        format!(
                            "borrow \"{action_name}\" requires an explicit `risk_mandate` permitting borrowing"
                        ),
                    )
                    .with_span(block.ident_span),
                );
                return None;
            }
        };
        match mandate.health.borrow() {
            BorrowAuthority::Forbidden => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E5002,
                        format!(
                            "borrow \"{action_name}\" is forbidden by risk_mandate \"{}\"",
                            mandate.name
                        ),
                    )
                    .with_span(block.ident_span)
                    .with_label(DiagnosticLabel {
                        span: block.ident_span,
                        message: "borrow action disallowed under active mandate".to_owned(),
                        is_primary: true,
                    })
                    .with_label(DiagnosticLabel {
                        span: m_span,
                        message: format!(
                            "mandate \"{}\" sets borrow = \"forbidden\"",
                            mandate.name
                        ),
                        is_primary: false,
                    })
                    .with_help(
                        "explicitly permit borrowing in `risk_mandate { health { borrow = \"permitted\" } }`",
                    ),
                );
                None
            }
            BorrowAuthority::Permitted { cap } => Some(ActiveBorrowMandate {
                name: mandate.name.clone(),
                span: m_span,
                cap,
            }),
        }
    }

    fn enforce_borrow_cap(
        &mut self,
        ctx: &BorrowCapCheckCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> BorrowCapOutcome {
        let Some(cap_qty) = ctx.mandate.cap else {
            return BorrowCapOutcome::Unconstrained;
        };
        if ctx.asset != cap_qty.asset() {
            diagnostics.push(mandate_violation_diag(
                DiagCode::E5002,
                format!(
                    "borrow \"{}\" asset `{}` does not match risk_mandate \"{}\" borrow_cap asset `{}`",
                    ctx.action_name,
                    ctx.asset,
                    ctx.mandate.name,
                    cap_qty.asset()
                ),
                ctx.action_span,
                format!(
                    "borrowed asset `{}` differs from borrow_cap asset `{}`",
                    ctx.asset,
                    cap_qty.asset()
                ),
                ctx.mandate.span,
                &ctx.mandate.name,
            ));
            return BorrowCapOutcome::Violated;
        }

        let cap_key = (ctx.mandate.name.clone(), ctx.asset);
        let prev_const = self
            .borrow_cap_const_totals
            .get(&cap_key)
            .copied()
            .unwrap_or(U256::ZERO);
        let has_prior_sym = self.borrow_cap_sym_totals.contains_key(&cap_key);

        if let Some(ConstValue::Quantity(borrow_qty)) = ctx.amount_val.as_const() {
            if borrow_qty.raw() > cap_qty.raw() {
                diagnostics.push(mandate_violation_diag(
                    DiagCode::E5002,
                    format!(
                        "borrow \"{}\" amount {} exceeds risk_mandate \"{}\" borrow_cap {}",
                        ctx.action_name,
                        borrow_qty.raw(),
                        ctx.mandate.name,
                        cap_qty.raw()
                    ),
                    ctx.amount_val.span,
                    format!("{} exceeds borrow_cap {}", borrow_qty.raw(), cap_qty.raw()),
                    ctx.mandate.span,
                    &ctx.mandate.name,
                ));
                return BorrowCapOutcome::Violated;
            }
            let Some(new_const) = prev_const.checked_add(borrow_qty.raw()) else {
                diagnostics.push(mandate_violation_diag(
                    DiagCode::E5002,
                    format!(
                        "cumulative borrow under risk_mandate \"{}\" overflows U256 against borrow_cap {}",
                        ctx.mandate.name,
                        cap_qty.raw()
                    ),
                    ctx.amount_val.span,
                    "cumulative borrow overflows U256".to_owned(),
                    ctx.mandate.span,
                    &ctx.mandate.name,
                ));
                return BorrowCapOutcome::Violated;
            };
            if new_const > cap_qty.raw() {
                diagnostics.push(mandate_violation_diag(
                    DiagCode::E5002,
                    format!(
                        "cumulative borrow amount {new_const} under risk_mandate \"{}\" exceeds borrow_cap {} (prior {prev_const}, this borrow {})",
                        ctx.mandate.name,
                        cap_qty.raw(),
                        borrow_qty.raw()
                    ),
                    ctx.amount_val.span,
                    format!(
                        "cumulative total {new_const} exceeds borrow_cap {}",
                        cap_qty.raw()
                    ),
                    ctx.mandate.span,
                    &ctx.mandate.name,
                ));
                return BorrowCapOutcome::Violated;
            }
            if !has_prior_sym {
                self.borrow_cap_const_totals.insert(cap_key, new_const);
                return BorrowCapOutcome::Unconstrained;
            }
            self.borrow_cap_const_totals
                .insert(cap_key.clone(), new_const);
        }

        let Some(guard_vid) =
            self.emit_borrow_cap_assertion(ctx, cap_key, prev_const, cap_qty, diagnostics)
        else {
            return BorrowCapOutcome::Violated;
        };
        BorrowCapOutcome::Guarded(guard_vid)
    }

    fn emit_borrow_cap_assertion(
        &mut self,
        ctx: &BorrowCapCheckCtx<'_>,
        cap_key: (String, AssetId),
        prev_const: U256,
        cap_qty: Quantity<AssetId>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ValueId> {
        let running_total_vid =
            if let Some(&prev_sym_vid) = self.borrow_cap_sym_totals.get(&cap_key) {
                self.emit_checked_math_binary_node(
                    EmitCheckedMathBinaryArgs {
                        label: format!("borrow_cap_sum.{}.{}", ctx.mandate.name, ctx.action_name),
                        builtin: "add",
                        lhs: prev_sym_vid,
                        rhs: ctx.amount_vid,
                        chain: ctx.chain,
                        out_ty: IrType::Quantity { asset: ctx.asset },
                        span: ctx.amount_val.span,
                    },
                    diagnostics,
                )?
            } else if prev_const > U256::ZERO && ctx.amount_val.as_const().is_none() {
                let prev_tv = TypedValue::constant(
                    ConstValue::Quantity(Quantity::new(ctx.asset, prev_const)),
                    IrType::Quantity { asset: ctx.asset },
                    ctx.mandate.span,
                );
                let prev_vid = self.materialize_input_value(&prev_tv, ctx.chain, diagnostics)?;
                self.emit_checked_math_binary_node(
                    EmitCheckedMathBinaryArgs {
                        label: format!("borrow_cap_sum.{}.{}", ctx.mandate.name, ctx.action_name),
                        builtin: "add",
                        lhs: prev_vid,
                        rhs: ctx.amount_vid,
                        chain: ctx.chain,
                        out_ty: IrType::Quantity { asset: ctx.asset },
                        span: ctx.amount_val.span,
                    },
                    diagnostics,
                )?
            } else {
                ctx.amount_vid
            };

        let cap_tv = TypedValue::constant(
            ConstValue::Quantity(cap_qty),
            IrType::Quantity {
                asset: cap_qty.asset(),
            },
            ctx.mandate.span,
        );
        let cap_vid = self.materialize_input_value(&cap_tv, ctx.chain, diagnostics)?;
        let assert_vid = self.emit_checked_math_binary_node(
            EmitCheckedMathBinaryArgs {
                label: format!("assert_borrow_cap.{}.{}", ctx.mandate.name, ctx.action_name),
                builtin: "assert_borrow_cap",
                lhs: running_total_vid,
                rhs: cap_vid,
                chain: ctx.chain,
                out_ty: IrType::Quantity { asset: ctx.asset },
                span: ctx.amount_val.span,
            },
            diagnostics,
        )?;
        self.borrow_cap_sym_totals
            .insert(cap_key, running_total_vid);
        Some(assert_vid)
    }

    fn emit_checked_math_binary_node(
        &mut self,
        args: EmitCheckedMathBinaryArgs<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ValueId> {
        let (stage, provenance, lhs_dep, rhs_dep) = {
            let lhs_val = self.graph.get_value(args.lhs)?;
            let rhs_val = self.graph.get_value(args.rhs)?;
            let stage = lhs_val.stage.join(rhs_val.stage);
            let provenance = join_provenance(
                &lhs_val.provenance,
                &rhs_val.provenance,
                args.span,
                diagnostics,
            )?;
            let lhs_dep = (
                lhs_val.producer,
                dep_kind_for_provenance(&lhs_val.provenance),
            );
            let rhs_dep = (
                rhs_val.producer,
                dep_kind_for_provenance(&rhs_val.provenance),
            );
            (stage, provenance, lhs_dep, rhs_dep)
        };
        let availability = provenance.primary_availability();
        let mut inputs = SmallVec::new();
        inputs.push(args.lhs);
        inputs.push(args.rhs);
        let Ok(nid) = self.graph.push_node(IrNode {
            id: NodeId(0),
            label: args.label,
            chain: args.chain,
            op: IrOp::CheckedMath {
                builtin: args.builtin.to_owned(),
            },
            inputs,
            outputs: SmallVec::new(),
            stage,
            availability,
            provenance: provenance.clone(),
            execution_target: None,
            batch_id: provenance.in_tx_batch,
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::PURE),
            custody: None,
            resources: SmallVec::new(),
            entitlements: SmallVec::new(),
            source_span: Some(args.span),
        }) else {
            diagnostics.push(Diagnostic::new(
                DiagCode::E0001,
                "IR arena capacity exceeded",
            ));
            return None;
        };
        for (producer, dep_kind) in [lhs_dep, rhs_dep] {
            let _ = self.graph.push_edge(producer, nid, dep_kind);
        }
        let Ok(out_vid) =
            self.graph
                .push_value_with_provenance(nid, args.out_ty, stage, provenance)
        else {
            diagnostics.push(Diagnostic::new(
                DiagCode::E0001,
                "IR arena capacity exceeded",
            ));
            return None;
        };
        Some(out_vid)
    }

    fn lower_repay(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((protocol, chain, asset, market)) =
            parse_debt_action_target(arena, block, ctx, self.eval_scope(), diagnostics)
        else {
            return;
        };
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, chain).with_protocol(protocol),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let batch_id = self.alloc_batch_id(chain, ctx.explicit_batch.unwrap_or("default"));
        let mut inputs = SmallVec::new();
        if let Some(amount_attr) = arena.find_attr(block, "amount")
            && let Some(val) = self.eval_ssa(arena, amount_attr.value, chain, diagnostics)
        {
            if !check_quantity_asset(&val, asset, block.ident_span, diagnostics) {
                return;
            }
            if !self.check_input_availability(&val, batch_id, ctx, diagnostics) {
                return;
            }
            if let Some(vid) = self.materialize_input_value(&val, chain, diagnostics) {
                inputs.push(vid);
            }
        }

        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let Some(nid) = self.emit_debt_node(
            EmitDebtNodeArgs {
                verb: "repay",
                name: ctx.name,
                chain,
                backend: ctx.backend,
                batch_id,
                owner,
                protocol,
                market,
                asset,
                direction: DebtDirection::Decrease,
                inputs,
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };

        self.register_action_output(ActionOutputSpec {
            verb: "repay",
            action_name: ctx.name,
            output_name: "repaid",
            producer: nid,
            ty: IrType::Quantity { asset },
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
        self.register_action_output(ActionOutputSpec {
            verb: "repay",
            action_name: ctx.name,
            output_name: "remaining_debt",
            producer: nid,
            ty: IrType::Debt { asset },
            availability: Availability::InTx(batch_id),
            receipt_standard: None,
            producer_span: block.span,
        });
    }

    fn emit_debt_node(
        &mut self,
        args: EmitDebtNodeArgs<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<NodeId> {
        let mut resources = SmallVec::new();
        resources.push(ResourceAccess {
            key: ResourceKey::ProtocolRiskAccount {
                chain: args.chain,
                owner: args.owner,
                protocol: args.protocol,
                market: B256::left_padding_from(args.market.as_slice()),
            },
            mode: AccessMode::Write,
        });
        let mut entitlements = SmallVec::new();
        entitlements.push(EntitlementEffect::DebtDelta {
            protocol: args.protocol,
            asset: args.asset,
            direction: args.direction,
        });
        let op = match args.direction {
            DebtDirection::Increase => IrOp::Borrow {
                protocol: args.protocol,
                market: args.market,
                asset: args.asset,
            },
            DebtDirection::Decrease => IrOp::Repay {
                protocol: args.protocol,
                market: args.market,
                asset: args.asset,
            },
        };
        self.emit_action_node(
            EmitActionNodeArgs {
                label: format!("{}.{}", args.verb, args.name),
                chain: args.chain,
                backend: args.backend,
                batch_id: args.batch_id,
                produced_boundary: None,
                op,
                inputs: args.inputs,
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain: args.chain,
                    owner: args.owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources,
                entitlements,
                span: args.span,
            },
            diagnostics,
        )
    }

    fn lower_call(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let has_call = arena.find_attr(block, "call").is_some();
        let raw_attr = arena
            .find_attr(block, "raw_data")
            .or_else(|| arena.find_attr(block, "data"));
        if has_call && let Some(raw) = raw_attr {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1004,
                    format!(
                        "`call \"{}\"` cannot specify both `call` and `raw_data`/`data`",
                        ctx.name
                    ),
                )
                .with_span(raw.span),
            );
            return;
        }
        if has_call {
            self.lower_typed_abi_call(arena, block, ctx, diagnostics);
            return;
        }
        if let Some(raw_attr) = raw_attr {
            self.lower_raw_data_call(arena, block, raw_attr, ctx, diagnostics);
            return;
        }
        diagnostics.push(missing_attr_diag(
            "call` or `raw_data",
            &format!("call \"{}\"", ctx.name),
            block.ident_span,
        ));
    }

    fn lower_typed_abi_call(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((
            scoped_alias,
            method_name,
            contract_chain,
            contract_address,
            batch_id,
            arg_vals,
            resolved,
        )) = self.prepare_typed_abi_call(arena, block, ctx, diagnostics)
        else {
            return;
        };

        let mut inputs: SmallVec<[ValueId; 4]> = SmallVec::new();
        let Some(compiled_args) = self.materialize_abi_call_args(
            &arg_vals,
            &resolved.param_sol_types,
            contract_chain,
            &mut inputs,
            diagnostics,
        ) else {
            return;
        };

        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let mut resources: SmallVec<[ResourceAccess; 4]> = SmallVec::new();
        let Some((native_value, native_value_input)) = self.resolve_call_native_value(
            CallNativeValueCtx {
                chain: contract_chain,
                batch_id,
                owner,
                action: ctx,
                abi_check: Some((method_name.as_str(), resolved.mutability)),
            },
            arena,
            block,
            &mut inputs,
            &mut resources,
            diagnostics,
        ) else {
            return;
        };
        let encoded_calldata =
            encode_static_abi_calldata(resolved.selector, &arg_vals, &resolved.param_sol_types);
        let Some(nid) = self.emit_and_record_contract_call(
            EmitContractCallSpec {
                name: ctx.name,
                chain: contract_chain,
                backend: ctx.backend,
                batch_id,
                owner,
                target: contract_address,
                contract_alias: scoped_alias,
                method_name: Some(method_name),
                selector: Some(resolved.selector),
                native_value,
                native_value_input,
                args: compiled_args,
                encoded_calldata,
                inputs,
                resources,
                span: block.span,
            },
            diagnostics,
        ) else {
            return;
        };
        self.register_typed_abi_call_outputs(
            ctx.name,
            nid,
            batch_id,
            &resolved,
            block.span,
            diagnostics,
        );
    }

    #[expect(
        clippy::type_complexity,
        reason = "internal helper bundling resolved contract call target, batch, args, and ABI signature"
    )]
    fn prepare_typed_abi_call(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(
        String,
        String,
        Chain,
        Address,
        BatchId,
        SmallVec<[TypedValue; 4]>,
        crate::contracts::ResolvedAbiCall,
    )> {
        let (contract_sym, method_sym, name_span, args) =
            self.parse_namespaced_call_attr(arena, block, "call", ctx.name, diagnostics)?;
        let contract_alias = arena.resolve(contract_sym).unwrap_or("");
        let method_name = String::from(arena.resolve(method_sym).unwrap_or(""));
        let (scoped_alias, contract_chain, contract_address) = self
            .resolve_contract_scoped_with_alias(contract_alias)
            .map(|(alias, c)| (alias, c.chain, c.address))?;
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, contract_chain),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return None;
        }
        let batch_id = self.alloc_batch_id(contract_chain, ctx.explicit_batch.unwrap_or("default"));
        let arg_vals =
            self.eval_abi_call_args(arena, args, contract_chain, batch_id, ctx, diagnostics)?;
        let contract = self.resolve_contract_scoped(contract_alias)?;
        let resolved = resolve_abi_call(
            contract,
            method_name.as_str(),
            &arg_vals,
            CallContext::OnchainCall,
            name_span,
            diagnostics,
        )?;
        Some((
            scoped_alias,
            method_name,
            contract_chain,
            contract_address,
            batch_id,
            arg_vals,
            resolved,
        ))
    }

    fn eval_abi_call_args(
        &mut self,
        arena: &AstArena,
        args: crate::ast::RangeSlice,
        chain: Chain,
        batch_id: BatchId,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<SmallVec<[TypedValue; 4]>> {
        let mut arg_vals: SmallVec<[TypedValue; 4]> = SmallVec::new();
        for &arg_id in arena.expr_list(args) {
            let val = self.eval_ssa(arena, arg_id, chain, diagnostics)?;
            if !self.check_input_availability(&val, batch_id, ctx, diagnostics) {
                return None;
            }
            arg_vals.push(val);
        }
        Some(arg_vals)
    }

    fn materialize_abi_call_args(
        &mut self,
        arg_vals: &[TypedValue],
        param_sol_types: &[alloy_dyn_abi::DynSolType],
        chain: Chain,
        inputs: &mut SmallVec<[ValueId; 4]>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<Vec<CompiledCallArg>> {
        let mut compiled_args: Vec<CompiledCallArg> = Vec::with_capacity(arg_vals.len());
        for (val, sol_ty) in arg_vals.iter().zip(param_sol_types.iter()) {
            let vid = self.materialize_input_value(val, chain, diagnostics)?;
            inputs.push(vid);
            compiled_args.push(build_compiled_call_arg(val, sol_ty, vid));
        }
        Some(compiled_args)
    }

    fn emit_and_record_contract_call(
        &mut self,
        spec: EmitContractCallSpec<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<NodeId> {
        let label = format!("call.{}", spec.name);
        let nid = self.emit_action_node(
            EmitActionNodeArgs {
                label: label.clone(),
                chain: spec.chain,
                backend: spec.backend,
                batch_id: spec.batch_id,
                produced_boundary: None,
                op: IrOp::ContractCall {
                    target: spec.target,
                    selector: spec.selector,
                },
                inputs: spec.inputs,
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: Some(CustodyDomain {
                    chain: spec.chain,
                    owner: spec.owner,
                    scope_tag: "eoa".to_owned(),
                }),
                resources: spec.resources,
                entitlements: SmallVec::new(),
                span: spec.span,
            },
            diagnostics,
        )?;
        self.contract_calls.push(CompiledContractCall {
            node_id: nid,
            label,
            chain: spec.chain,
            target: spec.target,
            contract_alias: spec.contract_alias,
            method_name: spec.method_name,
            selector: spec.selector,
            native_value: spec.native_value,
            native_value_input: spec.native_value_input,
            args: spec.args,
            encoded_calldata: spec.encoded_calldata,
        });
        Some(nid)
    }

    fn resolve_call_native_value(
        &mut self,
        val_ctx: CallNativeValueCtx<'_>,
        arena: &AstArena,
        block: &BlockNode,
        inputs: &mut SmallVec<[ValueId; 4]>,
        resources: &mut SmallVec<[ResourceAccess; 4]>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(U256, Option<ValueId>)> {
        let Some(val_attr) = arena.find_attr(block, "value") else {
            return Some((U256::ZERO, None));
        };
        let val = self.eval_ssa(arena, val_attr.value, val_ctx.chain, diagnostics)?;
        let valid_type = !is_descriptor_ref(&val)
            && match val.ty {
                IrType::Uint256 => true,
                IrType::Quantity { asset } => asset == AssetId::native(val_ctx.chain),
                _ => false,
            };
        if !valid_type {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`value` on `call \"{}\"` must evaluate to `Uint256` or native `Quantity` on `{}`, got `{:?}`",
                        val_ctx.action.name, val_ctx.chain, val.ty
                    ),
                )
                .with_span(val.span),
            );
            return None;
        }
        let const_wei = match val.as_const() {
            Some(ConstValue::Uint256(u)) => *u,
            Some(ConstValue::Quantity(q)) => q.raw(),
            _ => U256::ZERO,
        };
        if let Some((method, mutability)) = val_ctx.abi_check
            && mutability != StateMutability::Payable
            && (!const_wei.is_zero() || val.as_const().is_none())
        {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "cannot attach native ETH `value` to non-payable ABI method `{method}` on `call \"{}\"`",
                        val_ctx.action.name
                    ),
                )
                .with_span(val.span),
            );
            return None;
        }
        if !self.check_input_availability(&val, val_ctx.batch_id, val_ctx.action, diagnostics) {
            return None;
        }
        let vid = self.materialize_input_value(&val, val_ctx.chain, diagnostics);
        if let Some(id) = vid {
            inputs.push(id);
        }
        if !const_wei.is_zero() || val.as_const().is_none() {
            resources.push(ResourceAccess {
                key: ResourceKey::WalletBalance {
                    chain: val_ctx.chain,
                    owner: val_ctx.owner,
                    asset: AssetId::native(val_ctx.chain),
                },
                mode: AccessMode::Write,
            });
        }
        Some((const_wei, vid))
    }

    fn register_typed_abi_call_outputs(
        &mut self,
        action_name: &str,
        nid: NodeId,
        batch_id: BatchId,
        resolved: &crate::contracts::ResolvedAbiCall,
        span: SourceSpan,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        for (idx, ((&out_ty, out_name), out_sol_ty)) in resolved
            .outputs
            .iter()
            .zip(resolved.output_names.iter())
            .zip(resolved.output_sol_types.iter())
            .enumerate()
        {
            let Ok(slot_idx) = u16::try_from(idx) else {
                diagnostics.push(Diagnostic::new(
                    DiagCode::E0001,
                    "ABI output count exceeds u16::MAX",
                ));
                return;
            };
            let alias_opt = (!out_name.is_empty()).then_some(out_name.as_str());
            let sol_sig = out_sol_ty.sol_type_name().into_owned();
            let prov = AvailabilityProvenance::in_tx(batch_id);
            let Ok(vid) = self.graph.push_abi_output_typed(
                nid,
                slot_idx,
                alias_opt,
                out_ty,
                Some(sol_sig.as_str()),
                Stage::Transaction,
                prov.clone(),
            ) else {
                diagnostics.push(Diagnostic::new(
                    DiagCode::E0001,
                    "IR arena capacity exceeded while registering ABI output slot",
                ));
                return;
            };
            let slot = ActionOutputSlot {
                value_id: vid,
                ty: out_ty,
                abi_type: Some(sol_sig),
                stage: Stage::Transaction,
                availability: Availability::InTx(batch_id),
                provenance: prov,
                receipt_standard: None,
                producer_span: span,
            };
            let idx_key = idx.to_string();
            if let Some(name) = alias_opt
                && name != idx_key
            {
                self.insert_action_output_slot("call", action_name, name, slot.clone());
            }
            self.insert_action_output_slot("call", action_name, &idx_key, slot);
        }
    }

    fn lower_raw_data_call(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        raw_attr: &crate::ast::AttrNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let allowed_by_mandate = match self.resolve_governing_mandate(arena, block, diagnostics) {
            MandateLookup::Found(m, _) => m.raw_calldata == RawCalldataPolicy::Allowed,
            MandateLookup::UnknownExplicit | MandateLookup::Ambiguous => return,
            MandateLookup::NotDeclared => false,
        };
        if !allowed_by_mandate {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E5005,
                    format!(
                        "raw calldata on `call \"{}\"` is disallowed by RiskMandate (set `allow_raw_calldata = true`)",
                        ctx.name
                    ),
                )
                .with_span(raw_attr.span),
            );
            return;
        }
        let Some((scoped_alias, contract_chain, contract_address)) =
            self.resolve_raw_call_contract(arena, block, raw_attr.span, ctx.name, diagnostics)
        else {
            return;
        };
        if matches!(
            self.enforce_action_mandate(
                arena,
                block,
                ActionMandateCheck::new(ctx.verb, ctx.name, contract_chain),
                diagnostics,
            ),
            MandateCheckOutcome::Denied
        ) {
            return;
        }
        let Some(data_val) = self.eval_ssa(arena, raw_attr.value, contract_chain, diagnostics)
        else {
            return;
        };
        if !validate_raw_calldata_value(&data_val, ctx.name, diagnostics) {
            return;
        }
        let batch_id = self.alloc_batch_id(contract_chain, ctx.explicit_batch.unwrap_or("default"));
        if !self.check_input_availability(&data_val, batch_id, ctx, diagnostics) {
            return;
        }
        let mut inputs = SmallVec::new();
        if let Some(vid) = self.materialize_input_value(&data_val, contract_chain, diagnostics) {
            inputs.push(vid);
        }
        let owner = self.workspace.default_owner.unwrap_or(Address::ZERO);
        let mut resources: SmallVec<[ResourceAccess; 4]> = SmallVec::new();
        let Some((native_value, native_value_input)) = self.resolve_call_native_value(
            CallNativeValueCtx {
                chain: contract_chain,
                batch_id,
                owner,
                action: ctx,
                abi_check: None,
            },
            arena,
            block,
            &mut inputs,
            &mut resources,
            diagnostics,
        ) else {
            return;
        };
        let raw_calldata = match data_val.as_const() {
            Some(ConstValue::Bytes(b)) => Some(b.to_vec()),
            _ => None,
        };
        let spec = EmitContractCallSpec {
            name: ctx.name,
            chain: contract_chain,
            backend: ctx.backend,
            batch_id,
            owner,
            target: contract_address,
            contract_alias: scoped_alias,
            method_name: None,
            selector: None,
            native_value,
            native_value_input,
            args: Vec::new(),
            encoded_calldata: raw_calldata,
            inputs,
            resources,
            span: block.span,
        };
        let _ = self.emit_and_record_contract_call(spec, diagnostics);
    }

    fn resolve_raw_call_contract(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        raw_span: SourceSpan,
        action_name: &str,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(String, Chain, Address)> {
        let Some((c_alias, c_sp)) =
            attr_string(arena, block, "contract", self.eval_scope(), diagnostics)
        else {
            diagnostics.push(missing_attr_diag(
                "contract",
                &format!("call \"{action_name}\""),
                block.ident_span,
            ));
            return None;
        };
        let Some((scoped_alias, contract)) = self.resolve_contract_scoped_with_alias(&c_alias)
        else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2002, format!("unknown contract `{c_alias}`"))
                    .with_span(c_sp),
            );
            return None;
        };
        let contract_allows_raw = matches!(
            contract.source,
            ContractSource::RawBytecode {
                allow_raw_calldata: true,
                ..
            }
        );
        if !contract_allows_raw {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E5005,
                    format!("contract `{c_alias}` does not enable `allow_raw_calldata = true`"),
                )
                .with_span(raw_span),
            );
            return None;
        }
        Some((scoped_alias, contract.chain, contract.address))
    }

    fn compile_output_block(
        &mut self,
        arena: &AstArena,
        block: &BlockNode,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some((raw_name, label_span)) =
            require_single_label(arena, block, "output", diagnostics)
        else {
            return;
        };
        let name = prefix_name(self.active_prefix.as_deref(), raw_name);
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::Named {
                kind: "output",
                name: &name,
            },
            allowed_attrs_for_block(BlockKind::Output),
            diagnostics,
        );
        if let Some(prev) = self.outputs.get(&name) {
            diagnostics.push(duplicate_decl_diag("output", &name, label_span, prev.span));
            return;
        }
        if let Some(val_attr) = arena.find_attr(block, "value") {
            let default_chain = self.default_chain();
            let description =
                attr_string(arena, block, "description", self.eval_scope(), diagnostics)
                    .map(|(s, _)| s);
            if let Some(evaluated) =
                self.eval_ssa(arena, val_attr.value, default_chain, diagnostics)
            {
                let const_value = match evaluated.payload {
                    EvalPayload::Const(c) => Some(c),
                    EvalPayload::ParamHole { .. } | EvalPayload::Symbolic { .. } => None,
                };
                let out_name = String::from(name.as_str());
                let _ = self.outputs.insert(
                    name,
                    CompiledOutput {
                        name: out_name,
                        description,
                        ty: evaluated.ty,
                        const_value,
                        span: block.span,
                    },
                );
            }
        } else {
            diagnostics.push(missing_attr_diag(
                "value",
                &format!("output \"{name}\""),
                block.ident_span,
            ));
        }
    }

    /// Enforces the closed availability lattice (`Const`, `Snapshot`, `InTx`, `AfterReceipt`):
    /// - Rejects `AfterReceipt` values consumed inside an atomic in-tx batch (`E4007`)!
    /// - Rejects `InTx(batch_a)` consumed inside a different `batch_b` or different chain (`E4007`)!
    /// - Rejects `InTx` runtime wiring when selected backend lacks `RUNTIME_RETURN_WIRING` (`E4005`)!
    fn check_input_availability(
        &self,
        val: &TypedValue,
        consumer_batch: BatchId,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        if let Some(src_batch) = val.provenance.in_tx_batch {
            if src_batch != consumer_batch {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E4007,
                        format!(
                            "{} \"{}\" (batch {:?}) cannot consume InTx return value from distinct batch {:?}",
                            ctx.verb, ctx.name, consumer_batch, src_batch
                        ),
                    )
                    .with_span(val.span)
                    .with_label(DiagnosticLabel {
                        span: val.span,
                        message: "InTx return values are only consumable inside the same atomic batch"
                            .to_owned(),
                        is_primary: true,
                    })
                    .with_help(
                        "place both actions in the same atomic batch or separate them across a receipt boundary",
                    ),
                );
                return false;
            }
            let caps = backend_capabilities(ctx.backend);
            if !caps.flags.contains(BackendCapFlags::RUNTIME_RETURN_WIRING) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E4005,
                        format!(
                            "backend `{:?}` on {} \"{}\" does not support InTx runtime return-value wiring",
                            ctx.backend, ctx.verb, ctx.name
                        ),
                    )
                    .with_span(val.span)
                    .with_help(
                        "switch backend to `weiroll` or `makina`, or separate across a receipt barrier",
                    ),
                );
                return false;
            }
        }

        // Check EVERY required receipt/async boundary in the full provenance union so operand
        // ordering can never hide a same-batch AfterReceipt violation.
        for &boundary in val.provenance.required_boundaries() {
            let producer_batch = self.boundary_producer_batch.get(&boundary).copied();
            if producer_batch == Some(consumer_batch) {
                let mut diag = Diagnostic::new(
                    DiagCode::E4007,
                    format!(
                        "{} \"{}\" cannot consume `AfterReceipt` value inside an atomic in-tx batch",
                        ctx.verb, ctx.name
                    ),
                )
                .with_span(val.span)
                .with_label(DiagnosticLabel {
                    span: val.span,
                    message: "AfterReceipt value (event log / balance delta / bridge delivery) is unavailable in-tx"
                        .to_owned(),
                    is_primary: true,
                })
                .with_help(
                    "consume direct `InTx` call return outputs inside an atomic batch, or split the consumer into a post-receipt wave",
                );
                if let EvalPayload::Symbolic {
                    producer_span: Some(ps),
                    ..
                } = val.payload
                {
                    diag = diag.with_label(DiagnosticLabel {
                        span: ps,
                        message: "AfterReceipt boundary produced here".to_owned(),
                        is_primary: false,
                    });
                }
                diagnostics.push(diag);
                return false;
            }
        }

        true
    }

    fn materialize_input_value(
        &mut self,
        val: &TypedValue,
        chain: Chain,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ValueId> {
        materialize_value_in_graph(&mut self.graph, val, chain, diagnostics)
    }

    fn emit_action_node(
        &mut self,
        args: EmitActionNodeArgs,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<NodeId> {
        let mut node_prov = AvailabilityProvenance::in_tx(args.batch_id);
        let mut edge_deps: SmallVec<[(NodeId, DependencyKind); 4]> = SmallVec::new();
        for &vid in &args.inputs {
            if let Some(v) = self.graph.get_value(vid) {
                if let Err(err) = node_prov.merge_from(&v.provenance) {
                    diagnostics.push(
                        Diagnostic::new(DiagCode::E4007, err.to_string()).with_span(args.span),
                    );
                    return None;
                }
                edge_deps.push((v.producer, dep_kind_for_provenance(&v.provenance)));
            }
        }

        let Ok(nid) = self.graph.push_node(IrNode {
            id: NodeId(0),
            label: args.label,
            chain: args.chain,
            op: args.op,
            inputs: args.inputs,
            outputs: SmallVec::new(),
            stage: Stage::Transaction,
            availability: Availability::InTx(args.batch_id),
            provenance: node_prov,
            execution_target: Some(args.backend),
            batch_id: Some(args.batch_id),
            produced_boundary: args.produced_boundary,
            effects: args.effects,
            custody: args.custody,
            resources: args.resources,
            entitlements: args.entitlements,
            source_span: Some(args.span),
        }) else {
            diagnostics.push(Diagnostic::new(
                DiagCode::E0001,
                "IR arena capacity exceeded",
            ));
            return None;
        };

        self.node_batch_map.insert(nid, args.batch_id);

        for (producer, dep_kind) in edge_deps {
            let _ = self.graph.push_edge(producer, nid, dep_kind);
        }
        Some(nid)
    }

    fn register_action_output(&mut self, spec: ActionOutputSpec<'_>) {
        self.register_action_output_aliases(spec, &[]);
    }

    fn register_action_output_aliases(
        &mut self,
        spec: ActionOutputSpec<'_>,
        extra_aliases: &[&str],
    ) {
        let prov = AvailabilityProvenance::from_availability(spec.availability);
        if let Ok(vid) = self.graph.push_value_with_provenance(
            spec.producer,
            spec.ty,
            spec.availability.stage(),
            prov.clone(),
        ) {
            let slot = ActionOutputSlot {
                value_id: vid,
                ty: spec.ty,
                abi_type: None,
                stage: spec.availability.stage(),
                availability: spec.availability,
                provenance: prov,
                receipt_standard: spec.receipt_standard,
                producer_span: spec.producer_span,
            };
            for &alias in extra_aliases {
                if !alias.is_empty() && alias != spec.output_name {
                    self.insert_action_output_slot(
                        spec.verb,
                        spec.action_name,
                        alias,
                        slot.clone(),
                    );
                }
            }
            self.insert_action_output_slot(spec.verb, spec.action_name, spec.output_name, slot);
        }
    }

    fn insert_action_output_slot(
        &mut self,
        verb: &'static str,
        action_name: &str,
        output_name: &str,
        slot: ActionOutputSlot,
    ) {
        if let Some((_, outputs)) = self.action_output_index.get_mut(action_name) {
            outputs.insert(output_name.to_owned(), slot);
        } else {
            let mut outputs = BTreeMap::new();
            outputs.insert(output_name.to_owned(), slot);
            self.action_output_index
                .insert(action_name.to_owned(), (verb, outputs));
        }
    }

    fn resolve_required_position(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        ctx: &ActionBuildCtx<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<PositionView> {
        let Some(pos_attr) = arena.find_attr(block, "position") else {
            diagnostics.push(missing_attr_diag(
                "position",
                &format!("{} \"{}\"", ctx.verb, ctx.name),
                block.ident_span,
            ));
            return None;
        };
        let (p_name, sp) =
            extract_position_ref_name(arena, pos_attr.value, self.eval_scope(), diagnostics)?;
        let Some(pos) = self.resolve_position_view_scoped(&p_name) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2002,
                    format!(
                        "{} \"{}\" references unknown position `{p_name}`",
                        ctx.verb, ctx.name
                    ),
                )
                .with_span(sp),
            );
            return None;
        };
        Some(pos)
    }

    fn resolve_governing_mandate(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> MandateLookup<'_> {
        if arena.find_attr(block, "mandate").is_some() {
            let Some((m_name, sp)) =
                attr_string(arena, block, "mandate", self.eval_scope(), diagnostics)
            else {
                return MandateLookup::UnknownExplicit;
            };
            let Some(m) = self.mandates.get(&m_name) else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E2002,
                        format!("unknown `risk_mandate` reference `{m_name}`"),
                    )
                    .with_span(sp),
                );
                return MandateLookup::UnknownExplicit;
            };
            let m_sp = self.mandate_spans.get(&m_name).copied().unwrap_or(sp);
            return MandateLookup::Found(m, m_sp);
        }
        if self.mandates.is_empty() {
            return MandateLookup::NotDeclared;
        }
        // If exactly one risk_mandate is declared in the document, it governs all actions.
        if self.mandates.len() == 1
            && let Some((name, mandate)) = self.mandates.iter().next()
        {
            let m_sp = self
                .mandate_spans
                .get(name)
                .copied()
                .unwrap_or(block.ident_span);
            return MandateLookup::Found(mandate, m_sp);
        }
        let names = self
            .mandates
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E5002,
                format!(
                    "ambiguous governing `risk_mandate`: {} mandates are declared ({names}); specify `mandate = \"<name>\"` explicitly",
                    self.mandates.len()
                ),
            )
            .with_span(block.ident_span)
            .with_help("add `mandate = \"<mandate_name>\"` to this action block"),
        );
        MandateLookup::Ambiguous
    }

    /// Enforces governing [`RiskMandate`] chain allowlist (`E5002`), protocol allowlist (`E5002`),
    /// and maximum slippage cap (`E5001`) on an action block.
    fn enforce_action_mandate(
        &self,
        arena: &AstArena,
        block: &BlockNode,
        check: ActionMandateCheck<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> MandateCheckOutcome {
        let (mandate, m_span) = match self.resolve_governing_mandate(arena, block, diagnostics) {
            MandateLookup::Found(m, sp) => (m, sp),
            MandateLookup::NotDeclared => {
                return MandateCheckOutcome::Allowed {
                    max_slippage_bps: None,
                };
            }
            MandateLookup::UnknownExplicit | MandateLookup::Ambiguous => {
                return MandateCheckOutcome::Denied;
            }
        };

        let chain_ok = if !mandate.chains.is_empty() && !mandate.chains.contains(&check.chain) {
            diagnostics.push(mandate_violation_diag(
                DiagCode::E5002,
                format!(
                    "{} \"{}\" targets chain `{}`, which is outside risk_mandate \"{}\" chain allowlist",
                    check.verb, check.name, check.chain, mandate.name
                ),
                block.ident_span,
                format!("chain `{}` disallowed by mandate", check.chain),
                m_span,
                &mandate.name,
            ));
            false
        } else {
            true
        };

        let proto_ok = self.check_mandate_protocol_allowlist(
            mandate,
            m_span,
            block.ident_span,
            check,
            diagnostics,
        );

        let slip_ok = if let Some(slip) = check.slippage_bps
            && slip > mandate.max_slippage_bps.raw()
        {
            let slip_sp = check.slippage_span.unwrap_or(block.ident_span);
            diagnostics.push(mandate_violation_diag(
                DiagCode::E5001,
                format!(
                    "{} \"{}\" slippage {slip} bps exceeds risk_mandate \"{}\" max_slippage_bps ({} bps)",
                    check.verb,
                    check.name,
                    mandate.name,
                    mandate.max_slippage_bps.raw()
                ),
                slip_sp,
                format!(
                    "{slip} bps exceeds mandate ceiling {}",
                    mandate.max_slippage_bps.raw()
                ),
                m_span,
                &mandate.name,
            ));
            false
        } else {
            true
        };

        if chain_ok && proto_ok && slip_ok {
            MandateCheckOutcome::Allowed {
                max_slippage_bps: Some(mandate.max_slippage_bps.raw()),
            }
        } else {
            MandateCheckOutcome::Denied
        }
    }

    fn check_mandate_protocol_allowlist(
        &self,
        mandate: &RiskMandate,
        m_span: SourceSpan,
        ident_span: SourceSpan,
        check: ActionMandateCheck<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        let custom_allow = self.mandate_custom_protocols.get(&mandate.name);
        let restricts =
            !mandate.protocols.is_empty() || custom_allow.is_some_and(|s| !s.is_empty());
        if !restricts {
            return true;
        }
        if let Some(proto) = check.protocol {
            if mandate.protocols.contains(&proto) {
                return true;
            }
            diagnostics.push(mandate_violation_diag(
                DiagCode::E5002,
                format!(
                    "{} \"{}\" uses protocol `{}`, which is outside risk_mandate \"{}\" protocol allowlist",
                    check.verb, check.name, proto, mandate.name
                ),
                ident_span,
                format!("protocol `{proto}` disallowed by mandate"),
                m_span,
                &mandate.name,
            ));
            return false;
        }
        if let Some(slug) = check.protocol_slug {
            if custom_allow.is_some_and(|s| s.contains(slug)) {
                return true;
            }
            diagnostics.push(mandate_violation_diag(
                DiagCode::E5002,
                format!(
                    "{} \"{}\" uses custom protocol `{slug}`, which is outside risk_mandate \"{}\" protocol allowlist",
                    check.verb, check.name, mandate.name
                ),
                ident_span,
                format!("protocol `{slug}` disallowed by mandate"),
                m_span,
                &mandate.name,
            ));
            return false;
        }
        true
    }
}

fn mandate_violation_diag(
    code: DiagCode,
    message: String,
    primary_span: SourceSpan,
    primary_label: String,
    mandate_span: SourceSpan,
    mandate_name: &str,
) -> Diagnostic {
    Diagnostic::new(code, message)
        .with_span(primary_span)
        .with_label(DiagnosticLabel {
            span: primary_span,
            message: primary_label,
            is_primary: true,
        })
        .with_label(DiagnosticLabel {
            span: mandate_span,
            message: format!("risk_mandate \"{mandate_name}\" declared here"),
            is_primary: false,
        })
}

#[derive(Clone, Copy)]
enum MandateCheckOutcome {
    Allowed { max_slippage_bps: Option<u32> },
    Denied,
}

struct PendingLocal {
    arena_idx: usize,
    expr_id: ExprId,
    key_span: SourceSpan,
    param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
}

fn collect_pending_locals(
    arenas: &[ModuleArena],
    blocks: &[ScheduledBlock],
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<String, PendingLocal> {
    let mut pending: BTreeMap<String, PendingLocal> = BTreeMap::new();
    for sb in blocks {
        let Some(arena) = arenas.get(sb.arena_idx) else {
            continue;
        };
        let Some(block) = arena.get_block(sb.block_id) else {
            continue;
        };
        if block.kind != BlockKind::Locals {
            continue;
        }
        for &attr_id in arena.child_attrs(block.attrs) {
            let Some(attr) = arena.get_attr(attr_id) else {
                continue;
            };
            let raw_key = arena.resolve(attr.key).unwrap_or("");
            let name = prefix_name(sb.instance_prefix.as_deref(), raw_key);
            if let Some(prev) = pending.get(&name) {
                diagnostics.push(duplicate_decl_diag(
                    "local",
                    &name,
                    attr.key_span,
                    prev.key_span,
                ));
                continue;
            }
            pending.insert(
                name,
                PendingLocal {
                    arena_idx: sb.arena_idx,
                    expr_id: attr.value,
                    key_span: attr.key_span,
                    param_bindings: sb.param_bindings.as_ref().map(Arc::clone),
                },
            );
        }
    }
    pending
}

fn deposit_receipt_and_entitlements(
    pos_opt: Option<PositionView>,
    action_name: &str,
    chain: Chain,
    owner: Address,
    protocol: ProtocolId,
) -> (AssetId, ReceiptStandard, SmallVec<[EntitlementEffect; 2]>) {
    let receipt_asset = pos_opt.map_or_else(|| AssetId::native(chain), |p| p.receipt_asset);
    let receipt_std = pos_opt.map_or_else(
        || default_receipt_standard_for_protocol(protocol),
        |p| p.receipt_standard,
    );
    let custody_root = pos_opt.map_or_else(
        || compute_custody_root(action_name, chain, owner, receipt_asset),
        |p| p.custody_root,
    );
    let mut entitlements = SmallVec::new();
    entitlements.push(EntitlementEffect::Acquire {
        custody_root,
        asset: receipt_asset,
        standard: receipt_std,
    });
    (receipt_asset, receipt_std, entitlements)
}

enum MandateLookup<'m> {
    Found(&'m RiskMandate, SourceSpan),
    NotDeclared,
    UnknownExplicit,
    Ambiguous,
}

struct ActiveBorrowMandate {
    name: String,
    span: SourceSpan,
    cap: Option<Quantity<AssetId>>,
}

struct BorrowCapCheckCtx<'a> {
    mandate: &'a ActiveBorrowMandate,
    action_name: &'a str,
    chain: Chain,
    asset: AssetId,
    amount_val: &'a TypedValue,
    amount_vid: ValueId,
    action_span: SourceSpan,
}

enum BorrowCapOutcome {
    Unconstrained,
    Guarded(ValueId),
    Violated,
}

enum BorrowCapParse {
    Absent,
    Valid(Quantity<AssetId>, SourceSpan),
    Invalid,
}

struct EmitCheckedMathBinaryArgs<'a> {
    label: String,
    builtin: &'a str,
    lhs: ValueId,
    rhs: ValueId,
    chain: Chain,
    out_ty: IrType,
    span: SourceSpan,
}

#[derive(Clone, Copy)]
struct CallNativeValueCtx<'a> {
    chain: Chain,
    batch_id: BatchId,
    owner: Address,
    action: &'a ActionBuildCtx<'a>,
    abi_check: Option<(&'a str, StateMutability)>,
}

struct EmitContractCallSpec<'a> {
    name: &'a str,
    chain: Chain,
    backend: ExecutionTarget,
    batch_id: BatchId,
    owner: Address,
    target: Address,
    contract_alias: String,
    method_name: Option<String>,
    selector: Option<[u8; 4]>,
    native_value: U256,
    native_value_input: Option<ValueId>,
    args: Vec<CompiledCallArg>,
    encoded_calldata: Option<Vec<u8>>,
    inputs: SmallVec<[ValueId; 4]>,
    resources: SmallVec<[ResourceAccess; 4]>,
    span: SourceSpan,
}

struct ResolvedActionProtocol {
    builtin: Option<ProtocolId>,
    slug: Option<String>,
    requires_fungible_input: bool,
}

#[derive(Clone, Copy)]
struct ActionMandateCheck<'a> {
    verb: &'static str,
    name: &'a str,
    chain: Chain,
    protocol: Option<ProtocolId>,
    protocol_slug: Option<&'a str>,
    slippage_bps: Option<u32>,
    slippage_span: Option<SourceSpan>,
}

impl<'a> ActionMandateCheck<'a> {
    const fn new(verb: &'static str, name: &'a str, chain: Chain) -> Self {
        Self {
            verb,
            name,
            chain,
            protocol: None,
            protocol_slug: None,
            slippage_bps: None,
            slippage_span: None,
        }
    }

    const fn with_protocol(mut self, protocol: ProtocolId) -> Self {
        self.protocol = Some(protocol);
        self
    }

    fn with_resolved_protocol(mut self, resolved: &'a ResolvedActionProtocol) -> Self {
        self.protocol = resolved.builtin;
        self.protocol_slug = resolved.slug.as_deref();
        self
    }

    const fn with_slippage(mut self, slip: Option<(Bps, SourceSpan)>) -> Self {
        if let Some((b, sp)) = slip {
            self.slippage_bps = Some(b.raw());
            self.slippage_span = Some(sp);
        }
        self
    }
}

struct ActionBuildCtx<'a> {
    verb: &'static str,
    name: &'a str,
    backend: ExecutionTarget,
    explicit_batch: Option<&'a str>,
}

#[derive(Clone, Copy)]
struct ActionOutputSpec<'a> {
    verb: &'static str,
    action_name: &'a str,
    output_name: &'a str,
    producer: NodeId,
    ty: IrType,
    availability: Availability,
    receipt_standard: Option<ReceiptStandard>,
    producer_span: SourceSpan,
}

#[derive(Clone, Copy)]
struct DepositOutputsSpec<'a> {
    name: &'a str,
    nid: NodeId,
    chain: Chain,
    batch_id: BatchId,
    receipt_asset: AssetId,
    receipt_std: ReceiptStandard,
    span: SourceSpan,
}

fn resolve_claim_output_type(
    arena: &AstArena,
    block: &BlockNode,
    chain: Chain,
    action_name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<IrType> {
    let has_reward_asset = arena.find_attr(block, "reward_asset").is_some();
    let has_asset = arena.find_attr(block, "asset").is_some();
    let has_reward_assets = arena.find_attr(block, "reward_assets").is_some();
    let count = u8::from(has_reward_asset) + u8::from(has_asset) + u8::from(has_reward_assets);
    if count > 1 {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                format!(
                    "claim \"{action_name}\" cannot specify more than one of `reward_asset`, `asset`, and `reward_assets`"
                ),
            )
            .with_span(block.ident_span),
        );
        return None;
    }

    if let Some(key) = if has_reward_asset {
        Some("reward_asset")
    } else if has_asset {
        Some("asset")
    } else {
        None
    } {
        let (asset_id, _) = resolve_asset_attr(arena, block, key, scope, diagnostics)?;
        if asset_id.chain != chain {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3020,
                    format!(
                        "claim \"{action_name}\" is on chain `{chain}`, but `{key}` `{asset_id}` lives on `{}`",
                        asset_id.chain
                    ),
                )
                .with_span(block.span),
            );
            return None;
        }
        return Some(IrType::Quantity { asset: asset_id });
    }

    if let Some(list_attr) = arena.find_attr(block, "reward_assets") {
        let val = eval_expr_in_scope(arena, list_attr.value, scope, diagnostics)?;
        let Some(ConstValue::List(items)) = val.as_const() else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`reward_assets` on claim \"{action_name}\" must be a list of `asset.<name>` references"
                    ),
                )
                .with_span(val.span),
            );
            return None;
        };
        let mut resolved_assets: SmallVec<[AssetId; 2]> = SmallVec::new();
        for item in items {
            let asset_id = match item {
                ConstValue::AssetRef { asset_id, .. } => *asset_id,
                ConstValue::PositionRef { receipt_asset, .. } => *receipt_asset,
                _ => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            format!(
                                "each entry of `reward_assets` on claim \"{action_name}\" must be an `asset.<name>` reference"
                            ),
                        )
                        .with_span(val.span),
                    );
                    return None;
                }
            };
            if asset_id.chain != chain {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3020,
                        format!(
                            "claim \"{action_name}\" is on chain `{chain}`, but reward asset `{asset_id}` lives on `{}`",
                            asset_id.chain
                        ),
                    )
                    .with_span(val.span),
                );
                return None;
            }
            resolved_assets.push(asset_id);
        }
        if let [single] = resolved_assets.as_slice() {
            return Some(IrType::Quantity { asset: *single });
        }
        return Some(IrType::Uint256);
    }

    Some(IrType::Uint256)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssetDeclMode {
    Native,
    Token,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkspacePresence {
    Unseen,
    Seen,
}

struct RawPosition {
    name: String,
    parent_ref: Option<(String, Option<String>, Option<String>, SourceSpan)>,
    chain: Chain,
    owner: Address,
    protocol: Option<ProtocolId>,
    protocol_slug: Option<String>,
    underlying_protocol: Option<ProtocolId>,
    base_currency: AssetId,
    layer_kind: String,
    receipt_standard: ReceiptStandard,
    receipt_asset: AssetId,
    pool_address: Option<Address>,
    pool_id: Option<B256>,
    span: SourceSpan,
}

struct EmitReadNodeArgs {
    name: String,
    chain: Chain,
    target: Address,
    selector: [u8; 4],
    max_staleness: u64,
    out_ty: IrType,
    out_abi_type: Option<String>,
    input_vids: SmallVec<[ValueId; 4]>,
    span: SourceSpan,
}

struct BridgeEndpoints {
    src_chain: Chain,
    dst_chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
}

struct DepositInputCtx<'a> {
    chain: Chain,
    requires_fungible_input: bool,
    protocol_label: &'a str,
    owner: Address,
    target_addr: Address,
    batch_id: BatchId,
    action: &'a ActionBuildCtx<'a>,
    ident_span: SourceSpan,
}

struct EmitDebtNodeArgs<'a> {
    verb: &'static str,
    name: &'a str,
    chain: Chain,
    backend: ExecutionTarget,
    batch_id: BatchId,
    owner: Address,
    protocol: ProtocolId,
    market: Address,
    asset: AssetId,
    direction: DebtDirection,
    inputs: SmallVec<[ValueId; 4]>,
    span: SourceSpan,
}

struct EmitActionNodeArgs {
    label: String,
    chain: Chain,
    backend: ExecutionTarget,
    batch_id: BatchId,
    produced_boundary: Option<BoundaryId>,
    op: IrOp,
    inputs: SmallVec<[ValueId; 4]>,
    effects: EffectSet,
    custody: Option<CustodyDomain>,
    resources: SmallVec<[ResourceAccess; 4]>,
    entitlements: SmallVec<[EntitlementEffect; 2]>,
    span: SourceSpan,
}

fn position_target_address(pos_opt: Option<PositionView>) -> Address {
    pos_opt
        .and_then(|p| {
            p.pool_address.or(match p.receipt_asset.kind {
                AssetKind::Erc20(a) => Some(a),
                AssetKind::Native => None,
            })
        })
        .unwrap_or(Address::ZERO)
}

fn prefix_name(prefix: Option<&str>, raw: &str) -> String {
    prefix.map_or_else(|| raw.to_owned(), |p| format!("{p}_{raw}"))
}

fn parse_asset_decimals(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<u8> {
    attr_u64(arena, block, "decimals", scope, diagnostics).and_then(|(n, sp)| {
        if n <= 77 {
            u8::try_from(n).ok()
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("asset \"{name}\" decimals `{n}` exceeds safe U256 range 0..=77"),
                )
                .with_span(sp),
            );
            None
        }
    })
}

fn parse_asset_address(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    let a = arena.find_attr(block, "address")?;
    let v = eval_expr_in_scope(arena, a.value, scope, diagnostics)?;
    match v.as_const() {
        Some(ConstValue::Address(addr)) => Some(*addr),
        Some(ConstValue::String(s)) => parse_checked_address(s, v.span, diagnostics),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`asset.address` must be an EIP-55 address string",
                )
                .with_span(v.span),
            );
            None
        }
    }
}

fn validate_asset_required_attrs(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    mode: AssetDeclMode,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let has_addr = arena.find_attr(block, "address").is_some();
    if mode == AssetDeclMode::Native && has_addr {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1004,
                format!("asset \"{name}\" cannot specify both `native = true` and `address`"),
            )
            .with_span(block.span),
        );
        return false;
    }
    if mode == AssetDeclMode::Token && !has_addr {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!(
                    "asset \"{name}\" requires either `native = true` or `address = \"0x...\"`"
                ),
            )
            .with_span(block.ident_span),
        );
        return false;
    }
    if arena.find_attr(block, "chain").is_none() {
        diagnostics.push(missing_attr_diag(
            "chain",
            &format!("asset \"{name}\""),
            block.ident_span,
        ));
    }
    if arena.find_attr(block, "decimals").is_none() {
        diagnostics.push(missing_attr_diag(
            "decimals",
            &format!("asset \"{name}\""),
            block.ident_span,
        ));
    }
    true
}

fn parse_optional_address_attr(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    match val.as_const() {
        Some(ConstValue::Address(a)) => Some(*a),
        Some(ConstValue::String(s)) => parse_checked_address(s, val.span, diagnostics),
        None if val.ty == IrType::Address => None,
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("attribute `{key}` must evaluate to an EIP-55 EVM address"),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn build_swap_resources(
    chain: Chain,
    owner: Address,
    asset_in: AssetId,
) -> SmallVec<[ResourceAccess; 4]> {
    let mut resources = SmallVec::new();
    resources.push(ResourceAccess {
        key: ResourceKey::WalletBalance {
            chain,
            owner,
            asset: asset_in,
        },
        mode: AccessMode::Write,
    });
    resources.push(ResourceAccess {
        key: ResourceKey::NonceDomain {
            chain,
            sender: owner,
        },
        mode: AccessMode::Write,
    });
    resources
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SwapAmountMode {
    ExactIn,
    ExactOut,
}

enum ParsedSwapMinOut {
    Absent,
    Bound(U256),
    Deferred,
    Invalid,
}

fn check_swap_exact_out_floor(
    arena: &AstArena,
    block: &BlockNode,
    swap_name: &str,
    amount_mode: SwapAmountMode,
    amount_val: &TypedValue,
    min_amount_out: Option<U256>,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if amount_mode == SwapAmountMode::ExactOut
        && let (Some(ConstValue::Quantity(exact_out)), Some(min_out)) =
            (amount_val.as_const(), min_amount_out)
        && min_out > exact_out.raw()
    {
        let span = arena
            .find_attr(block, "min_amount_out")
            .map_or(block.ident_span, |a| a.span);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "swap \"{swap_name}\" min_amount_out ({min_out}) exceeds exact amount_out ({})",
                    exact_out.raw()
                ),
            )
            .with_span(span),
        );
        return false;
    }
    true
}

fn parse_mandate_chains(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeSet<Chain> {
    let mut chains = BTreeSet::new();
    let Some(ch_attr) = arena.find_attr(block, "chains") else {
        return chains;
    };
    let Some(val) = eval_expr_in_scope(arena, ch_attr.value, scope, diagnostics) else {
        return chains;
    };
    let Some(ConstValue::List(items)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "risk_mandate `chains` must be a list of chain slug strings",
            )
            .with_span(val.span),
        );
        return chains;
    };
    for item in items {
        let ConstValue::String(s) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "each entry in risk_mandate `chains` must be a chain slug string",
                )
                .with_span(val.span),
            );
            continue;
        };
        if let Some(c) = parse_chain_slug(s, val.span, diagnostics) {
            chains.insert(c);
        }
    }
    chains
}

fn parse_mandate_protocols(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    declared_protocols: &BTreeMap<String, CompiledProtocol>,
    diagnostics: &mut DiagnosticEnvelope,
) -> (BTreeSet<ProtocolId>, BTreeSet<String>) {
    let mut protocols = BTreeSet::new();
    let mut custom = BTreeSet::new();
    let Some(p_attr) = arena.find_attr(block, "protocols") else {
        return (protocols, custom);
    };
    let Some(val) = eval_expr_in_scope(arena, p_attr.value, scope, diagnostics) else {
        return (protocols, custom);
    };
    let Some(ConstValue::List(items)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                "risk_mandate `protocols` must be a list of protocol slug strings",
            )
            .with_span(val.span),
        );
        return (protocols, custom);
    };
    for item in items {
        let ConstValue::String(s) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "each entry in risk_mandate `protocols` must be a protocol slug string",
                )
                .with_span(val.span),
            );
            continue;
        };
        if let Some(declared) = declared_protocols.get(s) {
            if let Some(id) = declared.builtin_id {
                protocols.insert(id);
            } else {
                custom.insert(String::from(s.as_str()));
            }
        } else if let Some(p) = parse_protocol_slug(s, val.span, diagnostics) {
            protocols.insert(p);
        }
    }
    (protocols, custom)
}

fn parse_mandate_mode(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> MandateMode {
    let Some((s, sp)) = attr_string(arena, block, "mode", scope, diagnostics) else {
        return MandateMode::Passive;
    };
    match s.as_str() {
        "passive" => MandateMode::Passive,
        "authorised" | "authorized" => MandateMode::Authorised,
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "invalid risk_mandate mode `{other}` (expected `passive` or `authorised`)"
                    ),
                )
                .with_span(sp),
            );
            MandateMode::Passive
        }
    }
}

fn parse_mandate_health(
    arena: &AstArena,
    block: &BlockNode,
    mandate_name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<HealthBand> {
    let mut borrow_auth =
        if let Some((s, sp)) = attr_string(arena, block, "borrow", scope, diagnostics) {
            parse_borrow_authority(&s, None, sp, diagnostics)?
        } else {
            BorrowAuthority::Forbidden
        };
    let mut target_bps = 15_000u32;
    let mut tolerance_bps = 1_000u32;
    let mut floor_bps = 12_500u32;
    let mut health_span = block.span;

    for &child_id in arena.child_blocks(block.blocks) {
        if let Some(child) = arena.get_block(child_id)
            && child.kind == BlockKind::Health
        {
            health_span = child.span;
            check_allowed_attributes(
                arena,
                child,
                BlockLabel::Plain("health block"),
                allowed_attrs_for_block(BlockKind::Health),
                diagnostics,
            );
            if let Some((v, _)) = attr_u64(arena, child, "target_bps", scope, diagnostics) {
                target_bps = u32::try_from(v).unwrap_or(u32::MAX);
            }
            if let Some((v, _)) = attr_u64(arena, child, "tolerance_bps", scope, diagnostics) {
                tolerance_bps = u32::try_from(v).unwrap_or(u32::MAX);
            }
            if let Some((v, _)) =
                attr_u64(arena, child, "intermediate_floor_bps", scope, diagnostics)
            {
                floor_bps = u32::try_from(v).unwrap_or(u32::MAX);
            }
            let cap_with_span =
                match parse_mandate_borrow_cap(arena, child, mandate_name, scope, diagnostics) {
                    BorrowCapParse::Absent => None,
                    BorrowCapParse::Valid(q, sp) => Some((q, sp)),
                    BorrowCapParse::Invalid => return None,
                };
            let cap = cap_with_span.map(|(q, _)| q);
            if let Some((s, sp)) = attr_string(arena, child, "borrow", scope, diagnostics) {
                if s == "forbidden"
                    && let Some((_, cap_sp)) = cap_with_span
                {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E1004,
                            format!(
                                "`health.borrow_cap` on risk_mandate \"{mandate_name}\" cannot be specified when `borrow = \"forbidden\"`"
                            ),
                        )
                        .with_span(cap_sp),
                    );
                    return None;
                }
                borrow_auth = parse_borrow_authority(&s, cap, sp, diagnostics)?;
            } else if let Some((cap_qty, cap_sp)) = cap_with_span {
                match borrow_auth {
                    BorrowAuthority::Forbidden => {
                        diagnostics.push(
                            Diagnostic::new(
                                DiagCode::E1004,
                                format!(
                                    "`health.borrow_cap` on risk_mandate \"{mandate_name}\" requires `borrow = \"permitted\"`"
                                ),
                            )
                            .with_span(cap_sp),
                        );
                        return None;
                    }
                    BorrowAuthority::Permitted { .. } => {
                        borrow_auth = BorrowAuthority::Permitted { cap: Some(cap_qty) };
                    }
                }
            }
        }
    }

    match HealthBand::new(target_bps, tolerance_bps, floor_bps, borrow_auth) {
        Ok(h) => Some(h),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E5001,
                    format!("invalid health band on risk_mandate \"{mandate_name}\": {err}"),
                )
                .with_span(health_span)
                .with_label(DiagnosticLabel {
                    span: health_span,
                    message: err.to_string(),
                    is_primary: true,
                }),
            );
            None
        }
    }
}

fn parse_mandate_borrow_cap(
    arena: &AstArena,
    health_block: &BlockNode,
    mandate_name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> BorrowCapParse {
    let Some(cap_attr) = arena.find_attr(health_block, "borrow_cap") else {
        return BorrowCapParse::Absent;
    };
    let Some(val) = eval_expr_in_scope(arena, cap_attr.value, scope, diagnostics) else {
        return BorrowCapParse::Invalid;
    };
    if let Some(ConstValue::Quantity(q)) = val.as_const() {
        BorrowCapParse::Valid(*q, val.span)
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "`health.borrow_cap` on risk_mandate \"{mandate_name}\" must evaluate to a constant `Quantity<Asset>` (e.g. `units(\"100\", asset.usdc)`), got `{:?}`",
                    val.ty
                ),
            )
            .with_span(val.span),
        );
        BorrowCapParse::Invalid
    }
}

fn resolve_position_receipt_standard(
    arena: &AstArena,
    block: &BlockNode,
    protocol: Option<ProtocolId>,
    custom_protocol_std: Option<ReceiptStandard>,
    receipt_asset_res: Option<(AssetId, ReceiptStandard)>,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> ReceiptStandard {
    if let Some((s, sp)) = attr_string(arena, block, "receipt_standard", scope, diagnostics) {
        parse_receipt_standard(&s, sp, diagnostics).unwrap_or(ReceiptStandard::Erc20Fungible)
    } else if let Some(std) = custom_protocol_std {
        std
    } else if let Some(proto) = protocol {
        default_receipt_standard_for_protocol(proto)
    } else if let Some((_, std)) = receipt_asset_res {
        std
    } else {
        ReceiptStandard::Erc20Fungible
    }
}

fn validate_position_chain_alignment(pos: &RawPosition, diagnostics: &mut DiagnosticEnvelope) {
    if pos.receipt_asset.chain != pos.chain {
        let expected = AssetId::native(pos.chain);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3020,
                format!(
                    "position \"{}\" is on chain `{}`, but `receipt_asset` `{}` lives on chain `{}`",
                    pos.name, pos.chain, pos.receipt_asset, pos.receipt_asset.chain
                ),
            )
            .with_span(pos.span)
            .with_help(format!("declare a `{}` asset (like `{expected}`)", pos.chain)),
        );
    }
    if pos.base_currency.chain != pos.chain {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3020,
                format!(
                    "position \"{}\" is on chain `{}`, but `base_currency` `{}` lives on chain `{}`",
                    pos.name, pos.chain, pos.base_currency, pos.base_currency.chain
                ),
            )
            .with_span(pos.span),
        );
    }
}

enum ResolvedPositionParent {
    None,
    Found { idx: usize, span: SourceSpan },
    Missing { name: String, span: SourceSpan },
}

/// Resolves scoped parent references (`instance_prefix` -> `module_namespace` -> unprefixed)
/// once using stack-buffered keys, avoiding per-position heap allocations on valid parents.
fn resolve_position_parents(raw_positions: &[RawPosition]) -> Vec<ResolvedPositionParent> {
    let by_name: BTreeMap<&str, usize> = raw_positions
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name.as_str(), i))
        .collect();

    raw_positions
        .iter()
        .map(|pos| {
            let Some((raw_parent, inst_pref, mod_ns, sp)) = pos.parent_ref.as_ref() else {
                return ResolvedPositionParent::None;
            };
            if let Some(p) = inst_pref.as_deref() {
                let cand = ScopedKey::join_underscore(p, raw_parent);
                if let Some(&idx) = by_name.get(cand.as_str()) {
                    return ResolvedPositionParent::Found { idx, span: *sp };
                }
            }
            if let Some(ns) = mod_ns.as_deref() {
                let cand = ScopedKey::join_underscore(ns, raw_parent);
                if let Some(&idx) = by_name.get(cand.as_str()) {
                    return ResolvedPositionParent::Found { idx, span: *sp };
                }
            }
            if let Some(&idx) = by_name.get(raw_parent.as_str()) {
                return ResolvedPositionParent::Found { idx, span: *sp };
            }
            ResolvedPositionParent::Missing {
                name: String::from(raw_parent.as_str()),
                span: *sp,
            }
        })
        .collect()
}

/// Computes position nesting depths across the entire forest in strict `O(P)` time using
/// memoized 3-color DFS state and a reusable stack, emitting exact `E2002`/`E2003` diagnostics.
fn compute_position_depths(
    raw_positions: &[RawPosition],
    resolved_parents: &[ResolvedPositionParent],
    diagnostics: &mut DiagnosticEnvelope,
) -> Vec<u8> {
    const UNVISITED: u8 = 0;
    const VISITING: u8 = 1;
    const DONE_VALID: u8 = 2;
    const DONE_MISSING: u8 = 3;
    const DONE_CYCLE: u8 = 4;

    let n = raw_positions.len();
    let mut state = vec![UNVISITED; n];
    let mut depths = vec![0u8; n];
    let mut missing_owner: Vec<Option<usize>> = vec![None; n];
    let mut path: Vec<usize> = Vec::with_capacity(n.min(16));

    for start_idx in 0..n {
        let start_state = state.get(start_idx).copied().unwrap_or(UNVISITED);
        if start_state == DONE_VALID || start_state == DONE_CYCLE {
            continue;
        }
        if start_state == DONE_MISSING {
            if let Some(owner_idx) = missing_owner.get(start_idx).copied().flatten() {
                emit_unknown_parent_diag(
                    start_idx,
                    owner_idx,
                    raw_positions,
                    resolved_parents,
                    diagnostics,
                );
            }
            continue;
        }

        path.clear();
        let mut cur = start_idx;
        let (final_state, base_depth, missing_src): (u8, u8, Option<usize>) = loop {
            if let Some(st) = state.get_mut(cur) {
                *st = VISITING;
            }
            path.push(cur);

            match resolved_parents.get(cur) {
                Some(ResolvedPositionParent::None) | None => break (DONE_VALID, 0, None),
                Some(ResolvedPositionParent::Missing { .. }) => {
                    emit_unknown_parent_diag(
                        start_idx,
                        cur,
                        raw_positions,
                        resolved_parents,
                        diagnostics,
                    );
                    break (DONE_MISSING, 0, Some(cur));
                }
                Some(&ResolvedPositionParent::Found { idx: next, .. }) => {
                    match state.get(next).copied().unwrap_or(UNVISITED) {
                        UNVISITED => cur = next,
                        VISITING => {
                            emit_position_cycle_diag(
                                start_idx,
                                next,
                                &path,
                                raw_positions,
                                diagnostics,
                            );
                            break (DONE_CYCLE, 0, None);
                        }
                        DONE_VALID => {
                            let next_depth = depths.get(next).copied().unwrap_or(0);
                            break (DONE_VALID, next_depth.saturating_add(1), None);
                        }
                        DONE_MISSING => {
                            let owner = missing_owner.get(next).copied().flatten();
                            if let Some(owner_idx) = owner {
                                emit_unknown_parent_diag(
                                    start_idx,
                                    owner_idx,
                                    raw_positions,
                                    resolved_parents,
                                    diagnostics,
                                );
                            }
                            let next_depth = depths.get(next).copied().unwrap_or(0);
                            break (DONE_MISSING, next_depth.saturating_add(1), owner);
                        }
                        _ => break (DONE_CYCLE, 0, None),
                    }
                }
            }
        };

        let mut d = base_depth;
        for &node_idx in path.iter().rev() {
            if let Some(st) = state.get_mut(node_idx) {
                *st = final_state;
            }
            if let Some(slot) = depths.get_mut(node_idx) {
                *slot = d;
            }
            if let Some(owner_slot) = missing_owner.get_mut(node_idx) {
                *owner_slot = missing_src;
            }
            d = d.saturating_add(1);
        }
    }

    depths
}

fn emit_position_cycle_diag(
    start_idx: usize,
    cycle_target: usize,
    path: &[usize],
    raw_positions: &[RawPosition],
    diagnostics: &mut DiagnosticEnvelope,
) {
    let cycle_pos = path.iter().position(|&v| v == cycle_target).unwrap_or(0);
    let mut cycle_names: Vec<&str> =
        Vec::with_capacity(path.len().saturating_sub(cycle_pos).saturating_add(1));
    for &node_idx in path.get(cycle_pos..).unwrap_or(&[]) {
        if let Some(p) = raw_positions.get(node_idx) {
            cycle_names.push(p.name.as_str());
        }
    }
    if let Some(p) = raw_positions.get(cycle_target) {
        cycle_names.push(p.name.as_str());
    }
    let span = raw_positions
        .get(start_idx)
        .map_or(SourceSpan::new(hpm_domain::FileId(0), 0, 0), |p| p.span);
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2003,
            format!(
                "position parent cycle detected: {}",
                cycle_names.join(" -> ")
            ),
        )
        .with_span(span),
    );
}

fn emit_unknown_parent_diag(
    start_idx: usize,
    missing_owner_idx: usize,
    raw_positions: &[RawPosition],
    resolved_parents: &[ResolvedPositionParent],
    diagnostics: &mut DiagnosticEnvelope,
) {
    let Some(pos) = raw_positions.get(start_idx) else {
        return;
    };
    let Some(ResolvedPositionParent::Missing { name: p_name, .. }) =
        resolved_parents.get(missing_owner_idx)
    else {
        return;
    };
    let p_span = match resolved_parents.get(start_idx) {
        Some(
            ResolvedPositionParent::Found { span, .. }
            | ResolvedPositionParent::Missing { span, .. },
        ) => *span,
        Some(ResolvedPositionParent::None) | None => pos.span,
    };
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2002,
            format!(
                "position \"{}\" references unknown parent position `{p_name}`",
                pos.name
            ),
        )
        .with_span(p_span),
    );
}

fn read_on_tx_diag(read_name: &str, val: &TypedValue) -> Diagnostic {
    let mut diag = Diagnostic::new(
        DiagCode::E4003,
        format!("`read \"{read_name}\"` (Stage::Snapshot) cannot consume Stage::Transaction value"),
    )
    .with_span(val.span)
    .with_label(DiagnosticLabel {
        span: val.span,
        message: "onchain Transaction-stage value passed into offchain read".to_owned(),
        is_primary: true,
    })
    .with_help(
        "offchain RPC reads execute BEFORE transactions; split across an explicit receipt boundary or use Stage::Const/Snapshot arguments",
    );
    if let EvalPayload::Symbolic {
        producer_span: Some(ps),
        ..
    } = val.payload
    {
        diag = diag.with_label(DiagnosticLabel {
            span: ps,
            message: "Transaction-stage value produced here".to_owned(),
            is_primary: false,
        });
    }
    diag
}

fn parse_swap_assets(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(Chain, AssetId, AssetId)> {
    let Some((chain_s, chain_sp)) = attr_string(arena, block, "chain", scope, diagnostics) else {
        diagnostics.push(missing_attr_diag(
            "chain",
            &format!("swap \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    let chain = parse_chain_slug(&chain_s, chain_sp, diagnostics)?;
    let Some((asset_in, _)) = resolve_asset_attr(arena, block, "asset_in", scope, diagnostics)
    else {
        diagnostics.push(missing_attr_diag(
            "asset_in",
            &format!("swap \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    let Some((asset_out, _)) = resolve_asset_attr(arena, block, "asset_out", scope, diagnostics)
    else {
        diagnostics.push(missing_attr_diag(
            "asset_out",
            &format!("swap \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    if asset_in.chain != chain {
        diagnostics.push(asset_mismatch_diag(
            AssetId::native(chain),
            asset_in,
            chain_sp,
            block.span,
        ));
        return None;
    }
    if asset_out.chain != chain {
        diagnostics.push(asset_mismatch_diag(
            AssetId::native(chain),
            asset_out,
            chain_sp,
            block.span,
        ));
        return None;
    }
    Some((chain, asset_in, asset_out))
}

fn resolve_swap_router_effects(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    external_quotes: ExternalQuotePolicy,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<EffectSet> {
    let mut effects = EffectSet::from_bits(EffectSet::ONCHAIN_WRITE);
    if let Some((r, r_sp)) = attr_string(arena, block, "router", scope, diagnostics)
        && r == "one_inch_v6"
    {
        if external_quotes == ExternalQuotePolicy::Disallowed {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E4021,
                    format!(
                        "swap \"{name}\" uses external quote provider `one_inch_v6` without explicit opt-in"
                    ),
                )
                .with_span(r_sp)
                .with_help("pass `--allow-external-quote` or switch to `router = \"convex\"`"),
            );
            return None;
        }
        effects = effects.union(EffectSet::from_bits(EffectSet::EXTERNAL_QUOTE));
    } else {
        effects = effects.union(EffectSet::from_bits(EffectSet::CONVEX_ROUTE_SOLVE));
    }
    Some(effects)
}

fn parse_bridge_endpoints(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BridgeEndpoints> {
    let Some((src_s, src_sp)) = attr_string(arena, block, "source_chain", scope, diagnostics)
    else {
        diagnostics.push(missing_attr_diag(
            "source_chain",
            &format!("bridge \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    let Some((dst_s, dst_sp)) = attr_string(arena, block, "dest_chain", scope, diagnostics) else {
        diagnostics.push(missing_attr_diag(
            "dest_chain",
            &format!("bridge \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    let src_chain = parse_chain_slug(&src_s, src_sp, diagnostics)?;
    let dst_chain = parse_chain_slug(&dst_s, dst_sp, diagnostics)?;

    let Some((asset_in, _)) = resolve_asset_attr(arena, block, "asset_in", scope, diagnostics)
    else {
        diagnostics.push(missing_attr_diag(
            "asset_in",
            &format!("bridge \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    let Some((asset_out, _)) = resolve_asset_attr(arena, block, "asset_out", scope, diagnostics)
    else {
        diagnostics.push(missing_attr_diag(
            "asset_out",
            &format!("bridge \"{name}\""),
            block.ident_span,
        ));
        return None;
    };
    if asset_in.chain != src_chain {
        diagnostics.push(asset_mismatch_diag(
            AssetId::native(src_chain),
            asset_in,
            src_sp,
            block.span,
        ));
        return None;
    }
    if asset_out.chain != dst_chain {
        diagnostics.push(asset_mismatch_diag(
            AssetId::native(dst_chain),
            asset_out,
            dst_sp,
            block.span,
        ));
        return None;
    }
    Some(BridgeEndpoints {
        src_chain,
        dst_chain,
        asset_in,
        asset_out,
    })
}

fn check_deposit_receipt_standard(
    dep: &DepositInputCtx<'_>,
    key_asset: AssetId,
    key_std: ReceiptStandard,
    key_pos_name: Option<&str>,
    val: &TypedValue,
    key_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let val_std = match val.payload {
        EvalPayload::Symbolic {
            receipt_standard, ..
        } => receipt_standard,
        EvalPayload::Const(ConstValue::PositionRef {
            receipt_standard, ..
        }) => Some(receipt_standard),
        _ => None,
    };
    let effective_std = val_std.unwrap_or(key_std);
    if dep.requires_fungible_input
        && (effective_std == ReceiptStandard::Erc721Nft
            || matches!(val.ty, IrType::ReceiptNft { .. }))
    {
        let src_label = key_pos_name.map_or_else(|| key_asset.to_string(), str::to_owned);
        let prod_span = match val.payload {
            EvalPayload::Symbolic {
                producer_span: Some(ps),
                ..
            } => ps,
            _ => key_span,
        };
        diagnostics.push(incompatible_receipt_standard_diag_label(
            dep.action.name,
            dep.protocol_label,
            &src_label,
            ReceiptStandard::Erc721Nft,
            val.span,
            prod_span,
        ));
        return false;
    }
    true
}

fn resolve_builtin_or_reject_custom(
    resolved: &ResolvedActionProtocol,
    default_if_unqualified: ProtocolId,
    ctx: &ActionBuildCtx<'_>,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ProtocolId> {
    if let Some(p) = resolved.builtin {
        return Some(p);
    }
    if let Some(custom_slug) = resolved.slug.as_deref() {
        emit_custom_protocol_verb_diag(ctx.verb, ctx.name, custom_slug, span, diagnostics);
        return None;
    }
    Some(default_if_unqualified)
}

fn emit_custom_protocol_verb_diag(
    verb: &str,
    action_name: &str,
    custom_slug: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) {
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!(
                "high-level `{verb} \"{action_name}\"` cannot target custom HCL protocol `{custom_slug}` without a built-in ProtocolId"
            ),
        )
        .with_span(span)
        .with_help(
            "invoke a declarative typed `call` template from the custom protocol's `.hcl` module instead",
        ),
    );
}

fn build_compiled_call_arg(
    val: &TypedValue,
    sol_ty: &alloy_dyn_abi::DynSolType,
    value_id: ValueId,
) -> CompiledCallArg {
    let value = val
        .as_const()
        .and_then(|cv| const_value_to_dyn_sol_value(cv, sol_ty))
        .map_or(CompiledCallArgValue::Dynamic(value_id), |dv| match dv {
            DynSolValue::Address(addr) => CompiledCallArgValue::Address(addr),
            DynSolValue::Uint(u, _) => CompiledCallArgValue::Uint256(u),
            DynSolValue::Int(i, _) => CompiledCallArgValue::Int256(i),
            DynSolValue::Bool(b) => CompiledCallArgValue::Bool(b),
            DynSolValue::FixedBytes(w, _) => CompiledCallArgValue::Bytes32(w),
            DynSolValue::Bytes(b) => CompiledCallArgValue::Bytes(b),
            DynSolValue::String(s) => CompiledCallArgValue::Bytes(s.into_bytes()),
            _ => CompiledCallArgValue::Dynamic(value_id),
        });
    CompiledCallArg {
        abi_type: sol_ty.sol_type_name().into_owned(),
        value_id,
        value,
    }
}

fn encode_static_abi_calldata(
    selector: [u8; 4],
    args: &[TypedValue],
    sol_types: &[alloy_dyn_abi::DynSolType],
) -> Option<Vec<u8>> {
    if args.len() != sol_types.len() {
        return None;
    }
    let mut dyn_vals: Vec<DynSolValue> = Vec::with_capacity(args.len());
    for (arg, sol_ty) in args.iter().zip(sol_types.iter()) {
        let c = arg.as_const()?;
        let dv = const_value_to_dyn_sol_value(c, sol_ty)?;
        dyn_vals.push(dv);
    }
    let encoded_params = DynSolValue::Tuple(dyn_vals).abi_encode_params();
    let mut out = Vec::with_capacity(4usize.saturating_add(encoded_params.len()));
    out.extend_from_slice(&selector);
    out.extend_from_slice(&encoded_params);
    Some(out)
}

fn push_deposit_asset_resources(
    dep: &DepositInputCtx<'_>,
    key_asset: AssetId,
    resources: &mut SmallVec<[ResourceAccess; 4]>,
) {
    resources.push(ResourceAccess {
        key: ResourceKey::WalletBalance {
            chain: dep.chain,
            owner: dep.owner,
            asset: key_asset,
        },
        mode: AccessMode::Write,
    });
    if let AssetKind::Erc20(token) = key_asset.kind {
        resources.push(ResourceAccess {
            key: ResourceKey::Allowance {
                chain: dep.chain,
                owner: dep.owner,
                token,
                spender: dep.target_addr,
            },
            mode: AccessMode::Write,
        });
    }
}

fn parse_debt_action_target(
    arena: &AstArena,
    block: &BlockNode,
    ctx: &ActionBuildCtx<'_>,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(ProtocolId, Chain, AssetId, Address)> {
    let protocol = attr_string(arena, block, "protocol", scope, diagnostics)
        .and_then(|(s, sp)| parse_protocol_slug(&s, sp, diagnostics))
        .unwrap_or(ProtocolId::AaveV3);
    let Some((asset, _)) = resolve_asset_attr(arena, block, "asset", scope, diagnostics) else {
        diagnostics.push(missing_attr_diag(
            "asset",
            &format!("{} \"{}\"", ctx.verb, ctx.name),
            block.ident_span,
        ));
        return None;
    };
    let chain = attr_string(arena, block, "chain", scope, diagnostics)
        .and_then(|(s, sp)| parse_chain_slug(&s, sp, diagnostics))
        .unwrap_or(asset.chain);
    if asset.chain != chain {
        diagnostics.push(asset_mismatch_diag(
            AssetId::native(chain),
            asset,
            block.ident_span,
            block.span,
        ));
        return None;
    }
    let market = parse_optional_address_attr(arena, block, "market", scope, diagnostics)
        .unwrap_or(Address::ZERO);
    Some((protocol, chain, asset, market))
}

fn missing_attr_diag(attr: &str, block_label: &str, span: SourceSpan) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E1003,
        format!("missing required attribute `{attr}` on {block_label}"),
    )
    .with_span(span)
    .with_label(DiagnosticLabel {
        span,
        message: format!("attribute `{attr}` is required"),
        is_primary: true,
    })
}

fn duplicate_decl_diag(
    kind: &str,
    name: &str,
    dup_span: SourceSpan,
    prev_span: SourceSpan,
) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E2001,
        format!("duplicate {kind} declaration `{name}`"),
    )
    .with_span(dup_span)
    .with_label(DiagnosticLabel {
        span: dup_span,
        message: "redeclared here".to_owned(),
        is_primary: true,
    })
    .with_label(DiagnosticLabel {
        span: prev_span,
        message: "first declared here".to_owned(),
        is_primary: false,
    })
}

fn incompatible_receipt_standard_diag_label(
    consumer_label: &str,
    protocol_label: &str,
    producer_label: &str,
    actual_std: ReceiptStandard,
    consumer_span: SourceSpan,
    producer_span: SourceSpan,
) -> Diagnostic {
    Diagnostic::new(
        DiagCode::E3023,
        format!(
            "incompatible receipt standard for `{consumer_label}` ({protocol_label}): requires fungible ERC-20/ERC-4626 share, but `{producer_label}` produces `{actual_std:?}`"
        ),
    )
    .with_span(consumer_span)
    .with_label(DiagnosticLabel {
        span: consumer_span,
        message: format!("{protocol_label} requires fungible ERC-20 shares (cannot accept {actual_std:?})"),
        is_primary: true,
    })
    .with_label(DiagnosticLabel {
        span: producer_span,
        message: format!("non-fungible `{actual_std:?}` receipt declared here"),
        is_primary: false,
    })
    .with_help("wrap concentrated-liquidity ERC-721 positions through a verified fungible ERC-20 wrapper (e.g., `beefy_clm`) or use an ERC-20 AMM LP (e.g., `aerodrome_v2`) before entering Pendle SY")
}

fn attr_string(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, SourceSpan)> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    let val_span = val.span;
    let EvalPayload::Const(ConstValue::String(s)) = val.payload else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{key}` must evaluate to a string"),
            )
            .with_span(val_span),
        );
        return None;
    };
    Some((s, val_span))
}

fn attr_u64(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(u64, SourceSpan)> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    let Some(ConstValue::Uint256(u)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{key}` must evaluate to an integer"),
            )
            .with_span(val.span),
        );
        return None;
    };
    if let Ok(n) = u64::try_from(*u) {
        Some((n, val.span))
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{key}` value `{u}` exceeds u64::MAX"),
            )
            .with_span(val.span),
        );
        None
    }
}

fn attr_bool(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<bool> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    let Some(ConstValue::Bool(b)) = val.as_const() else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("attribute `{key}` must evaluate to a bool"),
            )
            .with_span(val.span),
        );
        return None;
    };
    Some(*b)
}

fn attr_bps(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Bps> {
    attr_bps_with_span(arena, block, key, scope, diagnostics).map(|(b, _)| b)
}

fn attr_bps_with_span(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(Bps, SourceSpan)> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    match val.as_const() {
        Some(ConstValue::Bps(b)) => Some((*b, val.span)),
        Some(ConstValue::Uint256(u)) => {
            if let Some(b) = u32::try_from(*u).ok().and_then(|n| Bps::new(n).ok()) {
                Some((b, val.span))
            } else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("attribute `{key}` value `{u}` exceeds maximum 10000 bps (100%)"),
                    )
                    .with_span(val.span),
                );
                None
            }
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("attribute `{key}` must be a `bps(...)` value"),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn resolve_owner_attr(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    default_owner: Option<Address>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Address {
    let Some(attr) = arena.find_attr(block, "owner") else {
        return default_owner.unwrap_or(Address::ZERO);
    };
    let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics) else {
        return default_owner.unwrap_or(Address::ZERO);
    };
    match val.as_const() {
        Some(ConstValue::Address(a)) => *a,
        Some(ConstValue::String(s)) => {
            parse_checked_address(s, val.span, diagnostics).unwrap_or(Address::ZERO)
        }
        None if val.ty == IrType::Address => Address::ZERO,
        _ => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "`owner` must evaluate to an EVM address")
                    .with_span(val.span),
            );
            Address::ZERO
        }
    }
}

fn resolve_asset_attr(
    arena: &AstArena,
    block: &BlockNode,
    key: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(AssetId, ReceiptStandard)> {
    let attr = arena.find_attr(block, key)?;
    let val = eval_expr_in_scope(arena, attr.value, scope, diagnostics)?;
    match val.as_const() {
        Some(ConstValue::AssetRef {
            asset_id, standard, ..
        }) => Some((*asset_id, *standard)),
        Some(ConstValue::PositionRef {
            receipt_asset,
            receipt_standard,
            ..
        }) => Some((*receipt_asset, *receipt_standard)),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("attribute `{key}` must evaluate to an `asset.<name>` reference"),
                )
                .with_span(val.span),
            );
            None
        }
    }
}

fn resolve_asset_map_key(
    arena: &AstArena,
    key: ObjectKeyKind,
    key_span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(AssetId, ReceiptStandard, Option<String>)> {
    match key {
        ObjectKeyKind::Expr(ke) => {
            let v = eval_expr_in_scope(arena, ke, scope, diagnostics)?;
            match v.payload {
                EvalPayload::Const(ConstValue::AssetRef {
                    asset_id, standard, ..
                }) => Some((asset_id, standard, None)),
                EvalPayload::Const(ConstValue::PositionRef {
                    name,
                    receipt_asset,
                    receipt_standard,
                }) => Some((receipt_asset, receipt_standard, Some(name))),
                _ => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3004,
                            "deposit `assets` map key must be `(asset.<name>)` or `(position.<name>.receipt)`",
                        )
                        .with_span(key_span),
                    );
                    None
                }
            }
        }
        ObjectKeyKind::Ident(sym) => {
            let name = arena.resolve(sym)?;
            let Some((_, def)) = scope.lookup_scoped(&scope.env().assets, name) else {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E2002, format!("unknown asset key `{name}`"))
                        .with_span(key_span),
                );
                return None;
            };
            Some((def.asset_id, def.receipt_standard, None))
        }
    }
}

fn extract_position_ref_name(
    arena: &AstArena,
    expr_id: ExprId,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, SourceSpan)> {
    let expr = arena.get_expr(expr_id)?;
    if let ExprKind::Traversal { root, ops } = expr.kind
        && let Some(root_node) = arena.get_expr(root)
        && let ExprKind::Var(r_sym) = root_node.kind
        && arena.resolve(r_sym) == Some("position")
    {
        let ops_slice = arena.traversal_ops(ops);
        if !ops_slice.is_empty()
            && ops_slice
                .iter()
                .all(|op| matches!(op.kind, crate::ast::TraversalOpKind::GetAttr(_)))
        {
            let mut joined = String::new();
            let mut valid = true;
            for (idx, op) in ops_slice.iter().enumerate() {
                let crate::ast::TraversalOpKind::GetAttr(p_sym) = op.kind else {
                    valid = false;
                    break;
                };
                let Some(p_name) = arena.resolve(p_sym) else {
                    valid = false;
                    break;
                };
                if idx > 0 {
                    joined.push('_');
                }
                joined.push_str(p_name);
            }
            if valid && !joined.is_empty() {
                return Some((joined, expr.span));
            }
        }
    }
    if let ExprKind::String(s_sym) = expr.kind
        && let Some(s) = arena.resolve(s_sym)
    {
        return Some((String::from(s), expr.span));
    }
    if let Some(val) = eval_expr_in_scope(arena, expr_id, scope, diagnostics) {
        match val.payload {
            EvalPayload::Const(ConstValue::String(s)) => return Some((s, expr.span)),
            EvalPayload::Const(ConstValue::PositionRef { name, .. }) => {
                return Some((name, expr.span));
            }
            _ => {}
        }
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            "expected a position reference `position.<name>`",
        )
        .with_span(expr.span),
    );
    None
}

fn parse_protocol_chains(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Vec<Chain> {
    let mut out = Vec::new();
    if let Some(attr) = arena.find_attr(block, "chains")
        && let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics)
        && let Some(ConstValue::List(items)) = val.as_const()
    {
        for item in items {
            if let ConstValue::String(s) = item
                && let Some(c) = parse_chain_slug(s, val.span, diagnostics)
                && !out.contains(&c)
            {
                out.push(c);
            }
        }
    }
    out
}

fn parse_protocol_yield_kinds(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Vec<YieldComponentKind> {
    let mut out = Vec::new();
    if let Some(attr) = arena.find_attr(block, "yield_kinds")
        && let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics)
        && let Some(ConstValue::List(items)) = val.as_const()
    {
        for item in items {
            if let ConstValue::String(s) = item
                && let Some(k) = parse_yield_component_kind(s, val.span, diagnostics)
                && !out.contains(&k)
            {
                out.push(k);
            }
        }
    }
    out
}

fn parse_string_list_attr(
    arena: &AstArena,
    block: &BlockNode,
    attr_name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(attr) = arena.find_attr(block, attr_name)
        && let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics)
        && let Some(ConstValue::List(items)) = val.as_const()
    {
        for item in items {
            if let ConstValue::String(s) = item {
                out.push(String::from(s.as_str()));
            }
        }
    }
    out
}

fn parse_protocol_discovery(
    arena: &AstArena,
    block: &BlockNode,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledProtocolDiscovery> {
    for &child_id in arena.child_blocks(block.blocks) {
        let Some(child) = arena.get_block(child_id) else {
            continue;
        };
        if child.kind != BlockKind::Discovery {
            continue;
        }
        check_allowed_attributes(
            arena,
            child,
            BlockLabel::Plain("protocol.discovery"),
            allowed_attrs_for_block(BlockKind::Discovery),
            diagnostics,
        );
        let factories = parse_string_list_attr(arena, child, "factories", scope, diagnostics);
        let events = parse_string_list_attr(arena, child, "events", scope, diagnostics);
        let probe_kind =
            attr_string(arena, child, "probe_kind", scope, diagnostics).map(|(s, _)| s);
        let registry_refs =
            parse_string_list_attr(arena, child, "registry_refs", scope, diagnostics);
        return Some(CompiledProtocolDiscovery {
            factories,
            events,
            probe_kind,
            registry_refs,
        });
    }
    None
}

fn parse_borrow_authority(
    raw: &str,
    cap: Option<Quantity<AssetId>>,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BorrowAuthority> {
    match raw {
        "forbidden" => Some(BorrowAuthority::Forbidden),
        "permitted" => Some(BorrowAuthority::Permitted { cap }),
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "invalid `borrow` policy `{other}` (expected `forbidden` or `permitted`)"
                    ),
                )
                .with_span(span),
            );
            None
        }
    }
}

fn validate_update_attrs(
    arena: &AstArena,
    block: &BlockNode,
    action_name: &str,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let mut ok = true;
    let mut lower_tick: Option<(i32, SourceSpan)> = None;
    let mut upper_tick: Option<(i32, SourceSpan)> = None;
    for (attr_name, slot) in [
        ("tick_lower", &mut lower_tick),
        ("tick_upper", &mut upper_tick),
    ] {
        if let Some(attr) = arena.find_attr(block, attr_name) {
            let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics) else {
                return false;
            };
            if val.ty != IrType::Tick {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!(
                            "`{attr_name}` on `update \"{action_name}\"` must be a `tick(...)` value, got `{:?}`",
                            val.ty
                        ),
                    )
                    .with_span(val.span),
                );
                ok = false;
            } else if let Some(ConstValue::Tick(t)) = val.as_const() {
                *slot = Some((*t, val.span));
            }
        }
    }
    if let (Some((lo, lo_span)), Some((hi, _))) = (lower_tick, upper_tick)
        && lo >= hi
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "`update \"{action_name}\"` requires `tick_lower` ({lo}) < `tick_upper` ({hi})"
                ),
            )
            .with_span(lo_span),
        );
        ok = false;
    }
    if arena.find_attr(block, "collect_fees").is_some()
        && attr_bool(arena, block, "collect_fees", scope, diagnostics).is_none()
    {
        ok = false;
    }
    if arena.find_attr(block, "compound").is_some()
        && attr_bool(arena, block, "compound", scope, diagnostics).is_none()
    {
        ok = false;
    }
    if arena.find_attr(block, "rebalance_mode").is_some()
        && attr_string(arena, block, "rebalance_mode", scope, diagnostics).is_none()
    {
        ok = false;
    }
    if let Some(params_attr) = arena.find_attr(block, "params") {
        let Some(val) = eval_expr_in_scope(arena, params_attr.value, scope, diagnostics) else {
            return false;
        };
        if !matches!(val.as_const(), Some(ConstValue::Map(_))) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`params` on `update \"{action_name}\"` must evaluate to an object map"
                    ),
                )
                .with_span(val.span),
            );
            ok = false;
        }
    }
    ok
}

fn parse_input_type_expr(
    raw: &str,
    span: SourceSpan,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<IrType> {
    let trimmed = raw.trim();
    match trimmed {
        "address" => Some(IrType::Address),
        "uint256" => Some(IrType::Uint256),
        "int256" => Some(IrType::Int256),
        "bool" => Some(IrType::Bool),
        "bps" => Some(IrType::Bps),
        "tick" => Some(IrType::Tick),
        "bytes" | "string" => Some(IrType::Bytes),
        "bytes32" => Some(IrType::Bytes32),
        _ => {
            if let Some(inner) = trimmed
                .strip_prefix("quantity<")
                .and_then(|s| s.strip_suffix('>'))
                .or_else(|| {
                    trimmed
                        .strip_prefix("quantity(")
                        .and_then(|s| s.strip_suffix(')'))
                })
            {
                let inner_trimmed = inner.trim();
                let asset_name = inner_trimmed
                    .strip_prefix("asset.")
                    .unwrap_or(inner_trimmed);
                let Some((_, def)) = scope.lookup_scoped(&scope.env().assets, asset_name) else {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E2002,
                            format!(
                                "input type `{trimmed}` references unknown asset `{asset_name}`"
                            ),
                        )
                        .with_span(span),
                    );
                    return None;
                };
                return Some(IrType::Quantity {
                    asset: def.asset_id,
                });
            }
            if let Some(inner) = trimmed
                .strip_prefix("shares<")
                .and_then(|s| s.strip_suffix('>'))
                .or_else(|| {
                    trimmed
                        .strip_prefix("shares(")
                        .and_then(|s| s.strip_suffix(')'))
                })
            {
                let inner_trimmed = inner.trim();
                let asset_name = inner_trimmed
                    .strip_prefix("asset.")
                    .unwrap_or(inner_trimmed);
                let Some((_, def)) = scope.lookup_scoped(&scope.env().assets, asset_name) else {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E2002,
                            format!(
                                "input type `{trimmed}` references unknown asset `{asset_name}`"
                            ),
                        )
                        .with_span(span),
                    );
                    return None;
                };
                return Some(IrType::Shares {
                    vault: def.asset_id,
                });
            }
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, format!("unknown input type `{trimmed}`"))
                    .with_span(span),
            );
            None
        }
    }
}

fn parse_bound_int256(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let trimmed = raw.trim();
    let parsed = trimmed.strip_prefix('-').map_or_else(
        || {
            parse_raw_u256(trimmed)
                .ok()
                .and_then(|u| I256::try_from(u).ok())
        },
        |unsigned| {
            parse_raw_u256(unsigned).ok().and_then(|u| {
                if u == I256::MIN.unsigned_abs() {
                    Some(I256::MIN)
                } else {
                    I256::try_from(u).ok().and_then(I256::checked_neg)
                }
            })
        },
    );
    let Some(i) = parsed else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E0103, format!("invalid int256 binding `{raw}`"))
                .with_span(span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Int256(i),
        IrType::Int256,
        span,
    ))
}

fn parse_bound_tick(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let parsed = raw
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|t| (crate::eval::MIN_CLMM_TICK..=crate::eval::MAX_CLMM_TICK).contains(t));
    let Some(t) = parsed.and_then(|v| i32::try_from(v).ok()) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "invalid CLMM tick binding `{raw}` (must be integer in [{}, {}])",
                    crate::eval::MIN_CLMM_TICK,
                    crate::eval::MAX_CLMM_TICK
                ),
            )
            .with_span(span),
        );
        return None;
    };
    Some(TypedValue::constant(
        ConstValue::Tick(t),
        IrType::Tick,
        span,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BytesBindingMode {
    HexBytes,
    Utf8String,
}

fn check_untagged_deposit_amount(
    val: &TypedValue,
    dep: &DepositInputCtx<'_>,
    ident_span: SourceSpan,
    resources: &mut SmallVec<[ResourceAccess; 4]>,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    match val.ty {
        IrType::Quantity { asset } | IrType::Shares { vault: asset } => {
            if asset.chain != dep.chain {
                diagnostics.push(asset_mismatch_diag(
                    AssetId::native(dep.chain),
                    asset,
                    ident_span,
                    val.span,
                ));
                return false;
            }
            push_deposit_asset_resources(dep, asset, resources);
            true
        }
        IrType::ReceiptNft { .. } if dep.requires_fungible_input => {
            diagnostics.push(incompatible_receipt_standard_diag_label(
                dep.action.name,
                dep.protocol_label,
                "amount",
                ReceiptStandard::Erc721Nft,
                val.span,
                ident_span,
            ));
            false
        }
        IrType::ReceiptNft { chain, .. } => {
            if chain != dep.chain {
                diagnostics.push(asset_mismatch_diag(
                    AssetId::native(dep.chain),
                    AssetId::native(chain),
                    ident_span,
                    val.span,
                ));
                return false;
            }
            true
        }
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`amount` on `deposit \"{}\"` must evaluate to `Quantity<Asset>` or `Shares`, got `{other:?}`",
                        dep.action.name
                    ),
                )
                .with_span(val.span),
            );
            false
        }
    }
}

fn validate_withdraw_amount(
    val: &TypedValue,
    pos_chain: Chain,
    action_name: &str,
    ident_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if is_descriptor_ref(val) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "`withdraw \"{action_name}\"` amount/shares cannot be an asset or position reference"
                ),
            )
            .with_span(val.span),
        );
        return false;
    }
    match val.ty {
        IrType::Quantity { asset } | IrType::Shares { vault: asset } => {
            if asset.chain != pos_chain {
                diagnostics.push(asset_mismatch_diag(
                    AssetId::native(pos_chain),
                    asset,
                    ident_span,
                    val.span,
                ));
                return false;
            }
            true
        }
        IrType::Uint256 => true,
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!(
                        "`withdraw \"{action_name}\"` amount/shares must be `Quantity`, `Shares`, or `Uint256`, got `{other:?}`"
                    ),
                )
                .with_span(val.span),
            );
            false
        }
    }
}

fn validate_raw_calldata_value(
    data_val: &TypedValue,
    action_name: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    let bad_const_raw = matches!(
        data_val.as_const(),
        Some(c) if !matches!(c, ConstValue::Bytes(_))
    );
    if data_val.ty != IrType::Bytes || bad_const_raw {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "`raw_data` on `call \"{action_name}\"` must evaluate to `bytes(...)` (`IrType::Bytes`), got `{:?}`",
                    data_val.ty
                ),
            )
            .with_span(data_val.span),
        );
        return false;
    }
    true
}

fn parse_bound_bytes_or_word(
    raw: &str,
    expected_ty: IrType,
    bytes_mode: BytesBindingMode,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    match expected_ty {
        IrType::Bytes32 => {
            let mut buf = [0u8; 32];
            if hex::decode_to_slice(stripped, &mut buf).is_err() {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("invalid 32-byte hex bytes32 binding `{raw}`"),
                    )
                    .with_span(span),
                );
                return None;
            }
            Some(TypedValue::constant(
                ConstValue::Bytes32(B256::from(buf)),
                IrType::Bytes32,
                span,
            ))
        }
        IrType::Bytes if bytes_mode == BytesBindingMode::HexBytes => {
            let Ok(bytes) = hex::decode(stripped) else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3004,
                        format!("invalid hex bytes binding `{raw}`"),
                    )
                    .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(
                ConstValue::Bytes(bytes::Bytes::from(bytes)),
                IrType::Bytes,
                span,
            ))
        }
        _ => Some(TypedValue::constant(
            ConstValue::String(raw.to_owned()),
            expected_ty,
            span,
        )),
    }
}

/// Cache only requested IDs while lookups are cheap. The first distinct ID
/// needs no heap allocation.
#[derive(Default)]
struct InputDecimals {
    first: Option<(AssetId, u8)>,
    by_asset: BTreeMap<AssetId, u8>,
    scanned: usize,
}

impl InputDecimals {
    fn get(&mut self, asset: AssetId, assets: &BTreeMap<String, AssetDef>) -> u8 {
        if let Some((id, decimals)) = self.first
            && id == asset
        {
            return decimals;
        }
        if let Some(&decimals) = self.by_asset.get(&asset) {
            return decimals;
        }
        // Building the tree costs several full scans. Count entries visited
        // so even many hits near the start of a large catalog stay cheap.
        if self.scanned < assets.len().saturating_mul(8) {
            let (visits, decimals) = assets
                .values()
                .enumerate()
                .find(|(_, def)| def.asset_id == asset)
                .map_or((assets.len(), 18), |(i, def)| (i + 1, def.decimals));
            self.scanned = self.scanned.saturating_add(visits);
            if self.first.is_none() {
                self.first = Some((asset, decimals));
            } else {
                self.by_asset.insert(asset, decimals);
            }
            return decimals;
        }
        // Type resolution only yields declared IDs, so all later lookups hit.
        // Keep the lexicographically first alias, just as the scan does.
        for def in assets.values() {
            self.by_asset.entry(def.asset_id).or_insert(def.decimals);
        }
        self.by_asset.get(&asset).copied().unwrap_or(18)
    }
}

fn parse_bound_input_value(
    raw: &str,
    expected_ty: IrType,
    bytes_mode: BytesBindingMode,
    span: SourceSpan,
    decimals: impl FnOnce(AssetId) -> u8,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    match expected_ty {
        IrType::Address => {
            let addr = parse_checked_address(raw, span, diagnostics)?;
            Some(TypedValue::constant(
                ConstValue::Address(addr),
                IrType::Address,
                span,
            ))
        }
        IrType::Uint256 => match parse_raw_u256(raw) {
            Ok(u) => Some(TypedValue::constant(
                ConstValue::Uint256(u),
                IrType::Uint256,
                span,
            )),
            Err(err) => {
                diagnostics.push(Diagnostic::new(DiagCode::E0103, err.to_string()).with_span(span));
                None
            }
        },
        IrType::Quantity { asset } | IrType::Shares { vault: asset } => {
            let parsed = raw.strip_prefix("raw:").map_or_else(
                || parse_decimal_to_u256(raw, decimals(asset)),
                parse_raw_u256,
            );
            match parsed {
                Ok(u) => Some(TypedValue::constant(
                    ConstValue::Quantity(Quantity::new(asset, u)),
                    expected_ty,
                    span,
                )),
                Err(err) => {
                    diagnostics
                        .push(Diagnostic::new(DiagCode::E0103, err.to_string()).with_span(span));
                    None
                }
            }
        }
        IrType::Int256 => parse_bound_int256(raw, span, diagnostics),
        IrType::Tick => parse_bound_tick(raw, span, diagnostics),
        IrType::Bps => {
            let Some(b) = raw.parse::<u32>().ok().and_then(|n| Bps::new(n).ok()) else {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3004, format!("invalid bps binding `{raw}`"))
                        .with_span(span),
                );
                return None;
            };
            Some(TypedValue::constant(ConstValue::Bps(b), IrType::Bps, span))
        }
        IrType::Bool => match raw {
            "true" => Some(TypedValue::constant(
                ConstValue::Bool(true),
                IrType::Bool,
                span,
            )),
            "false" => Some(TypedValue::constant(
                ConstValue::Bool(false),
                IrType::Bool,
                span,
            )),
            _ => {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E3004, format!("invalid bool binding `{raw}`"))
                        .with_span(span),
                );
                None
            }
        },
        _ => parse_bound_bytes_or_word(raw, expected_ty, bytes_mode, span, diagnostics),
    }
}

fn check_type_compat_val(
    expected: IrType,
    val: &TypedValue,
    expected_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if is_descriptor_ref(val) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "expected `{expected:?}`, got descriptor reference (`asset.*`/`position.*`)"
                ),
            )
            .with_span(val.span),
        );
        return false;
    }
    if is_null_const(val) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("expected `{expected:?}`, got `null`"),
            )
            .with_span(val.span),
        );
        return false;
    }
    check_type_compat(expected, val.ty, expected_span, val.span, diagnostics)
}

fn check_type_compat(
    expected: IrType,
    actual: IrType,
    expected_span: SourceSpan,
    actual_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if expected == actual {
        return true;
    }
    if let (IrType::Quantity { asset: exp }, IrType::Quantity { asset: act }) = (expected, actual) {
        diagnostics.push(asset_mismatch_diag(exp, act, expected_span, actual_span));
        return false;
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!("type mismatch: expected `{expected:?}`, got `{actual:?}`"),
        )
        .with_span(actual_span)
        .with_label(DiagnosticLabel {
            span: actual_span,
            message: format!("found `{actual:?}`"),
            is_primary: true,
        })
        .with_label(DiagnosticLabel {
            span: expected_span,
            message: format!("expected `{expected:?}` here"),
            is_primary: false,
        }),
    );
    false
}

fn check_quantity_asset(
    val: &TypedValue,
    expected: AssetId,
    expected_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if is_descriptor_ref(val) {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!(
                    "expected `Quantity<{expected}>`, got descriptor reference (`asset.*`/`position.*`)"
                ),
            )
            .with_span(val.span),
        );
        return false;
    }
    match val.ty {
        IrType::Quantity { asset } if asset == expected => true,
        IrType::Quantity { asset } => {
            diagnostics.push(asset_mismatch_diag(
                expected,
                asset,
                expected_span,
                val.span,
            ));
            false
        }
        IrType::Shares { vault } if vault == expected => true,
        IrType::Shares { vault } => {
            diagnostics.push(asset_mismatch_diag(
                expected,
                vault,
                expected_span,
                val.span,
            ));
            false
        }
        other => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("expected `Quantity<{expected}>`, got `{other:?}`"),
                )
                .with_span(val.span),
            );
            false
        }
    }
}

fn check_quantity_or_share_asset(
    val: &TypedValue,
    expected: AssetId,
    expected_span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    match val.ty {
        IrType::ReceiptNft { .. } => {
            // Let receipt-standard check emit `E3023` when targeting fungible protocols.
            true
        }
        _ => check_quantity_asset(val, expected, expected_span, diagnostics),
    }
}

fn expr_references_read(arena: &AstArena, expr_id: ExprId) -> bool {
    let Some(node) = arena.get_expr(expr_id) else {
        return false;
    };
    match node.kind {
        ExprKind::Traversal { root, ops } => {
            if let Some(root_node) = arena.get_expr(root)
                && let ExprKind::Var(r_sym) = root_node.kind
                && arena.resolve(r_sym) == Some("read")
            {
                return true;
            }
            expr_references_read(arena, root)
                || arena.traversal_ops(ops).iter().any(|op| {
                    matches!(op.kind, crate::ast::TraversalOpKind::Index(idx) if expr_references_read(arena, idx))
                })
        }
        ExprKind::Array(r) | ExprKind::FuncCall { args: r, .. } | ExprKind::TemplateParts(r) => {
            arena
                .expr_list(r)
                .iter()
                .any(|&child| expr_references_read(arena, child))
        }
        ExprKind::Object(r) => arena.object_entries(r).iter().any(|entry| {
            let key_hit =
                matches!(entry.key, ObjectKeyKind::Expr(ke) if expr_references_read(arena, ke));
            key_hit || expr_references_read(arena, entry.value)
        }),
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            expr_references_read(arena, cond)
                || expr_references_read(arena, then_expr)
                || expr_references_read(arena, else_expr)
        }
        ExprKind::Unary { expr, .. } => expr_references_read(arena, expr),
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_references_read(arena, lhs) || expr_references_read(arena, rhs)
        }
        ExprKind::ForExpr {
            collection,
            key_expr,
            value_expr,
            cond,
            ..
        } => {
            expr_references_read(arena, collection)
                || key_expr.is_some_and(|k| expr_references_read(arena, k))
                || expr_references_read(arena, value_expr)
                || cond.is_some_and(|c| expr_references_read(arena, c))
        }
        _ => false,
    }
}

fn collect_local_refs<'a>(arena: &'a AstArena, expr_id: ExprId, out: &mut Vec<&'a str>) {
    let Some(node) = arena.get_expr(expr_id) else {
        return;
    };
    match node.kind {
        ExprKind::Traversal { root, ops } => {
            if let Some(root_node) = arena.get_expr(root)
                && let ExprKind::Var(r_sym) = root_node.kind
                && matches!(arena.resolve(r_sym), Some("local" | "locals"))
                && let Some(first) = arena.traversal_ops(ops).first()
                && let crate::ast::TraversalOpKind::GetAttr(attr_sym) = first.kind
                && let Some(name) = arena.resolve(attr_sym)
            {
                out.push(name);
            }
            collect_local_refs(arena, root, out);
            for op in arena.traversal_ops(ops) {
                if let crate::ast::TraversalOpKind::Index(idx) = op.kind {
                    collect_local_refs(arena, idx, out);
                }
            }
        }
        ExprKind::Array(r) | ExprKind::FuncCall { args: r, .. } | ExprKind::TemplateParts(r) => {
            for &child in arena.expr_list(r) {
                collect_local_refs(arena, child, out);
            }
        }
        ExprKind::Object(r) => {
            for entry in arena.object_entries(r) {
                if let ObjectKeyKind::Expr(ke) = entry.key {
                    collect_local_refs(arena, ke, out);
                }
                collect_local_refs(arena, entry.value, out);
            }
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_local_refs(arena, cond, out);
            collect_local_refs(arena, then_expr, out);
            collect_local_refs(arena, else_expr, out);
        }
        ExprKind::Unary { expr, .. } => collect_local_refs(arena, expr, out),
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_local_refs(arena, lhs, out);
            collect_local_refs(arena, rhs, out);
        }
        ExprKind::ForExpr {
            collection,
            key_expr,
            value_expr,
            cond,
            ..
        } => {
            collect_local_refs(arena, collection, out);
            if let Some(k) = key_expr {
                collect_local_refs(arena, k, out);
            }
            collect_local_refs(arena, value_expr, out);
            if let Some(c) = cond {
                collect_local_refs(arena, c, out);
            }
        }
        _ => {}
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalVisit {
    Visiting,
    Done,
}

fn dfs_locals<'a>(
    root: &'a str,
    deps: &BTreeMap<&'a str, Vec<&'a str>>,
    pending: &'a BTreeMap<String, PendingLocal>,
    visit: &mut BTreeMap<&'a str, LocalVisit>,
    stack: &mut Vec<&'a str>,
    order: &mut Vec<&'a str>,
    diagnostics: &mut DiagnosticEnvelope,
) {
    visit.insert(root, LocalVisit::Visiting);
    stack.push(root);
    let mut frames: Vec<(&'a str, usize)> = vec![(root, 0)];

    while let Some((name, child_idx)) = frames.last_mut() {
        let cur_name = *name;
        let next_dep = deps.get(cur_name).and_then(|children| {
            let idx = *child_idx;
            if idx < children.len() {
                *child_idx = idx.saturating_add(1);
                children.get(idx).copied()
            } else {
                None
            }
        });
        let Some(dep) = next_dep else {
            frames.pop();
            stack.pop();
            visit.insert(cur_name, LocalVisit::Done);
            order.push(cur_name);
            continue;
        };
        let Some((dep_key, _)) = pending.get_key_value(dep) else {
            continue;
        };
        let dep_key_str = dep_key.as_str();
        match visit.get(dep_key_str).copied() {
            Some(LocalVisit::Visiting) => {
                let start = stack.iter().position(|&n| n == dep_key_str).unwrap_or(0);
                let mut path: Vec<&str> = stack.get(start..).unwrap_or(&[]).to_vec();
                path.push(dep_key_str);
                let span = pending.get(cur_name).map(|p| p.key_span);
                let mut diag = Diagnostic::new(
                    DiagCode::E2003,
                    format!("cyclic `locals` dependency detected: {}", path.join(" -> ")),
                );
                if let Some(sp) = span {
                    diag = diag.with_span(sp);
                }
                diagnostics.push(diag);
            }
            Some(LocalVisit::Done) => {}
            None => {
                visit.insert(dep_key_str, LocalVisit::Visiting);
                stack.push(dep_key_str);
                frames.push((dep_key_str, 0));
            }
        }
    }
}

struct StackStrBuf {
    buf: [u8; 128],
    len: usize,
}

impl StackStrBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    fn as_str(&self) -> Option<&str> {
        self.buf
            .get(..self.len)
            .and_then(|s| core::str::from_utf8(s).ok())
    }
}

impl core::fmt::Write for StackStrBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let end = self.len.checked_add(bytes.len()).ok_or(core::fmt::Error)?;
        let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

fn compute_custody_root(name: &str, chain: Chain, owner: Address, receipt_asset: AssetId) -> B256 {
    let mut w = CanonicalWriter::new("hpm.dev/v1/custody-root");
    w.write_str(name)
        .write_u64(chain.chain_id().0)
        .write_address(owner);
    let mut asset_buf = StackStrBuf::new();
    if write!(&mut asset_buf, "{receipt_asset}").is_ok()
        && let Some(asset_str) = asset_buf.as_str()
    {
        w.write_str(asset_str);
    } else {
        w.write_str(&receipt_asset.to_string());
    }
    w.finalize()
}

fn compute_snapshot_id(name: &str, chain: Chain, target: Address, selector: [u8; 4]) -> SnapshotId {
    let mut w = CanonicalWriter::new("hpm.dev/v1/snapshot-slot");
    w.write_str(name)
        .write_u64(chain.chain_id().0)
        .write_address(target)
        .write_bytes(&selector);
    SnapshotId(w.finalize())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::compile_str;

    #[test]
    fn bound_quantities_and_shares_use_first_alias_after_expansion() {
        // Both root names sort after the aliases added by the module and template.
        let module = r#"
asset "coin" {
  chain = "base"
  native = true
  decimals = 6
}
"#;
        let digest = hex::encode(Sha256::digest(module.as_bytes()));
        let mut opts = CompileOptions {
            modules: BTreeMap::from([("coins.hcl".to_owned(), module.to_owned())]),
            input_bindings: BTreeMap::from([
                ("amount".to_owned(), "1.25".to_owned()),
                ("receipt".to_owned(), "2.5".to_owned()),
                ("raw".to_owned(), "raw:0x2a".to_owned()),
                ("again".to_owned(), "0.001".to_owned()),
            ]),
            ..CompileOptions::default()
        };
        // Enough distinct bindings to exercise the initial scan for amount
        // and the full reverse index for receipt.
        let mut extra = String::new();
        for i in 1..=24 {
            let _ = writeln!(
                extra,
                r#"asset "t{i}" {{
  chain = "base"
  address = "0x{i:040}"
  decimals = 6
}}
input "v{i}" {{ type = "quantity(t{i})" }}"#
            );
            opts.input_bindings.insert(format!("v{i}"), "1".to_owned());
        }
        let root = format!(
            r#"
asset "z_base" {{
  chain = "base"
  native = true
  decimals = 18
}}
asset "z_main" {{
  chain = "mainnet"
  native = true
  decimals = 18
}}
input "amount" {{ type = "quantity(asset.z_base)" }}
{extra}
var "receipt" {{ type = "shares<asset.z_main>" }}
input "raw" {{ type = "shares(asset.z_base)" }}
input "again" {{ type = "quantity<asset.z_main>" }}
module "coins" {{
  source = "coins.hcl"
  sha256 = "sha256:{digest}"
}}
template "assets" {{
  asset "coin" {{
    chain = "mainnet"
    native = true
    decimals = 3
  }}
}}
use "desk" {{ template = "assets" }}
output "amount" {{ value = input.amount }}
output "receipt" {{ value = var.receipt }}
output "raw" {{ value = input.raw }}
output "again" {{ value = input.again }}
"#
        );
        let out = compile_str("root.hcl", root, None, &opts);
        let program = out.program.expect("mixed bindings compile");
        let base = AssetId::native(Chain::Base);
        let main = AssetId::native(Chain::EthereumMainnet);
        for (name, asset, units, ty) in [
            (
                "amount",
                base,
                1_250_000_u64,
                IrType::Quantity { asset: base },
            ),
            ("receipt", main, 2_500, IrType::Shares { vault: main }),
            ("raw", base, 42, IrType::Shares { vault: base }),
            ("again", main, 1, IrType::Quantity { asset: main }),
        ] {
            let output = program.outputs.get(name).expect("compiled output");
            assert_eq!(output.ty, ty, "type of {name}");
            let quantity = Quantity::new(asset, U256::from(units));
            assert_eq!(
                output.const_value,
                Some(ConstValue::Quantity(quantity)),
                "value of {name}"
            );
        }
    }

    #[test]
    fn missing_input_asset_defaults_to_eighteen_decimals() {
        let mut decimals = InputDecimals::default();
        let assets = BTreeMap::new();
        for i in 0..10 {
            let asset = AssetId::erc20(Chain::Base, Address::repeat_byte(i));
            assert_eq!(decimals.get(asset, &assets), 18, "fallback for {asset}");
        }
    }

    #[test]
    fn invalid_raw_binding_skips_decimals_and_keeps_parse_diagnostic() {
        let span = SourceSpan::new(hpm_domain::FileId(0), 2, 5);
        let mut diagnostics = DiagnosticEnvelope::new();
        let mut lookups = 0;
        let value = parse_bound_input_value(
            "raw:1.5",
            IrType::Shares {
                vault: AssetId::native(Chain::Base),
            },
            BytesBindingMode::Utf8String,
            span,
            |_| {
                lookups += 1;
                6
            },
            &mut diagnostics,
        );
        assert!(value.is_none(), "raw amounts must be integers");
        assert_eq!(lookups, 0, "raw amounts never need asset decimals");
        let error = parse_raw_u256("1.5").unwrap_err();
        assert_eq!(
            diagnostics.diagnostics,
            [Diagnostic::new(DiagCode::E0103, error.to_string()).with_span(span)],
            "preserve the parser error at the input label"
        );
    }

    #[test]
    fn local_collection_aliases_share_the_original_across_an_alias_chain() {
        let source = SourceFile::new(
            hpm_domain::FileId(0),
            "aliases.hcl",
            r"locals {
  leaf = local.middle
  middle = locals.original
  projected = local.original.rows
  original = { rows = [1, 2, 3] }
}",
        )
        .expect("valid test source");
        let parsed = parse_source(&source);
        let mut diagnostics = parsed.diagnostics;
        let block = ScheduledBlock {
            arena_idx: 0,
            block_id: *parsed.arena.top_blocks.first().expect("locals block"),
            instance_prefix: None,
            module_namespace: None,
            param_bindings: None,
        };
        let opts = CompileOptions::default();
        let mut state = CompilerState::new(None, &opts, 1);
        state.compile_locals(
            &[ModuleArena::Owned(Box::new(parsed.arena))],
            &[block],
            &mut diagnostics,
        );
        assert!(!diagnostics.has_errors(), "{diagnostics:?}");
        let original = state.locals.get("original").expect("original map");
        for name in ["middle", "leaf"] {
            let alias = state.locals.get(name).expect("shared alias");
            assert!(
                Arc::ptr_eq(original, alias),
                "alias {name} must share the map"
            );
        }
        let projected = state.locals.get("projected").expect("projected list");
        assert!(
            matches!(projected.as_const(), Some(ConstValue::List(rows)) if rows.len() == 3),
            "a projection must still evaluate"
        );
        let replacement = Arc::clone(projected);
        state.insert_local("original".to_owned(), replacement);
        let original = state.locals.get("original").expect("rebound source");
        let alias = state.locals.get("leaf").expect("snapshot of original");
        assert!(
            matches!(original.as_const(), Some(ConstValue::List(_))),
            "replacement must apply"
        );
        assert!(
            matches!(alias.as_const(), Some(ConstValue::Map(_))),
            "replacing a binding must leave its earlier aliases intact"
        );
    }

    #[test]
    fn local_aliases_preserve_template_shadowing_and_comprehension_projections() {
        let out = compile_str(
            "ledger.hcl",
            r#"
locals {
  limits = { a = [2, 3], b = [5, 8] }
  table = { a = [0], b = [0] }
}
template "ledger" {
  locals { table = local.limits }
  output "values" { value = [for n in local.table[param.desk] : n * 2] }
}
use "one" {
  template = "ledger"
  desk = "a"
  limits = { a = [55] }
}
use "two" {
  template = "ledger"
  desk = "b"
  limits = { b = [66] }
}
output "outside" { value = local.table.a }
"#,
            None,
            &CompileOptions::default(),
        );
        assert!(!out.diagnostics.has_errors(), "{:?}", out.diagnostics);
        let program = out.program.expect("successful compilation");
        for (name, values) in [
            ("one_values", vec![4_u64, 6]),
            ("two_values", vec![10, 16]),
            ("outside", vec![0]),
        ] {
            let output = program.outputs.get(name).expect("expected output");
            assert_eq!(
                output.const_value,
                Some(ConstValue::List(
                    values
                        .into_iter()
                        .map(|n| ConstValue::Uint256(U256::from(n)))
                        .collect()
                )),
                "value of {name}"
            );
        }
    }

    #[test]
    fn shared_virtual_modules_resolves_and_respects_per_call_override() {
        let mod_hcl = r#"
asset "shared_usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
"#;
        let mod_sha = hex::encode(Sha256::digest(mod_hcl.as_bytes()));
        let root_hcl = format!(
            r#"
workspace "shared_mod_test" {{
  schema_version = "1.0.0"
}}

module "m" {{
  source = "protocols/shared/mod.hcl"
  sha256 = "sha256:{mod_sha}"
}}
"#
        );

        let mut shared = BTreeMap::new();
        shared.insert(
            String::from("protocols/shared/mod.hcl"),
            String::from(mod_hcl),
        );
        let opts = CompileOptions {
            module_resolution: ModuleResolutionPolicy::RegistryOnly,
            shared_virtual_modules: Some(Arc::new(shared)),
            ..CompileOptions::default()
        };
        let out = compile_str("root.hcl", &root_hcl, None, &opts);
        assert!(
            out.program.is_some(),
            "shared_virtual_modules should resolve module cleanly: {:?}",
            out.diagnostics
        );
    }

    #[test]
    fn position_forest_linear_depth_checks_chain_cycle_and_missing_parent() {
        let header = r#"
workspace "forest_test" {
  schema_version = "1.0.0"
}
asset "eth" {
  chain    = "base"
  native   = true
  decimals = 18
}
asset "usdc" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
"#;
        // 1. Valid chain of depth 5
        let mut chain_hcl = String::from(header);
        chain_hcl.push_str(
            r#"
position "p0" {
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth
  base_currency    = asset.usdc
  layer_kind       = "funding_root"
}
"#,
        );
        for i in 1..=5usize {
            let prev = i.saturating_sub(1);
            let _ = writeln!(
                &mut chain_hcl,
                "position \"p{i}\" {{\n  parent = position.p{prev}\n  chain = \"base\"\n  receipt_standard = \"erc20\"\n  receipt_asset = asset.usdc\n  base_currency = asset.usdc\n  layer_kind = \"vault\"\n}}"
            );
        }
        let ok = compile_str("chain.hcl", &chain_hcl, None, &CompileOptions::default());
        let prog = ok.program.expect("deep valid forest compiles");
        let depths: Vec<u8> = prog.positions.iter().map(|p| p.layer_depth).collect();
        assert_eq!(depths, vec![0, 1, 2, 3, 4, 5], "depths must match chain");

        // 2. Cycle -> E2003
        let cycle_hcl = format!(
            "{header}\nposition \"a\" {{\n  parent = position.b\n  chain = \"base\"\n  receipt_standard = \"erc20\"\n  receipt_asset = asset.usdc\n  base_currency = asset.usdc\n  layer_kind = \"vault\"\n}}\nposition \"b\" {{\n  parent = position.a\n  chain = \"base\"\n  receipt_standard = \"erc20\"\n  receipt_asset = asset.usdc\n  base_currency = asset.usdc\n  layer_kind = \"vault\"\n}}\n"
        );
        let cyc = compile_str("cycle.hcl", &cycle_hcl, None, &CompileOptions::default());
        assert!(
            cyc.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E2003),
            "position cycle must emit E2003: {:?}",
            cyc.diagnostics
        );

        // 3. Missing parent -> E2002
        let missing_hcl = format!(
            "{header}\nposition \"orphan\" {{\n  parent = position.ghost\n  chain = \"base\"\n  receipt_standard = \"erc20\"\n  receipt_asset = asset.usdc\n  base_currency = asset.usdc\n  layer_kind = \"vault\"\n}}\n"
        );
        let miss = compile_str(
            "missing.hcl",
            &missing_hcl,
            None,
            &CompileOptions::default(),
        );
        assert!(
            miss.diagnostics
                .diagnostics
                .iter()
                .any(|d| d.code == DiagCode::E2002),
            "missing parent must emit E2002: {:?}",
            miss.diagnostics
        );
    }
}

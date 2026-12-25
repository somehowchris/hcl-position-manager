//! Pure-Rust sans-IO HCL analyzer combining `hpm-hcl::intel`, `hpm-registry`, and `hpm-flow`.
//!
//! Testable natively on `x86_64` via `cargo nextest run -p hpm-wasm` and exposed to `wasm32`
//! through [`crate`]'s five `#[wasm_bindgen]` JSON entrypoints.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use hpm_domain::{
    AssetId, AssetKind, AsyncExecutionStrategy, Availability, Chain, DependencyKind,
    ExecutionTarget, FileId, FlowNodeKind, NodeStateDto, SCHEMA_VERSION, SourceFile, SourceSpan,
    Stage,
};
use hpm_execution_ir::{IrOp, NodeId};
use hpm_flow::{FlowDagArena, FlowPlanOutput, FlowPlanner, FlowPlannerConfig};
use hpm_hcl::intel::{
    AsyncStrategyDto, DocumentSymbols, GraphEdgeKindDto, GraphModeDto, GraphNodeCategoryDto,
    GraphNodeStateDto, GraphStageDto, HclCompletionsResponse, HclDefinitionResponse,
    HclHoverResponse, IntelDiagnosticDto, LiveGraphBoundaryDto, LiveGraphBundleDto, LiveGraphDto,
    LiveGraphEdgeDto, LiveGraphNodeDto, LiveGraphSummaryDto, ProtocolCatalogIndex, SpanDto,
    Utf16LineIndex, Utf16Mapper, build_diagnostics, complete_at_cursor,
    complete_at_cursor_with_arena, cursor_recovery_patch_key, definition_at_cursor,
    definition_at_cursor_with_symbols, diagnostics_for_span, extract_ast_fallback_graph_from_arena,
    format_scaled_u256, hover_at_cursor, hover_at_cursor_with_arena, recover_parsed_arena,
};
use hpm_hcl::{
    AstArena, BlockKind, CompileMode, CompileOptions, CompiledCallArgValue, CompiledFile,
    CompiledModuleCache, CompiledProgram, CompiledStrategy, ExprKind, ModuleResolutionPolicy,
    blake3_hash_bytes, blake3_hash_str_map, compile_any_parsed_with_cache, parse_source,
};
use hpm_registry::ContractRegistry;
use serde::{Deserialize, Serialize};

/// Wire payload passed to `init_catalog` containing raw manifest, ABI JSON, and protocol HCL text.
#[derive(Clone, Debug, Deserialize)]
pub struct CatalogBundle {
    /// Raw UTF-8 `contracts/manifest.json` string.
    pub manifest_json: String,
    /// Map of relative ABI paths (e.g. `"abis/weth/WETH9.json"`) -> raw JSON strings.
    pub abis: BTreeMap<String, String>,
    /// Map of relative module paths (e.g. `"protocols/weth/protocol.hcl"`) -> raw HCL strings.
    pub modules: BTreeMap<String, String>,
}

/// Wire response returned by `init_catalog`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitCatalogResponse {
    /// `true` iff catalog verification succeeded cleanly.
    pub ok: bool,
    /// Number of indexed `.hcl` protocol/archetype modules.
    pub modules_loaded: usize,
    /// Number of SHA-256 verified contracts in [`ContractRegistry`].
    pub contracts_loaded: usize,
    /// Total number of indexed `template` definitions across all modules.
    pub templates_indexed: usize,
    /// Error message when `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Wire request accepted by `analyze`.
#[derive(Clone, Debug, Deserialize)]
pub struct HclAnalyzeRequest {
    /// Monotonic editor document revision echoed verbatim in [`HclAnalyzeResponse::version`].
    pub version: u64,
    /// Optional logical source file path (defaults to `"strategy.hcl"`).
    #[serde(default)]
    pub path: Option<String>,
    /// Full HCL editor buffer text.
    pub source: String,
    /// Optional UTF-16 caret offset used to compute [`HclAnalyzeResponse::active_node_id`].
    #[serde(default)]
    pub cursor_utf16: Option<usize>,
    /// Optional `input.<name>` / `var.<name>` bindings.
    #[serde(default)]
    pub input_bindings: BTreeMap<String, String>,
}

/// Wire request accepted by `complete`, `hover`, and `definition`.
#[derive(Clone, Debug, Deserialize)]
pub struct HclCursorRequest {
    /// Full HCL editor buffer text.
    pub source: String,
    /// Caret offset in UTF-16 code units.
    pub cursor_utf16: usize,
    /// Optional logical source file path.
    #[serde(default)]
    pub path: Option<String>,
}

/// Strategy schema generation reported on [`HclAnalyzeResponse`].
#[expect(
    clippy::exhaustive_enums,
    reason = "closed schema generation tag matching wire contract"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaGenerationDto {
    /// Schema 1.x imperative strategy.
    V1,
    /// Schema 2.0.0 desired-state strategy.
    V2,
}

/// Complete response envelope emitted by `analyze`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclAnalyzeResponse {
    /// Canonical wire schema version (`"1.0.0"`).
    pub schema_version: String,
    /// Echoed monotonic revision from [`HclAnalyzeRequest::version`].
    pub version: u64,
    /// `true` iff zero error diagnostics were produced.
    pub ok: bool,
    /// Canonical `0x...` `ProgramId` when compilation succeeded.
    pub program_id: Option<String>,
    /// Detected HCL schema generation (`"v1"` or `"v2"`).
    pub schema_generation: SchemaGenerationDto,
    /// Remapped `FileId(0)` diagnostics with UTF-16 spans and quick-fixes.
    pub diagnostics: Vec<IntelDiagnosticDto>,
    /// Solved 5-pass execution DAG (or AST fallback when source has errors).
    pub graph: LiveGraphDto,
    /// Graph node ID enclosing [`HclAnalyzeRequest::cursor_utf16`], if any.
    pub active_node_id: Option<String>,
}

/// Verified in-memory contract registry, shared raw module map, and pre-parsed template index.
#[derive(Debug)]
pub struct LoadedCatalog {
    /// SHA-256 verified contract & ABI registry.
    pub registry: ContractRegistry,
    /// Shared raw HCL text per canonical relative module path (`protocols/.../*.hcl`), passed to
    /// `CompileOptions::shared_virtual_modules` via `O(1)` `Arc::clone`.
    pub modules: Arc<BTreeMap<String, String>>,
    /// Pre-parsed protocol module & template index.
    pub index: ProtocolCatalogIndex,
    /// Content-addressed cache of pre-parsed V1 module ASTs and lazily compiled V2 providers.
    pub module_cache: Arc<CompiledModuleCache>,
    /// Precomputed BLAKE3 fingerprint of `registry` paired with `module_cache`.
    pub registry_digest: [u8; 32],
}

impl LoadedCatalog {
    /// Parses and cryptographically verifies a [`CatalogBundle`] JSON payload completely in memory.
    ///
    /// # Errors
    ///
    /// Returns an error string if JSON decoding or SHA-256 / ABI verification fails.
    pub fn from_bundle_json(catalog_json: &str) -> Result<Self, String> {
        let bundle: CatalogBundle = serde_json::from_str(catalog_json)
            .map_err(|err| format!("invalid catalog bundle JSON: {err}"))?;
        let registry = ContractRegistry::from_in_memory(&bundle.manifest_json, &bundle.abis)
            .map_err(|err| format!("contract registry verification failed: {err}"))?;
        let (index, module_cache) =
            ProtocolCatalogIndex::build_with_module_cache(&bundle.modules, Some(&registry));
        let registry_digest = module_cache
            .registry_digest()
            .unwrap_or_else(|| CompiledModuleCache::registry_fingerprint(&registry));
        Ok(Self {
            registry,
            modules: Arc::new(bundle.modules),
            index,
            module_cache: Arc::new(module_cache),
            registry_digest,
        })
    }

    /// Builds a clean [`InitCatalogResponse`] summarizing loaded catalog counts.
    #[must_use]
    pub fn init_summary(&self) -> InitCatalogResponse {
        InitCatalogResponse {
            ok: true,
            modules_loaded: self.index.module_count(),
            contracts_loaded: self.registry.contract_count(),
            templates_indexed: self.index.template_count(),
            error: None,
        }
    }
}

/// Hard cap on HCL source byte length accepted by the browser WASM analyzer (2 MiB).
const MAX_WASM_SOURCE_BYTES: usize = 2 * 1024 * 1024;

/// Cached best-effort recovered AST and lazy symbol table for syntax-error buffers so
/// `complete`, `hover`, and `definition` reuse the recovery computed during `analyze` with zero
/// redundant `hcl-edit` re-parses.
#[derive(Debug)]
struct CachedRecoveredView {
    patch_key: Option<(usize, usize)>,
    arena: Option<AstArena>,
    syms: Option<DocumentSymbols>,
}

/// Single-slot parsed document cache shared across `analyze`, `complete`, `hover`, and
/// `definition` calls on the same editor buffer (zero clones on cursor queries).
#[derive(Debug)]
pub(crate) struct CachedDoc {
    source_hash: [u8; 32],
    source_len: usize,
    input_bindings_hash: [u8; 32],
    path: Option<String>,
    has_syntax_errors: bool,
    /// Cursor recovery patch key used to construct `last_response.graph` when `has_syntax_errors`.
    /// Stored separately from `recovered` because `complete`/`hover`/`definition` may update
    /// `recovered` without rebuilding `last_response.graph`.
    fallback_graph_patch_key: Option<(usize, usize)>,
    arena: AstArena,
    line_index: Utf16LineIndex,
    syms: Option<DocumentSymbols>,
    recovered: Option<CachedRecoveredView>,
    last_response: Option<HclAnalyzeResponse>,
}

impl CachedDoc {
    pub(crate) fn matches_source(&self, source_hash: [u8; 32], source_len: usize) -> bool {
        self.source_hash == source_hash && self.source_len == source_len
    }

    pub(crate) fn matches_analyze_key(
        &self,
        source: &str,
        source_hash: [u8; 32],
        input_bindings_hash: [u8; 32],
        path: Option<&str>,
        cursor_utf16: Option<usize>,
    ) -> bool {
        if !self.matches_source(source_hash, source.len())
            || self.input_bindings_hash != input_bindings_hash
            || self.path.as_deref() != path
        {
            return false;
        }
        if self.has_syntax_errors {
            let desired_patch_key = cursor_utf16.and_then(|c| {
                let mapper = Utf16Mapper::from_index(source, &self.line_index);
                cursor_recovery_patch_key(source, mapper.utf16_to_byte(c))
            });
            if self.fallback_graph_patch_key != desired_patch_key {
                return false;
            }
        }
        true
    }

    /// Returns `(arena, syms, line_index)` for cursor queries at `cursor_utf16`, reusing the
    /// cached strict or recovered AST with zero redundant parses even on syntax-error edits.
    fn ensure_cursor_view(
        &mut self,
        source: &str,
        cursor_utf16: usize,
    ) -> (&AstArena, &DocumentSymbols, &Utf16LineIndex) {
        if !self.has_syntax_errors {
            let syms = self
                .syms
                .get_or_insert_with(|| DocumentSymbols::from_arena(&self.arena));
            return (&self.arena, syms, &self.line_index);
        }

        let cursor_byte = {
            let mapper = Utf16Mapper::from_index(source, &self.line_index);
            mapper.utf16_to_byte(cursor_utf16)
        };
        let patch_key = cursor_recovery_patch_key(source, cursor_byte);

        // Reuse the cached recovered view whenever its patch key matches, OR when the cursor is
        // on a complete line (`patch_key.is_none()`, e.g. hovering an earlier declaration while
        // another line is mid-typing) since blanking a different incomplete line leaves all
        // complete lines intact.
        let needs_rebuild = self
            .recovered
            .as_ref()
            .is_none_or(|rec| patch_key.is_some() && rec.patch_key != patch_key);

        if needs_rebuild {
            let recovered_arena = recover_parsed_arena(source, Some(cursor_byte), &self.arena);
            self.recovered = Some(CachedRecoveredView {
                patch_key,
                arena: recovered_arena,
                syms: None,
            });
        }

        if let Some(rec) = self.recovered.as_mut() {
            let arena_ref = rec.arena.as_ref().unwrap_or(&self.arena);
            let syms = rec
                .syms
                .get_or_insert_with(|| DocumentSymbols::from_arena(arena_ref));
            (arena_ref, syms, &self.line_index)
        } else {
            let syms = self
                .syms
                .get_or_insert_with(|| DocumentSymbols::from_arena(&self.arena));
            (&self.arena, syms, &self.line_index)
        }
    }

    /// Updates cursor-only fields (`version`, `active_node_id`) on the cached response in place
    /// and returns a shared reference for zero-clone JSON encoding.
    pub(crate) fn refresh_response_for_cursor(
        &mut self,
        version: u64,
        cursor_utf16: Option<usize>,
    ) -> Option<&HclAnalyzeResponse> {
        let resp = self.last_response.as_mut()?;
        resp.version = version;
        resp.active_node_id =
            cursor_utf16.and_then(|c| compute_active_node_id(&resp.graph.nodes, c));
        Some(resp)
    }

    /// Moves a newly computed [`HclAnalyzeResponse`] into the cache slot (zero clones).
    pub(crate) fn store_response(&mut self, resp: HclAnalyzeResponse) {
        self.last_response = Some(resp);
    }
}

/// Controls whether `analyze_hcl_internal` retains parsed artifacts for the WASM document cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetainCache {
    Skip,
    Populate,
}

fn empty_analyze_response(version: u64) -> HclAnalyzeResponse {
    HclAnalyzeResponse {
        schema_version: String::from(SCHEMA_VERSION),
        version,
        ok: false,
        program_id: None,
        schema_generation: SchemaGenerationDto::V1,
        diagnostics: Vec::new(),
        graph: empty_graph(),
        active_node_id: None,
    }
}

/// Compiles `req.source`, generates diagnostics + quick-fixes, runs the 5-pass `FlowPlanner` when
/// valid (or AST fallback otherwise), and computes `active_node_id`.
#[must_use]
pub fn analyze_hcl(catalog: Option<&LoadedCatalog>, req: &HclAnalyzeRequest) -> HclAnalyzeResponse {
    analyze_hcl_internal(catalog, req, RetainCache::Skip).0
}

fn build_syntax_error_fallback(
    req: &HclAnalyzeRequest,
    retain: RetainCache,
    root_arena: &AstArena,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
    schema_generation: &mut SchemaGenerationDto,
) -> (LiveGraphDto, Option<CachedRecoveredView>) {
    let source = req.source.as_str();
    let cursor_byte = req.cursor_utf16.map(|c| mapper.utf16_to_byte(c));
    let patch_key = cursor_byte.and_then(|cb| cursor_recovery_patch_key(source, cb));
    let recovered_arena = recover_parsed_arena(source, cursor_byte, root_arena);
    let display_arena = recovered_arena.as_ref().unwrap_or(root_arena);
    *schema_generation = detect_schema_generation(display_arena);
    let graph = extract_ast_fallback_graph_from_arena(display_arena, mapper, diagnostics);
    let cached_view = (retain == RetainCache::Populate).then_some(CachedRecoveredView {
        patch_key,
        arena: recovered_arena,
        syms: None,
    });
    (graph, cached_view)
}

fn build_compile_options(
    catalog: Option<&LoadedCatalog>,
    raw_bindings: &BTreeMap<String, String>,
) -> CompileOptions {
    let mut input_bindings = BTreeMap::new();
    for (k, v) in raw_bindings {
        input_bindings.insert(String::from(k.as_str()), String::from(v.as_str()));
    }
    CompileOptions {
        mode: CompileMode::Check,
        module_resolution: ModuleResolutionPolicy::RegistryOnly,
        input_bindings,
        shared_virtual_modules: catalog.map(|c| Arc::clone(&c.modules)),
        ..CompileOptions::default()
    }
}

/// Single-parse analysis pipeline that optionally returns a [`CachedDoc`] so subsequent cursor
/// requests (`analyze` cursor move, `complete`, `hover`, `definition`) reuse `AstArena`,
/// `Utf16LineIndex`, and compiled graph without re-parsing or cloning.
pub(crate) fn analyze_hcl_internal(
    catalog: Option<&LoadedCatalog>,
    req: &HclAnalyzeRequest,
    retain: RetainCache,
) -> (HclAnalyzeResponse, Option<CachedDoc>) {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return (empty_analyze_response(req.version), None);
    }
    let path = req.path.as_deref().unwrap_or("strategy.hcl");
    let Ok(source_file) = SourceFile::new(FileId(0), path, req.source.as_str()) else {
        return (empty_analyze_response(req.version), None);
    };

    // Parse `req.source` strictly ONCE and reuse the resulting AST across schema detection,
    // compilation, diagnostics, solved/fallback graph extraction, and cursor-intel caching.
    let parsed = parse_source(&source_file);
    let has_syntax_errors = parsed.diagnostics.has_errors();
    let mut schema_generation = detect_schema_generation(&parsed.arena);
    let line_index = Utf16LineIndex::new(req.source.as_str());
    let mapper = Utf16Mapper::from_index(req.source.as_str(), &line_index);

    let options = build_compile_options(catalog, &req.input_bindings);

    let registry = catalog.map(|c| &c.registry);
    let cat_index = catalog.map(|c| &c.index);
    let (outcome, root_arena) = compile_any_parsed_with_cache(
        parsed,
        registry,
        &options,
        catalog.map(|c| c.module_cache.as_ref()),
        catalog.map(|c| c.registry_digest),
    );
    let diagnostics = build_diagnostics(
        req.source.as_str(),
        &mapper,
        &root_arena,
        &outcome.diagnostics,
        cat_index,
        registry,
    );
    let ok = !diagnostics
        .iter()
        .any(|d| d.severity == hpm_hcl::intel::DiagnosticSeverityDto::Error);

    let mut cached_recovered: Option<CachedRecoveredView> = None;
    let (program_id, graph) = match outcome.file {
        Some(CompiledFile::V1(program)) => (
            Some(format!("{}", program.program_id)),
            build_solved_v1_graph(&program, &root_arena, &mapper, &diagnostics, registry),
        ),
        Some(CompiledFile::V2(strategy)) => (
            Some(format!("{}", strategy.program_digest)),
            build_solved_v2_graph(&strategy, &root_arena, &mapper, &diagnostics),
        ),
        None => {
            if has_syntax_errors {
                let (fallback_graph, view) = build_syntax_error_fallback(
                    req,
                    retain,
                    &root_arena,
                    &mapper,
                    &diagnostics,
                    &mut schema_generation,
                );
                cached_recovered = view;
                (None, fallback_graph)
            } else {
                (
                    None,
                    extract_ast_fallback_graph_from_arena(&root_arena, &mapper, &diagnostics),
                )
            }
        }
    };

    let active_node_id = req
        .cursor_utf16
        .and_then(|caret| compute_active_node_id(&graph.nodes, caret));

    let fallback_graph_patch_key = cached_recovered.as_ref().and_then(|v| v.patch_key);
    let cached = match retain {
        RetainCache::Skip => None,
        RetainCache::Populate => Some(CachedDoc {
            source_hash: blake3_hash_bytes(req.source.as_bytes()),
            source_len: req.source.len(),
            input_bindings_hash: blake3_hash_str_map(&req.input_bindings),
            path: req.path.as_deref().map(String::from),
            has_syntax_errors,
            fallback_graph_patch_key,
            arena: root_arena,
            line_index,
            syms: None,
            recovered: cached_recovered,
            last_response: None,
        }),
    };

    (
        HclAnalyzeResponse {
            schema_version: String::from(SCHEMA_VERSION),
            version: req.version,
            ok,
            program_id,
            schema_generation,
            diagnostics,
            graph,
            active_node_id,
        },
        cached,
    )
}

/// Computes instant context-aware completions at `req.cursor_utf16`.
#[must_use]
pub fn complete_hcl(
    catalog: Option<&LoadedCatalog>,
    req: &HclCursorRequest,
) -> HclCompletionsResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclCompletionsResponse {
            items: Vec::new(),
            replace_from_utf16: 0,
        };
    }
    complete_at_cursor(
        req.source.as_str(),
        req.cursor_utf16,
        catalog.map(|c| &c.index),
        catalog.map(|c| &c.registry),
    )
}

/// Computes completions borrowing a cached [`CachedDoc`] when it matches `req.source`.
pub(crate) fn complete_hcl_with_cache(
    catalog: Option<&LoadedCatalog>,
    req: &HclCursorRequest,
    cache: Option<&mut CachedDoc>,
) -> HclCompletionsResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclCompletionsResponse {
            items: Vec::new(),
            replace_from_utf16: 0,
        };
    }
    let cat_index = catalog.map(|c| &c.index);
    let registry = catalog.map(|c| &c.registry);
    if let Some(doc) = cache {
        let source_hash = blake3_hash_bytes(req.source.as_bytes());
        if doc.matches_source(source_hash, req.source.len()) {
            let (arena, syms, line_index) =
                doc.ensure_cursor_view(req.source.as_str(), req.cursor_utf16);
            let mapper = Utf16Mapper::from_index(req.source.as_str(), line_index);
            return complete_at_cursor_with_arena(
                req.source.as_str(),
                req.cursor_utf16,
                &mapper,
                arena,
                syms,
                cat_index,
                registry,
            );
        }
    }
    complete_at_cursor(req.source.as_str(), req.cursor_utf16, cat_index, registry)
}

/// Computes instant hover metadata at `req.cursor_utf16`.
#[must_use]
pub fn hover_hcl(catalog: Option<&LoadedCatalog>, req: &HclCursorRequest) -> HclHoverResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclHoverResponse { hover: None };
    }
    hover_at_cursor(
        req.source.as_str(),
        req.cursor_utf16,
        catalog.map(|c| &c.index),
        catalog.map(|c| &c.registry),
    )
}

/// Computes hover metadata borrowing a cached [`CachedDoc`] when it matches `req.source`.
pub(crate) fn hover_hcl_with_cache(
    catalog: Option<&LoadedCatalog>,
    req: &HclCursorRequest,
    cache: Option<&mut CachedDoc>,
) -> HclHoverResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclHoverResponse { hover: None };
    }
    let cat_index = catalog.map(|c| &c.index);
    let registry = catalog.map(|c| &c.registry);
    if let Some(doc) = cache {
        let source_hash = blake3_hash_bytes(req.source.as_bytes());
        if doc.matches_source(source_hash, req.source.len()) {
            let (arena, syms, line_index) =
                doc.ensure_cursor_view(req.source.as_str(), req.cursor_utf16);
            let mapper = Utf16Mapper::from_index(req.source.as_str(), line_index);
            return hover_at_cursor_with_arena(
                req.source.as_str(),
                req.cursor_utf16,
                &mapper,
                arena,
                syms,
                cat_index,
                registry,
            );
        }
    }
    hover_at_cursor(req.source.as_str(), req.cursor_utf16, cat_index, registry)
}

/// Resolves go-to-definition at `req.cursor_utf16`.
#[must_use]
pub fn definition_hcl(
    catalog: Option<&LoadedCatalog>,
    req: &HclCursorRequest,
) -> HclDefinitionResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclDefinitionResponse { definition: None };
    }
    definition_at_cursor(
        req.source.as_str(),
        req.cursor_utf16,
        catalog.map(|c| &c.index),
    )
}

/// Resolves go-to-definition borrowing a cached [`CachedDoc`] when it matches `req.source`.
pub(crate) fn definition_hcl_with_cache(
    catalog: Option<&LoadedCatalog>,
    req: &HclCursorRequest,
    cache: Option<&mut CachedDoc>,
) -> HclDefinitionResponse {
    if req.source.len() > MAX_WASM_SOURCE_BYTES {
        return HclDefinitionResponse { definition: None };
    }
    let cat_index = catalog.map(|c| &c.index);
    if let Some(doc) = cache {
        let source_hash = blake3_hash_bytes(req.source.as_bytes());
        if doc.matches_source(source_hash, req.source.len()) {
            let (_arena, syms, line_index) =
                doc.ensure_cursor_view(req.source.as_str(), req.cursor_utf16);
            let mapper = Utf16Mapper::from_index(req.source.as_str(), line_index);
            return definition_at_cursor_with_symbols(
                req.source.as_str(),
                req.cursor_utf16,
                &mapper,
                syms,
                cat_index,
            );
        }
    }
    definition_at_cursor(req.source.as_str(), req.cursor_utf16, cat_index)
}

// ============================================================================
// Solved 5-Pass FlowPlanner DAG Assembly & FileId(0) Span Remapping
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "merges compiled positions, 5-pass FlowPlanner vertices/edges/bundles/boundaries, and FileId(0) spans"
)]
fn build_solved_v1_graph(
    program: &CompiledProgram,
    root_arena: &AstArena,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
    registry: Option<&ContractRegistry>,
) -> LiveGraphDto {
    let default_sender = program.workspace.default_owner.unwrap_or(Address::ZERO);
    let default_base = program
        .workspace
        .base_currency
        .unwrap_or_else(|| AssetId::native(Chain::Base));

    let plan_opt = FlowDagArena::from_program_ir(
        &program.ir,
        program.workspace.default_backend,
        default_sender,
        Address::ZERO,
    )
    .and_then(|arena| {
        let mut cfg = FlowPlannerConfig::new(default_base);
        cfg.async_strategy = program.workspace.async_strategy;
        FlowPlanner::new(cfg).plan(arena, Vec::new())
    });

    let use_spans = collect_root_use_spans(root_arena);
    let asset_names = build_asset_name_lookup(program);
    let async_strategy = map_async_strategy(program.workspace.async_strategy);

    let mut nodes: Vec<LiveGraphNodeDto> = Vec::new();
    let mut edges: Vec<LiveGraphEdgeDto> = Vec::new();
    let mut chains_set: BTreeSet<String> = BTreeSet::new();
    let mut edge_seq = 0usize;

    // 1. Emit position hierarchy nodes (`pos:<id>`) and `position_parent` edges.
    let mut pos_ids_set: BTreeSet<String> = BTreeSet::new();
    for pos in &program.positions {
        let pos_id_str = pos.id.as_str();
        pos_ids_set.insert(String::from(pos_id_str));
        let chain_slug = String::from(pos.chain.slug());
        chains_set.insert(String::from(chain_slug.as_str()));

        let protocol = pos
            .protocol_slug
            .as_deref()
            .map(String::from)
            .or_else(|| pos.protocol.map(|p| String::from(p.tag())));
        let receipt_label = format_asset_id(pos.receipt_asset, &asset_names);
        let mapped_span = remap_root_span(Some(pos.span), pos_id_str, &use_spans, mapper);
        let (diag_sev, diag_count) =
            mapped_span.map_or((None, 0), |sp| diagnostics_for_span(sp, diagnostics));

        nodes.push(LiveGraphNodeDto {
            id: format!("pos:{pos_id_str}"),
            label: String::from(pos_id_str),
            kind: String::from("position"),
            category: GraphNodeCategoryDto::Position,
            chain: chain_slug,
            protocol,
            wave: 0,
            bundle_id: None,
            stage: GraphStageDto::Const,
            state: GraphNodeStateDto::Ready,
            position_id: Some(String::from(pos_id_str)),
            inputs: Vec::new(),
            outputs: vec![receipt_label],
            span: mapped_span,
            diagnostic_severity: diag_sev,
            diagnostic_count: diag_count,
        });
    }

    for pos in &program.positions {
        if let Some(parent_id) = &pos.parent
            && pos_ids_set.contains(parent_id.as_str())
        {
            edges.push(LiveGraphEdgeDto {
                id: format!("e:{edge_seq}"),
                from: format!("pos:{}", parent_id.as_str()),
                to: format!("pos:{}", pos.id.as_str()),
                kind: GraphEdgeKindDto::PositionParent,
                label: Some(String::from(pos.layer_kind.as_str())),
                asset: Some(format_asset_id(pos.receipt_asset, &asset_names)),
                amount_display: None,
            });
            edge_seq = edge_seq.saturating_add(1);
        }
    }

    // 2. Merge solved 5-pass `FlowPlanner` vertices, edges, bundles, and async boundaries.
    let mut bundles_out: Vec<LiveGraphBundleDto> = Vec::new();
    let mut boundaries_out: Vec<LiveGraphBoundaryDto> = Vec::new();
    let mut plan_id_out: Option<String> = None;
    let mut pooled_reads = 0u32;
    let mut coalesced_approvals = 0u32;
    let mut netted_flows = 0usize;
    let mut merged_swaps = 0u32;
    let mut eliminated_bridges = 0u32;

    if let Ok(plan) = plan_opt {
        plan_id_out = Some(format!("{}", plan.response.plan_id));
        pooled_reads = plan.response.optimization_summary.pooled_reads_count;
        coalesced_approvals = plan.response.optimization_summary.coalesced_approvals_count;
        netted_flows = plan.response.optimization_summary.netted_flows.len();
        merged_swaps = plan.response.optimization_summary.merged_swap_groups;
        eliminated_bridges = plan.response.optimization_summary.eliminated_bridges_count;

        append_solved_dag_elements(
            &plan,
            program,
            &use_spans,
            &asset_names,
            &pos_ids_set,
            mapper,
            diagnostics,
            registry,
            &mut chains_set,
            &mut nodes,
            &mut edges,
            &mut edge_seq,
            &mut bundles_out,
            &mut boundaries_out,
        );
    }

    let chains: Vec<String> = chains_set.into_iter().collect();
    let position_count = nodes
        .iter()
        .filter(|n| n.category == GraphNodeCategoryDto::Position)
        .count();
    let action_count = nodes.len().saturating_sub(position_count);
    let distinct_waves: BTreeSet<u16> = nodes.iter().map(|n| n.wave).collect();
    let mode = if nodes.is_empty() {
        GraphModeDto::Empty
    } else {
        GraphModeDto::Solved
    };

    LiveGraphDto {
        mode,
        plan_id: plan_id_out,
        async_strategy,
        chains: chains.iter().map(|c| String::from(c.as_str())).collect(),
        summary: LiveGraphSummaryDto {
            node_count: nodes.len(),
            edge_count: edges.len(),
            position_count,
            action_count,
            wave_count: distinct_waves.len(),
            bundle_count: bundles_out.len(),
            async_boundary_count: boundaries_out.len(),
            chains,
            pooled_reads,
            coalesced_approvals,
            netted_flows,
            merged_swaps,
            eliminated_bridges,
        },
        nodes,
        edges,
        bundles: bundles_out,
        boundaries: boundaries_out,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "appends solved FlowPlanOutput vertices, edges, bundles, and boundaries into output collections"
)]
#[expect(
    clippy::too_many_lines,
    reason = "single pass projecting FlowNode, FlowEdge, AtomicBundle, and AsyncBoundary DTOs"
)]
fn append_solved_dag_elements(
    plan: &FlowPlanOutput,
    program: &CompiledProgram,
    use_spans: &[(&str, SourceSpan)],
    asset_names: &BTreeMap<AssetId, String>,
    pos_ids_set: &BTreeSet<String>,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
    registry: Option<&ContractRegistry>,
    chains_set: &mut BTreeSet<String>,
    nodes: &mut Vec<LiveGraphNodeDto>,
    edges: &mut Vec<LiveGraphEdgeDto>,
    edge_seq: &mut usize,
    bundles_out: &mut Vec<LiveGraphBundleDto>,
    boundaries_out: &mut Vec<LiveGraphBoundaryDto>,
) {
    let mut kept_dag_indices: BTreeSet<u32> = BTreeSet::new();
    let position_call_index = PositionCallIndex::from_positions(&program.positions, use_spans);

    // Map DAG node index -> position_id and incoming DAG predecessor position_ids using flat
    // sorted Vecs (`O((V + E) log V)`, zero extra BTreeMap monomorphization in wasm32).
    let mut node_pos_by_idx: Vec<(u32, &str)> = Vec::new();
    for flow_node in &plan.response.dag.nodes {
        if let Some(pos_id) = &flow_node.position_id {
            node_pos_by_idx.push((flow_node.idx.0, pos_id.as_str()));
        }
    }
    node_pos_by_idx.sort_unstable_by_key(|&(idx, _)| idx);

    let mut pred_positions_by_node: Vec<(u32, &str)> = Vec::new();
    if !node_pos_by_idx.is_empty() {
        for flow_edge in &plan.response.dag.edges {
            if let Ok(found) = node_pos_by_idx.binary_search_by_key(&flow_edge.from.0, |&(i, _)| i)
                && let Some(&(_, src_pos)) = node_pos_by_idx.get(found)
            {
                pred_positions_by_node.push((flow_edge.to.0, src_pos));
            }
        }
        pred_positions_by_node.sort_unstable_by_key(|&(to_idx, _)| to_idx);
    }

    for flow_node in &plan.response.dag.nodes {
        if flow_node.kind == FlowNodeKind::CompilePure {
            continue;
        }
        kept_dag_indices.insert(flow_node.idx.0);

        let ir_node = program.ir.graph.get_node(NodeId(flow_node.idx.0));
        let contract_call = program.contract_call_for_node(NodeId(flow_node.idx.0));

        let (kind_str, category) = classify_flow_node(flow_node.kind, ir_node, contract_call);
        let chain_slug = String::from(flow_node.chain.slug());
        chains_set.insert(String::from(chain_slug.as_str()));

        let protocol = extract_node_protocol(ir_node, contract_call, registry);
        let stage = classify_node_stage(flow_node.stage, flow_node.kind, ir_node);
        let node_state = map_node_state(flow_node.state);

        let mut inputs: Vec<String> = flow_node
            .token_in
            .iter()
            .map(|t| String::from(t.display.as_str()))
            .collect();
        let mut outputs: Vec<String> = flow_node
            .token_out
            .iter()
            .map(|t| String::from(t.display.as_str()))
            .collect();

        if let Some(cc) = contract_call
            && !cc.native_value.is_zero()
            && inputs.is_empty()
        {
            inputs.push(format!("{} ETH", format_scaled_u256(cc.native_value, 18)));
        }
        if let Some(ir) = ir_node {
            match &ir.op {
                IrOp::Swap {
                    asset_in,
                    asset_out,
                    ..
                }
                | IrOp::Bridge {
                    asset_in,
                    asset_out,
                    ..
                } => {
                    if inputs.is_empty() {
                        inputs.push(format_asset_id(*asset_in, asset_names));
                    }
                    if outputs.is_empty() {
                        outputs.push(format_asset_id(*asset_out, asset_names));
                    }
                }
                _ => {}
            }
        }

        let label = contract_call.map_or_else(
            || String::from(flow_node.label.as_str()),
            |cc| {
                let clean_label = cc.label.strip_prefix("call.").unwrap_or(cc.label.as_str());
                let clean_alias = demangle_contract_alias(cc.contract_alias.as_str());
                cc.method_name.as_ref().map_or_else(
                    || String::from(clean_label),
                    |method| format!("{clean_label} ({clean_alias}::{method})"),
                )
            },
        );

        let remap_hint = contract_call.map_or(flow_node.label.as_str(), |cc| cc.label.as_str());
        let mapped_span = remap_root_span(flow_node.source_span, remap_hint, use_spans, mapper);
        let (diag_sev, diag_count) =
            mapped_span.map_or((None, 0), |sp| diagnostics_for_span(sp, diagnostics));

        let dag_node_id = format!("dag:{}", flow_node.idx.0);

        // Link position-targeted actions and payable/receipt-minting contract calls cleanly to positions.
        if let Some(pos_id) = &flow_node.position_id
            && pos_ids_set.contains(pos_id.as_str())
        {
            edges.push(LiveGraphEdgeDto {
                id: format!("e:{}", *edge_seq),
                from: format!("pos:{}", pos_id.as_str()),
                to: String::from(dag_node_id.as_str()),
                kind: GraphEdgeKindDto::AssetFlow,
                label: Some(String::from(kind_str)),
                asset: None,
                amount_display: None,
            });
            *edge_seq = edge_seq.saturating_add(1);
        } else if let Some(cc) = contract_call {
            let pred_start =
                pred_positions_by_node.partition_point(|&(to_idx, _)| to_idx < flow_node.idx.0);
            let pred_end =
                pred_positions_by_node.partition_point(|&(to_idx, _)| to_idx <= flow_node.idx.0);
            let pred_slice = pred_positions_by_node
                .get(pred_start..pred_end)
                .unwrap_or(&[]);
            link_contract_call_to_positions(
                cc,
                dag_node_id.as_str(),
                use_spans,
                pred_slice,
                &position_call_index,
                asset_names,
                edges,
                edge_seq,
            );
        }

        nodes.push(LiveGraphNodeDto {
            id: dag_node_id,
            label,
            kind: String::from(kind_str),
            category,
            chain: chain_slug,
            protocol,
            wave: flow_node.wave,
            bundle_id: flow_node.bundle_id,
            stage,
            state: node_state,
            position_id: flow_node
                .position_id
                .as_ref()
                .map(|p| String::from(p.as_str())),
            inputs,
            outputs,
            span: mapped_span,
            diagnostic_severity: diag_sev,
            diagnostic_count: diag_count,
        });
    }

    for flow_edge in &plan.response.dag.edges {
        if !kept_dag_indices.contains(&flow_edge.from.0)
            || !kept_dag_indices.contains(&flow_edge.to.0)
        {
            continue;
        }
        let kind = match flow_edge.kind {
            DependencyKind::TokenFlow => GraphEdgeKindDto::AssetFlow,
            DependencyKind::RuntimeBinding => GraphEdgeKindDto::DataFlow,
            DependencyKind::ResourceOrder => GraphEdgeKindDto::Order,
            DependencyKind::AsyncBridgeArrival => GraphEdgeKindDto::AsyncBridge,
            DependencyKind::SnapshotGuard => GraphEdgeKindDto::Guard,
        };
        let asset_str = flow_edge.asset.map(|a| format_asset_id(a, asset_names));
        edges.push(LiveGraphEdgeDto {
            id: format!("e:{}", *edge_seq),
            from: format!("dag:{}", flow_edge.from.0),
            to: format!("dag:{}", flow_edge.to.0),
            kind,
            label: asset_str.as_deref().map(String::from),
            asset: asset_str,
            amount_display: flow_edge.amount_raw.as_deref().map(String::from),
        });
        *edge_seq = edge_seq.saturating_add(1);
    }

    for bundle in &plan.response.dag.atomic_bundles {
        let member_ids: Vec<String> = bundle
            .node_indices
            .iter()
            .filter(|idx| kept_dag_indices.contains(&idx.0))
            .map(|idx| format!("dag:{}", idx.0))
            .collect();
        if member_ids.is_empty() {
            continue;
        }
        bundles_out.push(LiveGraphBundleDto {
            bundle_id: bundle.bundle_id,
            wave: bundle.wave,
            chain: String::from(bundle.chain.slug()),
            target: String::from(execution_target_slug(bundle.target)),
            node_ids: member_ids,
            required_boundaries: bundle.required_boundaries.iter().map(|b| b.0).collect(),
        });
    }

    for boundary in &plan.response.dag.async_boundaries {
        let mut dependent_bundle_ids = Vec::with_capacity(boundary.dependent_bundle_ids.len());
        dependent_bundle_ids.extend_from_slice(&boundary.dependent_bundle_ids);
        boundaries_out.push(LiveGraphBoundaryDto {
            boundary_id: boundary.boundary_id,
            from_wave: boundary.from_wave,
            to_wave: boundary.to_wave,
            source_chain: String::from(boundary.source_chain.slug()),
            dest_chain: String::from(boundary.dest_chain.slug()),
            bridge_protocol: String::from(boundary.bridge_protocol.as_str()),
            source_bundle_id: boundary.source_bundle_id,
            dependent_bundle_ids,
            eta_p50_secs: boundary.expected_arrival_p50_secs,
            eta_p95_secs: boundary.expected_arrival_p95_secs,
        });
    }

    ensure_async_boundary_edges(boundaries_out, bundles_out, nodes, edges, edge_seq);
}

struct AsyncBoundaryIndex<'a> {
    bundle_by_id: BTreeMap<u32, usize>,
    node_idx_by_id: BTreeMap<&'a str, usize>,
    has_intra_bundle_in: Vec<bool>,
    existing_async_pairs: BTreeSet<(usize, usize)>,
}

impl<'a> AsyncBoundaryIndex<'a> {
    fn build(
        bundles: &'a [LiveGraphBundleDto],
        nodes: &'a [LiveGraphNodeDto],
        edges: &[LiveGraphEdgeDto],
    ) -> Self {
        let bundle_by_id: BTreeMap<u32, usize> = bundles
            .iter()
            .enumerate()
            .map(|(i, b)| (b.bundle_id, i))
            .collect();
        let node_idx_by_id: BTreeMap<&'a str, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.as_str(), i))
            .collect();

        let mut node_bundle: Vec<Option<usize>> = vec![None; nodes.len()];
        for (b_idx, bundle) in bundles.iter().enumerate() {
            for nid in &bundle.node_ids {
                if let Some(&n_idx) = node_idx_by_id.get(nid.as_str())
                    && let Some(slot) = node_bundle.get_mut(n_idx)
                {
                    *slot = Some(b_idx);
                }
            }
        }

        let mut has_intra_bundle_in: Vec<bool> = vec![false; nodes.len()];
        let mut existing_async_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
        for e in edges {
            let (Some(&from_idx), Some(&to_idx)) = (
                node_idx_by_id.get(e.from.as_str()),
                node_idx_by_id.get(e.to.as_str()),
            ) else {
                continue;
            };
            let (Some(fb), Some(tb)) = (
                node_bundle.get(from_idx).copied().flatten(),
                node_bundle.get(to_idx).copied().flatten(),
            ) else {
                continue;
            };
            if fb == tb
                && let Some(flag) = has_intra_bundle_in.get_mut(to_idx)
            {
                *flag = true;
            }
            if e.kind == GraphEdgeKindDto::AsyncBridge {
                existing_async_pairs.insert((fb, tb));
            }
        }

        Self {
            bundle_by_id,
            node_idx_by_id,
            has_intra_bundle_in,
            existing_async_pairs,
        }
    }
}

/// Ensures every solved `AsyncBoundary` connects its Wave 0 bridge producer node to an entry node
/// of each dependent post-async bundle with an explicit `async_bridge` edge in `O((V + E + B) log V)`.
fn ensure_async_boundary_edges(
    boundaries: &[LiveGraphBoundaryDto],
    bundles: &[LiveGraphBundleDto],
    nodes: &[LiveGraphNodeDto],
    edges: &mut Vec<LiveGraphEdgeDto>,
    edge_seq: &mut usize,
) {
    if boundaries.is_empty() || bundles.is_empty() {
        return;
    }
    let mut index = AsyncBoundaryIndex::build(bundles, nodes, edges);

    for boundary in boundaries {
        let Some(&src_b_idx) = index.bundle_by_id.get(&boundary.source_bundle_id) else {
            continue;
        };
        let Some(src_bundle) = bundles.get(src_b_idx) else {
            continue;
        };
        let Some(src_node_id) = src_bundle
            .node_ids
            .iter()
            .find(|nid| {
                index
                    .node_idx_by_id
                    .get(nid.as_str())
                    .and_then(|&idx| nodes.get(idx))
                    .is_some_and(|n| n.kind == "bridge")
            })
            .or_else(|| src_bundle.node_ids.last())
        else {
            continue;
        };
        let src_node = index
            .node_idx_by_id
            .get(src_node_id.as_str())
            .and_then(|&idx| nodes.get(idx));
        let bridge_asset = src_node
            .and_then(|n| n.outputs.first().or_else(|| n.inputs.first()))
            .map(|s| String::from(s.as_str()));

        for &dep_bundle_id in &boundary.dependent_bundle_ids {
            let Some(&dep_b_idx) = index.bundle_by_id.get(&dep_bundle_id) else {
                continue;
            };
            let Some(dep_bundle) = bundles.get(dep_b_idx) else {
                continue;
            };
            if index.existing_async_pairs.contains(&(src_b_idx, dep_b_idx)) {
                continue;
            }
            let Some(dst_node_id) = dep_bundle
                .node_ids
                .iter()
                .find(|cand| {
                    !index
                        .node_idx_by_id
                        .get(cand.as_str())
                        .and_then(|&idx| index.has_intra_bundle_in.get(idx).copied())
                        .unwrap_or(false)
                })
                .or_else(|| dep_bundle.node_ids.first())
            else {
                continue;
            };
            edges.push(LiveGraphEdgeDto {
                id: format!("e:{}", *edge_seq),
                from: String::from(src_node_id.as_str()),
                to: String::from(dst_node_id.as_str()),
                kind: GraphEdgeKindDto::AsyncBridge,
                label: Some(String::from(boundary.bridge_protocol.as_str())),
                asset: bridge_asset.as_deref().map(String::from),
                amount_display: None,
            });
            *edge_seq = edge_seq.saturating_add(1);
            index.existing_async_pairs.insert((src_b_idx, dep_b_idx));
        }
    }
}

/// Maximum number of explicit receipt-position edges emitted for a single `contract_call` node,
/// preventing Cartesian `P × C` edge explosion when many positions share one ERC-20 receipt asset.
const MAX_CONTRACT_CALL_POSITION_EDGES: usize = 4;

struct PositionCallIndex<'a> {
    native_funding_root_by_chain: BTreeMap<Chain, &'a hpm_hcl::CompiledPosition>,
    erc20_by_asset: BTreeMap<(Chain, Address), Vec<&'a hpm_hcl::CompiledPosition>>,
    erc20_by_pool_addr: Vec<((Chain, Address, Address), &'a hpm_hcl::CompiledPosition)>,
    erc20_by_pool_id: Vec<((Chain, Address, B256), &'a hpm_hcl::CompiledPosition)>,
    erc20_by_use_name: Vec<((Chain, Address, &'a str), &'a hpm_hcl::CompiledPosition)>,
    erc20_by_pos_id: Vec<((Chain, Address, &'a str), &'a hpm_hcl::CompiledPosition)>,
}

impl<'a> PositionCallIndex<'a> {
    fn from_positions(
        positions: &'a [hpm_hcl::CompiledPosition],
        use_spans: &[(&'a str, SourceSpan)],
    ) -> Self {
        let mut native_funding_root_by_chain: BTreeMap<Chain, &'a hpm_hcl::CompiledPosition> =
            BTreeMap::new();
        let mut erc20_by_asset: BTreeMap<(Chain, Address), Vec<&'a hpm_hcl::CompiledPosition>> =
            BTreeMap::new();
        let mut erc20_by_pool_addr = Vec::new();
        let mut erc20_by_pool_id = Vec::new();
        let mut erc20_by_use_name = Vec::new();
        let mut erc20_by_pos_id = Vec::with_capacity(positions.len());

        for pos in positions {
            match pos.receipt_asset.kind {
                AssetKind::Native if pos.parent.is_none() => {
                    native_funding_root_by_chain.entry(pos.chain).or_insert(pos);
                }
                AssetKind::Erc20(addr) => {
                    erc20_by_asset
                        .entry((pos.chain, addr))
                        .or_default()
                        .push(pos);
                    erc20_by_pos_id.push(((pos.chain, addr, pos.id.as_str()), pos));
                    if let Some(pool_addr) = pos.pool_address {
                        erc20_by_pool_addr.push(((pos.chain, addr, pool_addr), pos));
                    }
                    if let Some(pool_id) = pos.pool_id {
                        erc20_by_pool_id.push(((pos.chain, addr, pool_id), pos));
                    }
                    if let Some(use_name) = matching_use_name(pos.id.as_str(), use_spans) {
                        erc20_by_use_name.push(((pos.chain, addr, use_name), pos));
                    }
                }
                AssetKind::Native => {}
            }
        }
        erc20_by_pool_addr.sort_unstable_by_key(|&(k, _)| k);
        erc20_by_pool_id.sort_unstable_by_key(|&(k, _)| k);
        erc20_by_use_name.sort_unstable_by_key(|&(k, _)| k);
        erc20_by_pos_id.sort_unstable_by_key(|&(k, _)| k);
        Self {
            native_funding_root_by_chain,
            erc20_by_asset,
            erc20_by_pool_addr,
            erc20_by_pool_id,
            erc20_by_use_name,
            erc20_by_pos_id,
        }
    }

    fn collect_matching_key<K: Ord>(
        table: &[(K, &'a hpm_hcl::CompiledPosition)],
        key: &K,
        out: &mut Vec<&'a hpm_hcl::CompiledPosition>,
    ) {
        let start = table.partition_point(|(k, _)| k < key);
        for (k, pos) in table.get(start..).unwrap_or(&[]) {
            if k != key {
                break;
            }
            push_unique_position(out, pos);
        }
    }
}

fn matching_use_name<'a>(label_hint: &str, use_spans: &[(&'a str, SourceSpan)]) -> Option<&'a str> {
    for &(use_name, _) in use_spans {
        let matches = label_hint == use_name
            || label_hint
                .strip_prefix(use_name)
                .is_some_and(|rest| rest.starts_with('_') || rest.starts_with('.'))
            || contains_delimited_use_prefix(label_hint, use_name);
        if matches {
            return Some(use_name);
        }
    }
    None
}

fn push_unique_position<'a>(
    out: &mut Vec<&'a hpm_hcl::CompiledPosition>,
    pos: &'a hpm_hcl::CompiledPosition,
) {
    if out.len() >= MAX_CONTRACT_CALL_POSITION_EDGES {
        return;
    }
    if !out.iter().any(|existing| existing.id == pos.id) {
        out.push(pos);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "links a contract call to funding root and bounded referenced positions without Cartesian fan-out"
)]
fn link_contract_call_to_positions(
    cc: &hpm_hcl::CompiledContractCall,
    dag_node_id: &str,
    use_spans: &[(&str, SourceSpan)],
    pred_positions: &[(u32, &str)],
    pos_index: &PositionCallIndex<'_>,
    asset_names: &BTreeMap<AssetId, String>,
    edges: &mut Vec<LiveGraphEdgeDto>,
    edge_seq: &mut usize,
) {
    // If a payable call spends native ETH on a chain that has a native funding root position,
    // connect `pos:<funding_root> -> dag:<call>`.
    if !cc.native_value.is_zero()
        && let Some(&funding_pos) = pos_index.native_funding_root_by_chain.get(&cc.chain)
    {
        let amt = format!("{} ETH", format_scaled_u256(cc.native_value, 18));
        edges.push(LiveGraphEdgeDto {
            id: format!("e:{}", *edge_seq),
            from: format!("pos:{}", funding_pos.id.as_str()),
            to: String::from(dag_node_id),
            kind: GraphEdgeKindDto::AssetFlow,
            label: Some(String::from(amt.as_str())),
            asset: Some(format_asset_id(funding_pos.receipt_asset, asset_names)),
            amount_display: Some(amt),
        });
        *edge_seq = edge_seq.saturating_add(1);
    }

    // If the called contract address is the ERC-20 receipt asset of declared position(s) on the
    // same chain (e.g. `weth_base::deposit()` -> `weth_pos_inner_wrapped`), link only the
    // position(s) explicitly referenced by this call (use instance, pool address/id arg, or DAG
    // dependency), falling back to a single deterministic representative edge rather than a
    // Cartesian `P × C` all-pairs fan-out.
    let Some(candidates) = pos_index.erc20_by_asset.get(&(cc.chain, cc.target)) else {
        return;
    };

    let mut matched: Vec<&hpm_hcl::CompiledPosition> =
        Vec::with_capacity(MAX_CONTRACT_CALL_POSITION_EDGES);

    if candidates.len() == 1 {
        if let Some(&only) = candidates.first() {
            matched.push(only);
        }
    } else {
        let clean_label = cc.label.strip_prefix("call.").unwrap_or(cc.label.as_str());

        // 1. Direct position ID match or same `use "<name>"` template instance.
        PositionCallIndex::collect_matching_key(
            &pos_index.erc20_by_pos_id,
            &(cc.chain, cc.target, clean_label),
            &mut matched,
        );
        if let Some(use_name) = matching_use_name(clean_label, use_spans) {
            PositionCallIndex::collect_matching_key(
                &pos_index.erc20_by_use_name,
                &(cc.chain, cc.target, use_name),
                &mut matched,
            );
        }

        // 2. Explicit ABI argument bindings (`pool_address` or `pool_id`).
        for arg in &cc.args {
            match &arg.value {
                CompiledCallArgValue::Address(addr) => {
                    PositionCallIndex::collect_matching_key(
                        &pos_index.erc20_by_pool_addr,
                        &(cc.chain, cc.target, *addr),
                        &mut matched,
                    );
                }
                CompiledCallArgValue::Bytes32(pool_id) => {
                    PositionCallIndex::collect_matching_key(
                        &pos_index.erc20_by_pool_id,
                        &(cc.chain, cc.target, *pool_id),
                        &mut matched,
                    );
                }
                _ => {}
            }
        }

        // 3. Explicit upstream DAG dependencies referencing a position.
        for &(_, pred_pos_id) in pred_positions {
            PositionCallIndex::collect_matching_key(
                &pos_index.erc20_by_pos_id,
                &(cc.chain, cc.target, pred_pos_id),
                &mut matched,
            );
        }

        // 4. Deterministic bounded fallback when unreferenced (single representative position,
        // avoiding Cartesian `P × C` explosion).
        if matched.is_empty()
            && let Some(&first) = candidates.first()
        {
            matched.push(first);
        }
    }

    for pos in matched {
        let asset_str = format_asset_id(pos.receipt_asset, asset_names);
        edges.push(LiveGraphEdgeDto {
            id: format!("e:{}", *edge_seq),
            from: String::from(dag_node_id),
            to: format!("pos:{}", pos.id.as_str()),
            kind: GraphEdgeKindDto::AssetFlow,
            label: Some(String::from(asset_str.as_str())),
            asset: Some(asset_str),
            amount_display: None,
        });
        *edge_seq = edge_seq.saturating_add(1);
    }
}

fn build_solved_v2_graph(
    strategy: &CompiledStrategy,
    root_arena: &AstArena,
    mapper: &Utf16Mapper<'_>,
    diagnostics: &[IntelDiagnosticDto],
) -> LiveGraphDto {
    let mut pos_spans: BTreeMap<&str, SourceSpan> = BTreeMap::new();
    for &bid in &root_arena.top_blocks {
        if let Some(block) = root_arena.get_block(bid)
            && block.kind == BlockKind::Position
            && let Some(lbl) = root_arena
                .labels(block.labels)
                .first()
                .and_then(|l| root_arena.resolve(l.value))
        {
            pos_spans.insert(lbl, block.span);
        }
    }

    let mut nodes = Vec::new();
    let mut chains_set = BTreeSet::new();

    for (addr, res) in &strategy.desired.resources {
        let name = format!("{addr}");
        let chain_slug = String::from(res.chain.slug());
        chains_set.insert(String::from(chain_slug.as_str()));
        let span = pos_spans
            .get(name.as_str())
            .map(|&sp| mapper.span_to_dto(sp));
        let (diag_sev, diag_count) =
            span.map_or((None, 0), |sp| diagnostics_for_span(sp, diagnostics));
        nodes.push(LiveGraphNodeDto {
            id: format!("pos:{name}"),
            label: String::from(name.as_str()),
            kind: String::from("position"),
            category: GraphNodeCategoryDto::Position,
            chain: chain_slug,
            protocol: Some(format!(
                "{}::{}",
                res.type_ref.module_source, res.type_ref.resource
            )),
            wave: 0,
            bundle_id: None,
            stage: GraphStageDto::Const,
            state: GraphNodeStateDto::Ready,
            position_id: Some(name),
            inputs: Vec::new(),
            outputs: Vec::new(),
            span,
            diagnostic_severity: diag_sev,
            diagnostic_count: diag_count,
        });
    }

    let chains: Vec<String> = chains_set.into_iter().collect();
    let position_count = nodes.len();
    let mode = if nodes.is_empty() {
        GraphModeDto::Empty
    } else {
        GraphModeDto::Solved
    };

    LiveGraphDto {
        mode,
        plan_id: Some(format!("{}", strategy.program_digest)),
        async_strategy: AsyncStrategyDto::ParallelPreAsync,
        chains: chains.iter().map(|c| String::from(c.as_str())).collect(),
        summary: LiveGraphSummaryDto {
            node_count: nodes.len(),
            edge_count: 0,
            position_count,
            action_count: 0,
            wave_count: usize::from(!nodes.is_empty()),
            bundle_count: 0,
            async_boundary_count: 0,
            chains,
            pooled_reads: 0,
            coalesced_approvals: 0,
            netted_flows: 0,
            merged_swaps: 0,
            eliminated_bridges: 0,
        },
        nodes,
        edges: Vec::new(),
        bundles: Vec::new(),
        boundaries: Vec::new(),
    }
}

// ============================================================================
// Private Helpers (Zero Clones, Zero Panics)
// ============================================================================

fn detect_schema_generation(arena: &AstArena) -> SchemaGenerationDto {
    for &bid in &arena.top_blocks {
        let Some(block) = arena.get_block(bid) else {
            continue;
        };
        if matches!(block.kind, BlockKind::Workspace | BlockKind::Portfolio)
            && let Some(attr) = arena.find_attr(block, "schema_version")
            && let Some(expr) = arena.get_expr(attr.value)
            && let ExprKind::String(sym) = expr.kind
            && arena.resolve(sym) == Some("2.0.0")
        {
            return SchemaGenerationDto::V2;
        }
    }
    SchemaGenerationDto::V1
}

fn collect_root_use_spans(root_arena: &AstArena) -> Vec<(&str, SourceSpan)> {
    let mut spans = Vec::new();
    for &bid in &root_arena.top_blocks {
        let Some(block) = root_arena.get_block(bid) else {
            continue;
        };
        if block.kind == BlockKind::Use
            && let Some(lbl) = root_arena
                .labels(block.labels)
                .first()
                .and_then(|l| root_arena.resolve(l.value))
        {
            spans.push((lbl, block.span));
        }
    }
    // Longest prefix first so `foo_bar` matches before `foo`.
    spans.sort_by_key(|a| core::cmp::Reverse(a.0.len()));
    spans
}

fn contains_delimited_use_prefix(label_hint: &str, use_name: &str) -> bool {
    for (idx, b) in label_hint.bytes().enumerate() {
        if (b == b'.' || b == b':')
            && let Some(after) = label_hint.get(idx.saturating_add(1)..)
            && let Some(rest) = after.strip_prefix(use_name)
            && rest.starts_with('_')
        {
            return true;
        }
    }
    false
}

fn remap_root_span(
    raw_span: Option<SourceSpan>,
    label_hint: &str,
    use_spans: &[(&str, SourceSpan)],
    mapper: &Utf16Mapper<'_>,
) -> Option<SpanDto> {
    if let Some(span) = raw_span
        && span.file_id == FileId(0)
    {
        return Some(mapper.span_to_dto(span));
    }
    // Remap template-expanded FileId(1+) spans back to the owning `use "<name>"` span in FileId(0).
    for &(use_name, use_span) in use_spans {
        let matches = label_hint == use_name
            || label_hint
                .strip_prefix(use_name)
                .is_some_and(|rest| rest.starts_with('_') || rest.starts_with('.'))
            || contains_delimited_use_prefix(label_hint, use_name);
        if matches {
            return Some(mapper.span_to_dto(use_span));
        }
    }
    None
}

fn compute_active_node_id(nodes: &[LiveGraphNodeDto], cursor_utf16: usize) -> Option<String> {
    let mut best: Option<(&str, usize)> = None;
    for node in nodes {
        let Some(span) = node.span else {
            continue;
        };
        if span.start_utf16 <= cursor_utf16 && cursor_utf16 <= span.end_utf16 {
            let width = span.end_utf16.saturating_sub(span.start_utf16);
            if best.is_none_or(|(_, best_w)| width < best_w) {
                best = Some((node.id.as_str(), width));
            }
        }
    }
    best.map(|(id, _)| String::from(id))
}

fn build_asset_name_lookup(program: &CompiledProgram) -> BTreeMap<AssetId, String> {
    let mut map = BTreeMap::new();
    for (name, def) in &program.assets {
        map.entry(def.asset_id)
            .or_insert_with(|| String::from(name.as_str()));
    }
    map
}

fn format_asset_id(asset: AssetId, names: &BTreeMap<AssetId, String>) -> String {
    if let Some(name) = names.get(&asset) {
        return String::from(name.as_str());
    }
    format!("{asset}")
}

fn classify_flow_node(
    kind: FlowNodeKind,
    ir_node: Option<&hpm_execution_ir::IrNode>,
    contract_call: Option<&hpm_hcl::CompiledContractCall>,
) -> (&'static str, GraphNodeCategoryDto) {
    if contract_call.is_some() || matches!(ir_node.map(|n| &n.op), Some(IrOp::ContractCall { .. }))
    {
        return ("call", GraphNodeCategoryDto::Action);
    }
    match kind {
        FlowNodeKind::OffchainRead => ("offchain_read", GraphNodeCategoryDto::Read),
        FlowNodeKind::ConvexSwap | FlowNodeKind::ExternalQuote => {
            ("swap", GraphNodeCategoryDto::Action)
        }
        FlowNodeKind::Deposit => ("deposit", GraphNodeCategoryDto::Action),
        FlowNodeKind::Update | FlowNodeKind::CompilePure => {
            ("update", GraphNodeCategoryDto::Action)
        }
        FlowNodeKind::Withdraw => ("withdraw", GraphNodeCategoryDto::Action),
        FlowNodeKind::Claim => ("claim", GraphNodeCategoryDto::Action),
        FlowNodeKind::Borrow => ("borrow", GraphNodeCategoryDto::Action),
        FlowNodeKind::Repay => ("repay", GraphNodeCategoryDto::Action),
        FlowNodeKind::Bridge => ("bridge", GraphNodeCategoryDto::Bridge),
        FlowNodeKind::Assert => ("assert", GraphNodeCategoryDto::Assert),
    }
}

fn extract_node_protocol(
    ir_node: Option<&hpm_execution_ir::IrNode>,
    contract_call: Option<&hpm_hcl::CompiledContractCall>,
    registry: Option<&ContractRegistry>,
) -> Option<String> {
    if let Some(ir) = ir_node {
        match &ir.op {
            IrOp::Deposit { protocol, .. }
            | IrOp::Update { protocol, .. }
            | IrOp::Withdraw { protocol, .. }
            | IrOp::Claim { protocol, .. }
            | IrOp::Borrow { protocol, .. }
            | IrOp::Repay { protocol, .. }
            | IrOp::Bridge { protocol, .. } => return Some(String::from(protocol.tag())),
            _ => {}
        }
    }
    if let Some(cc) = contract_call {
        if let Some(reg) = registry
            && let Some(vc) = reg.get_by_address(cc.chain.chain_id(), cc.target)
        {
            return Some(String::from(vc.protocol.as_str()));
        }
        return demangle_contract_alias(cc.contract_alias.as_str())
            .split('_')
            .next()
            .map(String::from);
    }
    None
}

/// Strips the compiler's internal `mod_<sanitized_path>_<8hex>_` namespace prefix from module-scoped
/// contract aliases (e.g. `mod_protocols_weth_protocol_hcl_ae0943fa_weth_base` -> `weth_base`).
fn demangle_contract_alias(alias: &str) -> &str {
    let Some(rest) = alias.strip_prefix("mod_") else {
        return alias;
    };
    if let Some(hcl_idx) = rest.find("_hcl_")
        && let Some(after_hcl) = rest.get(hcl_idx.saturating_add(5)..)
        && let Some((hash_part, leaf)) = after_hcl.split_once('_')
        && hash_part.len() == 8
        && hash_part.bytes().all(|b| b.is_ascii_hexdigit())
        && !leaf.is_empty()
    {
        return leaf;
    }
    alias
}

const fn classify_node_stage(
    stage: Stage,
    kind: FlowNodeKind,
    ir_node: Option<&hpm_execution_ir::IrNode>,
) -> GraphStageDto {
    if matches!(kind, FlowNodeKind::Bridge) {
        return GraphStageDto::Rcpt;
    }
    if let Some(ir) = ir_node
        && matches!(ir.availability, Availability::AfterReceipt(_))
    {
        return GraphStageDto::Rcpt;
    }
    match stage {
        Stage::Const => GraphStageDto::Const,
        Stage::Snapshot => GraphStageDto::Snap,
        Stage::Transaction => GraphStageDto::Tx,
    }
}

const fn map_node_state(state: NodeStateDto) -> GraphNodeStateDto {
    match state {
        NodeStateDto::Ready => GraphNodeStateDto::Ready,
        NodeStateDto::OptimizedAway => GraphNodeStateDto::OptimizedAway,
        NodeStateDto::Blocked => GraphNodeStateDto::Blocked,
        NodeStateDto::Failed => GraphNodeStateDto::Failed,
    }
}

const fn map_async_strategy(strategy: AsyncExecutionStrategy) -> AsyncStrategyDto {
    match strategy {
        AsyncExecutionStrategy::ParallelPreAsync => AsyncStrategyDto::ParallelPreAsync,
        AsyncExecutionStrategy::SequentialSourceFirst => AsyncStrategyDto::SequentialSourceFirst,
    }
}

const fn execution_target_slug(target: ExecutionTarget) -> &'static str {
    match target {
        ExecutionTarget::Weiroll => "weiroll",
        ExecutionTarget::Makina { .. } => "makina",
        ExecutionTarget::Multicall3 => "multicall3",
        ExecutionTarget::RawCalldata => "raw_calldata",
    }
}

const fn empty_graph() -> LiveGraphDto {
    LiveGraphDto {
        mode: GraphModeDto::Empty,
        plan_id: None,
        async_strategy: AsyncStrategyDto::ParallelPreAsync,
        chains: Vec::new(),
        nodes: Vec::new(),
        edges: Vec::new(),
        bundles: Vec::new(),
        boundaries: Vec::new(),
        summary: LiveGraphSummaryDto {
            node_count: 0,
            edge_count: 0,
            position_count: 0,
            action_count: 0,
            wave_count: 0,
            bundle_count: 0,
            async_boundary_count: 0,
            chains: Vec::new(),
            pooled_reads: 0,
            coalesced_approvals: 0,
            netted_flows: 0,
            merged_swaps: 0,
            eliminated_bridges: 0,
        },
    }
}

// ============================================================================
// Unit Tests (Native x86_64 Validation of Full Catalog & Starter HCL!)
// ============================================================================

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use hpm_registry::ManifestFile;
    use serde_json::json;

    use super::*;

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root")
    }

    fn collect_hcl_modules(dir: &Path, root: &Path, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let path = entry.path();
            if path.is_dir() {
                collect_hcl_modules(&path, root, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("hcl") {
                let rel = path
                    .strip_prefix(root)
                    .expect("rel")
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = fs::read_to_string(&path).expect("read hcl");
                out.insert(rel, text);
            }
        }
    }

    fn load_real_catalog() -> LoadedCatalog {
        let root = workspace_root();
        let contracts_dir = root.join("contracts");
        let manifest_json = fs::read_to_string(contracts_dir.join("manifest.json")).unwrap();
        let manifest = ManifestFile::from_json_str(&manifest_json).unwrap();

        let mut abis = BTreeMap::new();
        for s in &manifest.standards {
            abis.insert(
                s.abi_path.clone(),
                fs::read_to_string(contracts_dir.join(&s.abi_path)).unwrap(),
            );
        }
        for c in &manifest.contracts {
            abis.entry(c.abi_path.clone())
                .or_insert_with(|| fs::read_to_string(contracts_dir.join(&c.abi_path)).unwrap());
        }

        let mut modules = BTreeMap::new();
        collect_hcl_modules(&root.join("protocols"), &root, &mut modules);

        let bundle_json = serde_json::to_string(&json!({
            "manifest_json": manifest_json,
            "abis": abis,
            "modules": modules,
        }))
        .unwrap();

        LoadedCatalog::from_bundle_json(&bundle_json).expect("full workspace catalog loads")
    }

    /// Reproduces `buildStarterHcl()` from `apps/web/src/features/score/ScoreEditorView.tsx`
    /// verbatim using live catalog module SHA-256 digests.
    fn build_starter_hcl_verbatim(cat: &LoadedCatalog) -> String {
        let weth_mod = cat
            .index
            .get_module("protocols/weth/protocol.hcl")
            .expect("weth module");
        let clm_mod = cat
            .index
            .get_module("protocols/beefy_clm/protocol.hcl")
            .expect("beefy_clm module");

        format!(
            r#"workspace "glacier_base_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
  # owner         = "0x…"  # set your EIP-55 operator address before signing
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "{weth_ver}"
  sha256  = "sha256:{weth_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "{clm_ver}"
  sha256  = "sha256:{clm_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

# Wrap 1.0 WETH on Base (1000000000000000000 wei)
use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}"#,
            weth_ver = weth_mod.version,
            weth_sha = weth_mod.sha256_hex,
            clm_ver = clm_mod.version,
            clm_sha = clm_mod.sha256_hex,
        )
    }

    #[test]
    fn starter_hcl_produces_clean_solved_dag_with_file0_spans_and_active_node() {
        let cat = load_real_catalog();
        assert!(cat.index.module_count() >= 40);
        assert!(cat.registry.contract_count() >= 100);

        let starter = build_starter_hcl_verbatim(&cat);
        let mapper = Utf16Mapper::new(&starter);
        let caret_byte = starter.find("template = \"weth.wrap_base\"").unwrap() + 5;
        let caret_utf16 = mapper.byte_to_utf16(caret_byte);

        let resp = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 7,
                path: Some("strategy.hcl".to_owned()),
                source: starter.clone(),
                cursor_utf16: Some(caret_utf16),
                input_bindings: BTreeMap::new(),
            },
        );

        assert_eq!(resp.version, 7);
        assert!(
            resp.ok,
            "starter HCL should compile cleanly with 0 errors, diagnostics: {:?}",
            resp.diagnostics
        );
        assert!(resp.program_id.is_some());
        assert_eq!(resp.schema_generation, SchemaGenerationDto::V1);
        assert_eq!(resp.graph.mode, GraphModeDto::Solved);
        assert!(resp.graph.plan_id.is_some());
        assert_eq!(resp.graph.chains, vec!["base"]);

        // 2 positions (`eth_root` + expanded `weth_pos_inner_wrapped`) + 1 call (`wrap_eth_deposit_weth`)
        assert_eq!(resp.graph.summary.position_count, 2);
        assert_eq!(resp.graph.summary.action_count, 1);
        assert_eq!(resp.graph.summary.bundle_count, 1);
        assert!(
            resp.graph.edges.len() >= 3,
            "expected position_parent + payable ETH + WETH receipt edges, got {:?}",
            resp.graph.edges
        );
        assert!(
            resp.diagnostics.is_empty(),
            "starter HCL should have 0 warnings and 0 errors, got {:?}",
            resp.diagnostics
        );

        // Every node must carry a valid FileId(0) span inside `starter`!
        for node in &resp.graph.nodes {
            assert!(
                node.span.is_some(),
                "node {} missing FileId(0) span",
                node.id
            );
            if let Some(span) = node.span {
                assert!(
                    span.end_utf16 <= mapper.total_utf16(),
                    "node {} span out of bounds",
                    node.id
                );
                assert!(span.line >= 1);
            }
        }

        // Caret inside `use "wrap_eth"` resolves active_node_id to the call node!
        let active = resp
            .active_node_id
            .expect("active_node_id resolved for caret inside use wrap_eth");
        assert!(
            active.starts_with("dag:"),
            "expected dag node active under wrap_eth, got {active}"
        );
    }

    #[test]
    fn syntax_error_triggers_ast_fallback_graph_and_preserves_unicode_spans() {
        let cat = load_real_catalog();
        let mut broken = build_starter_hcl_verbatim(&cat);
        broken.push_str("\nposition \"broken\" {\n  chain = \"base\"\n"); // unclosed brace

        let resp = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 2,
                path: None,
                source: broken,
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );

        assert!(!resp.ok);
        assert_ne!(resp.diagnostics.len(), 0);
        assert_eq!(resp.graph.mode, GraphModeDto::AstFallback);
        assert!(resp.graph.nodes.len() >= 2);
    }

    #[test]
    fn cross_chain_bridge_produces_multi_wave_async_boundary_solved_dag() {
        let cat = load_real_catalog();
        let hcl = r#"workspace "bridge_demo" {
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "sequential_source_first"
  base_currency   = asset.usdc_base
}

asset "usdc_eth" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
}

asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}

asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}

position "eth_usdc" {
  chain            = "mainnet"
  receipt_standard = "erc20"
  receipt_asset    = asset.usdc_eth
  base_currency    = asset.usdc_eth
  layer_kind       = "funding_root"
}

bridge "send_to_base" {
  source_chain = "mainnet"
  dest_chain   = "base"
  protocol     = "across_v3"
  asset_in     = asset.usdc_eth
  asset_out    = asset.usdc_base
  amount       = units("500", asset.usdc_eth)
}

swap "swap_on_base" {
  chain            = "base"
  asset_in         = asset.usdc_base
  asset_out        = asset.weth_base
  amount_in        = units("500", asset.usdc_base)
  max_slippage_bps = 50
}
"#;
        let resp = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 3,
                path: None,
                source: hcl.to_owned(),
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );
        assert!(resp.ok, "bridge HCL failed: {:?}", resp.diagnostics);
        assert_eq!(resp.graph.mode, GraphModeDto::Solved);
        assert_eq!(
            resp.graph.async_strategy,
            AsyncStrategyDto::SequentialSourceFirst
        );
        assert!(resp.graph.nodes.iter().any(|n| n.kind == "bridge"));
        assert!(resp.graph.nodes.iter().any(|n| n.kind == "swap"));
        assert_eq!(resp.graph.bundles.len(), 2);
        assert_eq!(resp.graph.boundaries.len(), 1);
        let bridge_edge = resp
            .graph
            .edges
            .iter()
            .find(|e| e.kind == GraphEdgeKindDto::AsyncBridge)
            .expect("AsyncBoundary must emit a connecting async_bridge edge");
        assert_eq!(bridge_edge.label.as_deref(), Some("across_v3"));
        let wave0_bundle = resp
            .graph
            .bundles
            .iter()
            .find(|b| b.wave == 0)
            .expect("Wave 0 bundle");
        let wave1_bundle = resp
            .graph
            .bundles
            .iter()
            .find(|b| b.wave == 1)
            .expect("Wave 1 bundle");
        assert!(wave0_bundle.node_ids.contains(&bridge_edge.from));
        assert!(wave1_bundle.node_ids.contains(&bridge_edge.to));
    }

    #[test]
    fn complete_hover_and_definition_work_through_loaded_catalog() {
        let cat = load_real_catalog();
        let starter = build_starter_hcl_verbatim(&cat);
        let wei_utf16 = {
            let mapper = Utf16Mapper::new(&starter);
            let wei_pos =
                starter.find("amount = 1000000000000000000").unwrap() + "amount = ".len() + 2;
            mapper.byte_to_utf16(wei_pos)
        };
        let pos_ref_utf16 = {
            let mapper = Utf16Mapper::new(&starter);
            let pos_ref = starter.find("position.eth_root").unwrap() + 10;
            mapper.byte_to_utf16(pos_ref)
        };

        // Complete inside `template = "weth.`
        let editing = starter.replace(r#"template = "weth.wrap_base""#, r#"template = "weth."#);
        let edit_cursor = {
            let edit_mapper = Utf16Mapper::new(&editing);
            let pos = editing.find(r#"template = "weth."#).unwrap() + r#"template = "weth."#.len();
            edit_mapper.byte_to_utf16(pos)
        };
        let comp = complete_hcl(
            Some(&cat),
            &HclCursorRequest {
                source: editing,
                cursor_utf16: edit_cursor,
                path: None,
            },
        );
        assert!(
            comp.items.iter().any(|i| i.label == "weth.wrap_base"),
            "expected weth.wrap_base template completion, got {:?}",
            comp.items
        );

        // Hover on `1000000000000000000`
        let hover = hover_hcl(
            Some(&cat),
            &HclCursorRequest {
                source: starter.clone(),
                cursor_utf16: wei_utf16,
                path: None,
            },
        );
        assert!(
            hover
                .hover
                .as_ref()
                .is_some_and(|h| h.summary.contains("1.0 WETH"))
        );

        // Definition on `position.eth_root`
        let def = definition_hcl(
            Some(&cat),
            &HclCursorRequest {
                source: starter,
                cursor_utf16: pos_ref_utf16,
                path: None,
            },
        );
        assert_eq!(
            def.definition.as_ref().map(|d| d.symbol_kind.as_str()),
            Some("position")
        );
    }

    #[test]
    fn cached_doc_matches_uncached_cursor_intel_and_zero_alloc_prefix_match() {
        assert!(
            contains_delimited_use_prefix("call.wrap_eth_deposit", "wrap_eth"),
            "must match `.use_name_`"
        );
        assert!(
            contains_delimited_use_prefix("pos:weth_pos_inner", "weth_pos"),
            "must match `:use_name_`"
        );
        assert!(
            contains_delimited_use_prefix(".a.a.a_", "a.a"),
            "must handle overlapping delimiters"
        );
        assert!(
            !contains_delimited_use_prefix("call.wrap_eth_other", "other"),
            "must reject missing trailing underscore"
        );

        let cat = load_real_catalog();
        let starter = build_starter_hcl_verbatim(&cat);
        let mapper = Utf16Mapper::new(&starter);
        let wei_pos = starter.find("amount = 1000000000000000000").unwrap() + "amount = ".len() + 2;
        let wei_utf16 = mapper.byte_to_utf16(wei_pos);
        let pos_ref = starter.find("position.eth_root").unwrap() + 10;
        let pos_ref_utf16 = mapper.byte_to_utf16(pos_ref);

        let req = HclAnalyzeRequest {
            version: 1,
            path: Some("strategy.hcl".to_owned()),
            source: starter.clone(),
            cursor_utf16: Some(wei_utf16),
            input_bindings: BTreeMap::new(),
        };
        let (resp, mut cached) = analyze_hcl_internal(Some(&cat), &req, RetainCache::Populate);
        assert!(resp.ok, "cached analyze must succeed");

        let cursor_req_wei = HclCursorRequest {
            source: starter.clone(),
            cursor_utf16: wei_utf16,
            path: None,
        };
        let cached_hover = hover_hcl_with_cache(Some(&cat), &cursor_req_wei, cached.as_mut());
        let direct_hover = hover_hcl(Some(&cat), &cursor_req_wei);
        assert_eq!(
            cached_hover, direct_hover,
            "cached hover must match direct hover identically"
        );

        let cursor_req_def = HclCursorRequest {
            source: starter,
            cursor_utf16: pos_ref_utf16,
            path: None,
        };
        let cached_def = definition_hcl_with_cache(Some(&cat), &cursor_req_def, cached.as_mut());
        let direct_def = definition_hcl(Some(&cat), &cursor_req_def);
        assert_eq!(
            cached_def, direct_def,
            "cached definition must match direct definition identically"
        );
    }

    #[test]
    fn wasm_fallback_graph_recovers_unfinished_position_block_while_preserving_strict_diagnostics()
    {
        // Regression test (A-11): while typing `position "pending" {` without a closing brace,
        // strict diagnostics must report the syntax error (`!resp.ok`) AND the fallback display
        // graph must still recover and render `pos:pending`.
        let unfinished = "workspace \"demo\" {\n  chain = \"base\"\n}\n\nposition \"pending\" {\n  chain = \"base\"\n";
        let resp = analyze_hcl(
            None,
            &HclAnalyzeRequest {
                version: 7,
                path: Some("strategy.hcl".to_owned()),
                source: unfinished.to_owned(),
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );
        assert!(
            !resp.ok,
            "unfinished block with missing closing brace must fail strict compilation"
        );
        assert!(
            !resp.diagnostics.is_empty(),
            "strict parser diagnostics must be preserved on syntax error"
        );
        assert!(
            resp.graph.nodes.iter().any(|n| n.id == "pos:pending"),
            "best-effort fallback graph must recover and render pos:pending; got {:?}",
            resp.graph
                .nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn syntax_error_cached_doc_matches_uncached_complete_hover_and_definition() {
        let cat = load_real_catalog();
        let mut editing = build_starter_hcl_verbatim(&cat);
        editing
            .push_str("\nposition \"mid_typing\" {\n  chain = \"base\"\n  receipt_asset = asset.");
        let mapper = Utf16Mapper::new(&editing);
        let comp_u16 = mapper.byte_to_utf16(editing.len());
        let hover_u16 = mapper.byte_to_utf16(
            editing.find("amount = 1000000000000000000").unwrap() + "amount = ".len() + 2,
        );
        let def_u16 = mapper.byte_to_utf16(editing.find("position.eth_root").unwrap() + 10);

        let (resp, mut cached) = analyze_hcl_internal(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 11,
                path: Some("strategy.hcl".to_owned()),
                source: editing.clone(),
                cursor_utf16: Some(comp_u16),
                input_bindings: BTreeMap::new(),
            },
            RetainCache::Populate,
        );
        assert!(!resp.ok);
        assert!(
            resp.graph.nodes.iter().any(|n| n.id == "pos:mid_typing"),
            "cursor-aware recovery during analyze must populate pos:mid_typing in fallback graph"
        );

        let comp_req = HclCursorRequest {
            source: editing.clone(),
            cursor_utf16: comp_u16,
            path: None,
        };
        assert_eq!(
            complete_hcl_with_cache(Some(&cat), &comp_req, cached.as_mut()),
            complete_hcl(Some(&cat), &comp_req)
        );

        let hover_req = HclCursorRequest {
            source: editing.clone(),
            cursor_utf16: hover_u16,
            path: None,
        };
        assert_eq!(
            hover_hcl_with_cache(Some(&cat), &hover_req, cached.as_mut()),
            hover_hcl(Some(&cat), &hover_req)
        );

        let def_req = HclCursorRequest {
            source: editing,
            cursor_utf16: def_u16,
            path: None,
        };
        assert_eq!(
            definition_hcl_with_cache(Some(&cat), &def_req, cached.as_mut()),
            definition_hcl(Some(&cat), &def_req)
        );
    }

    #[test]
    fn multi_position_contract_calls_avoid_cartesian_edge_explosion() {
        use core::fmt::Write as _;

        let cat = load_real_catalog();
        let weth_mod = cat
            .index
            .get_module("protocols/weth/protocol.hcl")
            .expect("weth module");
        let mut hcl = format!(
            r#"workspace "bounded_edges" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
}}
module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "{}"
  sha256  = "sha256:{}"
}}
asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}
asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}
asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}
position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}
"#,
            weth_mod.version, weth_mod.sha256_hex
        );
        for i in 0..20 {
            let _ = writeln!(
                hcl,
                r#"position "weth_pos_{i}" {{
  parent           = position.eth_root
  chain            = "base"
  receipt_standard = "erc20"
  receipt_asset    = asset.weth_base
  base_currency    = asset.usdc_base
  layer_kind       = "vault_deposit"
}}
use "wrap_{i}" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000
  }}
}}"#
            );
        }

        let resp = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 1,
                path: Some("bounded.hcl".to_owned()),
                source: hcl,
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );
        assert!(resp.ok, "diags: {:?}", resp.diagnostics);
        assert_eq!(resp.graph.summary.position_count, 21);
        assert_eq!(resp.graph.summary.action_count, 20);
        // Without the Cartesian P × C fix this emitted 20 × 20 = 400+ receipt edges (>450 total).
        // With bounded linking each call emits at most 1 representative receipt edge (< 100 total).
        assert!(
            resp.graph.summary.edge_count < 100,
            "expected strictly linear edge count (< 100), got {}",
            resp.graph.summary.edge_count
        );
    }

    #[test]
    fn v2_ex03_compiles_cleanly_and_caches_providers_across_keystrokes() {
        let cat = load_real_catalog();
        let ex03 = fs::read_to_string(
            workspace_root().join("examples/desired-state/03-uniswap-v3-aave-weth-v2.hcl"),
        )
        .expect("read ex03");

        let r1 = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 1,
                path: Some("ex03.hcl".to_owned()),
                source: ex03.clone(),
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );
        assert!(r1.ok, "ex03 first analyze failed: {:?}", r1.diagnostics);
        assert_eq!(r1.schema_generation, SchemaGenerationDto::V2);
        assert_eq!(
            cat.module_cache.compiled_provider_count(),
            5,
            "all 5 V2 provider modules must be lazily cached after first compile"
        );

        let r2 = analyze_hcl(
            Some(&cat),
            &HclAnalyzeRequest {
                version: 2,
                path: Some("ex03.hcl".to_owned()),
                source: format!("{ex03}\n# keystroke 2\n"),
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            },
        );
        assert!(r2.ok, "ex03 second analyze failed: {:?}", r2.diagnostics);
        assert_eq!(r1.program_id, r2.program_id);
        assert_eq!(r1.graph.summary, r2.graph.summary);
    }
}

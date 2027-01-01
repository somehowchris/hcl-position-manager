//! Pure-Rust sans-IO HCL analyzer combining `hpm-hcl::intel`, `hpm-registry`, and `hpm-flow`.
//!
//! Testable natively on `x86_64` via `cargo nextest run -p hpm-wasm` and exposed to `wasm32`
//! through [`crate`]'s five `#[wasm_bindgen]` JSON entrypoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
    AsyncStrategyDto, DiagnosticSeverityDto, DocumentSymbols, GraphEdgeKindDto, GraphModeDto,
    GraphNodeCategoryDto, GraphNodeStateDto, GraphStageDto, HclCompletionsResponse,
    HclDefinitionResponse, HclHoverResponse, IntelDiagnosticDto, LiveGraphBoundaryDto,
    LiveGraphBundleDto, LiveGraphDto, LiveGraphEdgeDto, LiveGraphNodeDto, LiveGraphSummaryDto,
    ProtocolCatalogIndex, SpanDto, Utf16LineIndex, Utf16Mapper, build_diagnostics,
    complete_at_cursor, complete_at_cursor_with_arena, cursor_recovery_patch_key,
    definition_at_cursor, definition_at_cursor_with_symbols, extract_ast_fallback_graph_from_arena,
    format_scaled_u256, hover_at_cursor, hover_at_cursor_with_arena, recover_parsed_arena,
};
use hpm_hcl::{
    AstArena, BlockKind, CompileMode, CompileOptions, CompiledCallArgValue, CompiledFile,
    CompiledModuleCache, CompiledProgram, CompiledStrategy, ExprKind, ModuleResolutionPolicy,
    compile_any_parsed_with_cache, parse_source,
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

/// Compact cursor-only delta emitted by `analyze_incremental` / `active_node_at_cursor` when
/// document text, logical path, and input bindings are unchanged (`~75 B` across WASM boundary).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HclAnalyzeDeltaResponse {
    /// `true` when `DOC_CACHE` matched `client_doc_version` and only `active_node_id` changed;
    /// `false` when the caller must request a full analysis.
    pub unchanged: bool,
    /// Echoed monotonic editor revision from the request.
    pub version: u64,
    /// Monotonic document-content version assigned on full compilation (`0` when uncached).
    pub doc_version: u32,
    /// Graph node ID enclosing `cursor_utf16`, if any.
    pub active_node_id: Option<String>,
}

/// Magic header for the zero-escape length-prefixed UTF-8 catalog bundle emitted by
/// `scripts/build-wasm.sh` (`hpm-catalog.gz.bin`).
const FRAMED_CATALOG_MAGIC: &str = "HPMCAT1\n";

/// Maximum number of ABI or module records accepted in a framed catalog payload.
const MAX_CATALOG_RECORDS: usize = 4_096;

/// Parses a zero-escape `HPMCAT1` framed UTF-8 catalog payload into `(manifest_json, abis, modules)`.
fn parse_framed_catalog_bundle(raw: &str) -> Result<CatalogBundle, String> {
    let mut rest = raw
        .strip_prefix(FRAMED_CATALOG_MAGIC)
        .ok_or_else(|| String::from("missing HPMCAT1 catalog header"))?;
    let mut manifest_json: Option<String> = None;
    let mut abis: BTreeMap<String, String> = BTreeMap::new();
    let mut modules: BTreeMap<String, String> = BTreeMap::new();
    let mut records: usize = 0;

    while !rest.is_empty() {
        records = records.saturating_add(1);
        if records > MAX_CATALOG_RECORDS {
            return Err(String::from("catalog bundle exceeds record limit"));
        }
        let (header, after_header) = rest
            .split_once('\n')
            .ok_or_else(|| String::from("truncated catalog record header"))?;

        if let Some(len_str) = header.strip_prefix("M ") {
            if manifest_json.is_some() {
                return Err(String::from("duplicate manifest record in catalog bundle"));
            }
            let len: usize = len_str
                .parse()
                .map_err(|_| String::from("invalid manifest byte length in catalog bundle"))?;
            let payload = after_header
                .get(..len)
                .ok_or_else(|| String::from("truncated manifest payload in catalog bundle"))?;
            let after_payload = after_header
                .get(len..)
                .and_then(|s| s.strip_prefix('\n'))
                .ok_or_else(|| String::from("missing manifest delimiter in catalog bundle"))?;
            manifest_json = Some(String::from(payload));
            rest = after_payload;
        } else if let Some(lens) = header
            .strip_prefix("A ")
            .or_else(|| header.strip_prefix("P "))
        {
            let is_abi = header.starts_with("A ");
            let (k_len_str, v_len_str) = lens
                .split_once(' ')
                .ok_or_else(|| String::from("malformed catalog entry header"))?;
            let k_len: usize = k_len_str
                .parse()
                .map_err(|_| String::from("invalid catalog key length"))?;
            let v_len: usize = v_len_str
                .parse()
                .map_err(|_| String::from("invalid catalog value length"))?;
            let total_len = k_len
                .checked_add(v_len)
                .ok_or_else(|| String::from("catalog entry length overflow"))?;
            let key = after_header
                .get(..k_len)
                .ok_or_else(|| String::from("truncated catalog key payload"))?;
            let val = after_header
                .get(k_len..total_len)
                .ok_or_else(|| String::from("truncated catalog value payload"))?;
            let after_payload = after_header
                .get(total_len..)
                .and_then(|s| s.strip_prefix('\n'))
                .ok_or_else(|| String::from("missing catalog entry delimiter"))?;
            if is_abi {
                abis.insert(String::from(key), String::from(val));
            } else {
                modules.insert(String::from(key), String::from(val));
            }
            rest = after_payload;
        } else {
            return Err(format!("unknown catalog record tag: {header}"));
        }
    }

    let manifest_json =
        manifest_json.ok_or_else(|| String::from("missing manifest record in catalog bundle"))?;
    Ok(CatalogBundle {
        manifest_json,
        abis,
        modules,
    })
}

/// Verified in-memory contract registry, shared raw module map, and pre-parsed template index.
#[derive(Debug)]
pub struct LoadedCatalog {
    /// SHA-256 verified contract & ABI registry (lazily verifies & parses ABIs on demand).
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
    /// Parses and initializes a [`CatalogBundle`] from either a zero-escape `HPMCAT1` framed UTF-8
    /// payload or a standard JSON-encoded [`CatalogBundle`].
    ///
    /// Manifest integrity (verified blocks, EIP-55 addresses, runtime codehashes, proxy/beacon
    /// pins, CREATE2 recipes, duplicate checks, safe ABI paths, and ABI presence) is validated
    /// eagerly; individual ABI SHA-256 verification and `JsonAbi` parsing run lazily on first
    /// access via [`ContractRegistry::from_in_memory_lazy`].
    ///
    /// # Errors
    ///
    /// Returns an error string if decoding or manifest / ABI verification fails.
    pub fn from_bundle_json(catalog_payload: &str) -> Result<Self, String> {
        let bundle = if catalog_payload.starts_with(FRAMED_CATALOG_MAGIC) {
            parse_framed_catalog_bundle(catalog_payload)?
        } else {
            serde_json::from_str::<CatalogBundle>(catalog_payload)
                .map_err(|err| format!("invalid catalog bundle JSON: {err}"))?
        };
        let registry = ContractRegistry::from_in_memory_lazy(&bundle.manifest_json, bundle.abis)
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

/// Single-slot parsed document cache shared across `analyze`, `analyze_incremental`,
/// `active_node_at_cursor`, `complete`, `hover`, and `definition` calls on the same editor buffer
/// (zero clones on cursor queries, exact byte-for-byte source & binding match).
#[derive(Debug)]
pub(crate) struct CachedDoc {
    doc_version: u32,
    source: String,
    input_bindings: BTreeMap<String, String>,
    path: Option<String>,
    has_syntax_errors: bool,
    /// `true` iff `last_response.graph` was built by `build_syntax_error_fallback` and may change
    /// when `cursor_utf16` enters or leaves an incomplete line.
    uses_syntax_error_fallback: bool,
    /// Cursor recovery patch key used to construct `last_response.graph` when
    /// `uses_syntax_error_fallback` is `true`. Stored separately from `recovered` because
    /// `complete`/`hover`/`definition` may update `recovered` without rebuilding
    /// `last_response.graph`.
    fallback_graph_patch_key: Option<(usize, usize)>,
    arena: AstArena,
    line_index: Utf16LineIndex,
    syms: Option<DocumentSymbols>,
    recovered: Option<CachedRecoveredView>,
    last_response: Option<HclAnalyzeResponse>,
}

impl CachedDoc {
    pub(crate) const fn doc_version(&self) -> u32 {
        self.doc_version
    }

    pub(crate) const fn set_doc_version(&mut self, doc_version: u32) {
        self.doc_version = doc_version;
    }

    pub(crate) fn matches_source(&self, source: &str) -> bool {
        self.source.as_str() == source
    }

    pub(crate) fn matches_base_analyze_key(
        &self,
        source: &str,
        input_bindings: &BTreeMap<String, String>,
        path: Option<&str>,
    ) -> bool {
        self.matches_source(source)
            && self.path.as_deref() == path
            && self.input_bindings == *input_bindings
    }

    fn desired_recovery_patch_key(&self, cursor_utf16: Option<usize>) -> Option<(usize, usize)> {
        cursor_utf16.and_then(|c| {
            let mapper = Utf16Mapper::from_index(self.source.as_str(), &self.line_index);
            cursor_recovery_patch_key(self.source.as_str(), mapper.utf16_to_byte(c))
        })
    }

    pub(crate) fn matches_recovery_cursor(&self, cursor_utf16: Option<usize>) -> bool {
        if !self.uses_syntax_error_fallback {
            return true;
        }
        self.fallback_graph_patch_key == self.desired_recovery_patch_key(cursor_utf16)
    }

    /// Rebuilds the cached AST fallback graph and `schema_generation` in place when a syntax-error
    /// buffer's cursor moves across a recovery patch-key boundary, reusing the cached `AstArena`,
    /// `Utf16LineIndex`, and `diagnostics` without re-parsing or re-compiling.
    ///
    /// Returns `true` iff the cached fallback graph was rebuilt.
    pub(crate) fn refresh_fallback_graph_for_cursor(
        &mut self,
        cursor_utf16: Option<usize>,
    ) -> bool {
        if !self.uses_syntax_error_fallback {
            return false;
        }
        let mapper = Utf16Mapper::from_index(self.source.as_str(), &self.line_index);
        let cursor_byte = cursor_utf16.map(|c| mapper.utf16_to_byte(c));
        let desired_patch_key =
            cursor_byte.and_then(|cb| cursor_recovery_patch_key(self.source.as_str(), cb));
        if self.fallback_graph_patch_key == desired_patch_key {
            return false;
        }

        let reuse_recovered = self
            .recovered
            .as_ref()
            .is_some_and(|rec| rec.patch_key == desired_patch_key);
        if !reuse_recovered {
            let recovered_arena =
                recover_parsed_arena(self.source.as_str(), cursor_byte, &self.arena);
            self.recovered = Some(CachedRecoveredView {
                patch_key: desired_patch_key,
                arena: recovered_arena,
                syms: None,
            });
        }

        let display_arena = self
            .recovered
            .as_ref()
            .and_then(|rec| rec.arena.as_ref())
            .unwrap_or(&self.arena);
        if let Some(resp) = self.last_response.as_mut() {
            resp.schema_generation = detect_schema_generation(display_arena);
            resp.graph =
                extract_ast_fallback_graph_from_arena(display_arena, &mapper, &resp.diagnostics);
        }
        self.fallback_graph_patch_key = desired_patch_key;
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

        // Reuse the cached recovered view whenever its cursor-recovery patch key matches exactly,
        // guaranteeing bit-for-bit parity with uncached cursor queries across incomplete/complete
        // line transitions while avoiding redundant parses on every same-key cursor query.
        let needs_rebuild = self
            .recovered
            .as_ref()
            .is_none_or(|rec| rec.patch_key != patch_key);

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

    /// Updates cursor-only fields in place and returns a compact `~75 B`
    /// [`HclAnalyzeDeltaResponse`] without serializing the cached graph or diagnostics.
    pub(crate) fn refresh_cursor_delta(
        &mut self,
        version: u64,
        cursor_utf16: Option<usize>,
    ) -> Option<HclAnalyzeDeltaResponse> {
        let doc_version = self.doc_version;
        let resp = self.refresh_response_for_cursor(version, cursor_utf16)?;
        Some(HclAnalyzeDeltaResponse {
            unchanged: true,
            version: resp.version,
            doc_version,
            active_node_id: resp.active_node_id.as_deref().map(String::from),
        })
    }

    /// Moves a newly computed [`HclAnalyzeResponse`] and its exact request key into the cache slot
    /// with zero clones.
    pub(crate) fn store_response_with_key(
        &mut self,
        doc_version: u32,
        source: String,
        path: Option<String>,
        input_bindings: BTreeMap<String, String>,
        resp: HclAnalyzeResponse,
    ) {
        self.doc_version = doc_version;
        self.source = source;
        self.path = path;
        self.input_bindings = input_bindings;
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
        .any(|d| d.severity == DiagnosticSeverityDto::Error);

    let mut cached_recovered: Option<CachedRecoveredView> = None;
    let mut uses_syntax_error_fallback = false;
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
                uses_syntax_error_fallback = true;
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
            doc_version: 0,
            source: String::new(),
            input_bindings: BTreeMap::new(),
            path: None,
            has_syntax_errors,
            uses_syntax_error_fallback,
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
    if let Some(doc) = cache
        && doc.matches_source(req.source.as_str())
    {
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
    if let Some(doc) = cache
        && doc.matches_source(req.source.as_str())
    {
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
    if let Some(doc) = cache
        && doc.matches_source(req.source.as_str())
    {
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

    let use_spans = UseSpanIndex::from_arena(root_arena, mapper);
    let diag_index = DiagnosticSpanIndex::new(diagnostics);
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
        let (diag_sev, diag_count) = mapped_span.map_or((None, 0), |sp| diag_index.for_span(sp));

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
            &diag_index,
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
    use_spans: &UseSpanIndex<'_>,
    asset_names: &BTreeMap<AssetId, String>,
    pos_ids_set: &BTreeSet<String>,
    mapper: &Utf16Mapper<'_>,
    diag_index: &DiagnosticSpanIndex<'_>,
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
        let (diag_sev, diag_count) = mapped_span.map_or((None, 0), |sp| diag_index.for_span(sp));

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
    bundle_by_id: HashMap<u32, usize>,
    bundle_bridge_node: Vec<Option<(&'a str, Option<&'a str>)>>,
    bundle_entry_node: Vec<Option<&'a str>>,
    existing_async_pairs: HashSet<(usize, usize)>,
}

impl<'a> AsyncBoundaryIndex<'a> {
    fn build(
        bundles: &'a [LiveGraphBundleDto],
        nodes: &'a [LiveGraphNodeDto],
        edges: &[LiveGraphEdgeDto],
    ) -> Self {
        let mut bundle_by_id: HashMap<u32, usize> = HashMap::with_capacity(bundles.len());
        for (i, b) in bundles.iter().enumerate() {
            bundle_by_id.insert(b.bundle_id, i);
        }
        let mut node_idx_by_id: HashMap<&'a str, usize> = HashMap::with_capacity(nodes.len());
        for (i, n) in nodes.iter().enumerate() {
            node_idx_by_id.insert(n.id.as_str(), i);
        }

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
        let mut existing_async_pairs: HashSet<(usize, usize)> = HashSet::new();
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

        let mut bundle_bridge_node: Vec<Option<(&'a str, Option<&'a str>)>> =
            Vec::with_capacity(bundles.len());
        let mut bundle_entry_node: Vec<Option<&'a str>> = Vec::with_capacity(bundles.len());
        for bundle in bundles {
            let bridge_info = bundle
                .node_ids
                .iter()
                .find(|nid| {
                    node_idx_by_id
                        .get(nid.as_str())
                        .and_then(|&idx| nodes.get(idx))
                        .is_some_and(|n| n.kind == "bridge")
                })
                .or_else(|| bundle.node_ids.last())
                .map(|nid| {
                    let asset = node_idx_by_id
                        .get(nid.as_str())
                        .and_then(|&idx| nodes.get(idx))
                        .and_then(|n| n.outputs.first().or_else(|| n.inputs.first()))
                        .map(String::as_str);
                    (nid.as_str(), asset)
                });
            bundle_bridge_node.push(bridge_info);

            let entry_node = bundle
                .node_ids
                .iter()
                .find(|cand| {
                    !node_idx_by_id
                        .get(cand.as_str())
                        .and_then(|&idx| has_intra_bundle_in.get(idx).copied())
                        .unwrap_or(false)
                })
                .or_else(|| bundle.node_ids.first())
                .map(String::as_str);
            bundle_entry_node.push(entry_node);
        }

        Self {
            bundle_by_id,
            bundle_bridge_node,
            bundle_entry_node,
            existing_async_pairs,
        }
    }
}

/// Ensures every solved `AsyncBoundary` connects its Wave 0 bridge producer node to an entry node
/// of each dependent post-async bundle with an explicit `async_bridge` edge in `O(V + E + B)`.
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
        let Some((src_node_id, bridge_asset)) =
            index.bundle_bridge_node.get(src_b_idx).copied().flatten()
        else {
            continue;
        };

        for &dep_bundle_id in &boundary.dependent_bundle_ids {
            let Some(&dep_b_idx) = index.bundle_by_id.get(&dep_bundle_id) else {
                continue;
            };
            if index.existing_async_pairs.contains(&(src_b_idx, dep_b_idx)) {
                continue;
            }
            let Some(dst_node_id) = index.bundle_entry_node.get(dep_b_idx).copied().flatten()
            else {
                continue;
            };
            edges.push(LiveGraphEdgeDto {
                id: format!("e:{}", *edge_seq),
                from: String::from(src_node_id),
                to: String::from(dst_node_id),
                kind: GraphEdgeKindDto::AsyncBridge,
                label: Some(String::from(boundary.bridge_protocol.as_str())),
                asset: bridge_asset.map(String::from),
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
        use_spans: &UseSpanIndex<'a>,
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
                    if let Some(use_name) = use_spans.lookup_name(pos.id.as_str()) {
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
    use_spans: &UseSpanIndex<'_>,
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
        if let Some(use_name) = use_spans.lookup_name(clean_label) {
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

    let diag_index = DiagnosticSpanIndex::new(diagnostics);
    let mut nodes = Vec::new();
    let mut chains_set = BTreeSet::new();

    for (addr, res) in &strategy.desired.resources {
        let name = format!("{addr}");
        let chain_slug = String::from(res.chain.slug());
        chains_set.insert(String::from(chain_slug.as_str()));
        let span = pos_spans
            .get(name.as_str())
            .map(|&sp| mapper.span_to_dto(sp));
        let (diag_sev, diag_count) = span.map_or((None, 0), |sp| diag_index.for_span(sp));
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

/// `O(log D + k)` interval-overlap index over diagnostics matching `diagnostics_for_span`.
///
/// Uses `prefix_max_end` with dual `partition_point` when diagnostics are sorted by
/// `start_byte` and `len > 8`, falling back to a zero-allocation full linear scan for small
/// (`<= 8`) or unsorted diagnostic slices.
struct DiagnosticSpanIndex<'a> {
    diagnostics: &'a [IntelDiagnosticDto],
    prefix_max_end: Vec<usize>,
}

impl<'a> DiagnosticSpanIndex<'a> {
    fn new(diagnostics: &'a [IntelDiagnosticDto]) -> Self {
        if diagnostics.len() <= 8 {
            return Self {
                diagnostics,
                prefix_max_end: Vec::new(),
            };
        }
        let mut prefix_max_end = Vec::with_capacity(diagnostics.len());
        let mut prev_start = 0usize;
        let mut max_end = 0usize;
        for (idx, d) in diagnostics.iter().enumerate() {
            if idx > 0 && d.span.start_byte < prev_start {
                return Self {
                    diagnostics,
                    prefix_max_end: Vec::new(),
                };
            }
            prev_start = d.span.start_byte;
            let eff_end = d.span.end_byte.max(d.span.start_byte.saturating_add(1));
            if eff_end > max_end {
                max_end = eff_end;
            }
            prefix_max_end.push(max_end);
        }
        Self {
            diagnostics,
            prefix_max_end,
        }
    }

    fn for_span(&self, span: SpanDto) -> (Option<DiagnosticSeverityDto>, usize) {
        if self.diagnostics.is_empty() {
            return (None, 0);
        }
        let span_end_eff = span.end_byte.max(span.start_byte.saturating_add(1));
        let mut best: Option<DiagnosticSeverityDto> = None;
        let mut count = 0usize;

        if self.prefix_max_end.is_empty() {
            for d in self.diagnostics {
                let d_end_eff = d.span.end_byte.max(d.span.start_byte.saturating_add(1));
                if d.span.start_byte < span_end_eff && d_end_eff > span.start_byte {
                    count = count.saturating_add(1);
                    best = Some(match best {
                        Some(prev) if prev <= d.severity => prev,
                        _ => d.severity,
                    });
                }
            }
            return (best, count);
        }

        let upper = self
            .diagnostics
            .partition_point(|d| d.span.start_byte < span_end_eff);
        let lower = self.prefix_max_end.get(..upper).map_or(0, |prefix| {
            prefix.partition_point(|&m| m <= span.start_byte)
        });
        for d in self.diagnostics.get(lower..upper).unwrap_or(&[]) {
            let d_end_eff = d.span.end_byte.max(d.span.start_byte.saturating_add(1));
            if d_end_eff > span.start_byte {
                count = count.saturating_add(1);
                best = Some(match best {
                    Some(prev) if prev <= d.severity => prev,
                    _ => d.severity,
                });
            }
        }
        (best, count)
    }
}

type UseSpanMap<'a> = HashMap<&'a str, (usize, SpanDto)>;

/// Pre-mapped index of top-level `use "<name>"` block spans in `FileId(0)`.
///
/// Uses a zero-allocation `Empty` variant when no `use` blocks exist, a compact `Small` slice
/// (`<= 4` `use` blocks, zero `HashMap` allocation on starter HCL), and a delimiter-indexed
/// `HashMap<&str, (usize, SpanDto)>` for `> 4` `use` blocks while preserving exact longest-name
/// then declaration-order tie-breaking.
enum UseSpanIndex<'a> {
    Empty,
    Small(Vec<(&'a str, SpanDto)>),
    Indexed {
        by_name: UseSpanMap<'a>,
        min_len: usize,
        max_len: usize,
    },
}

impl<'a> UseSpanIndex<'a> {
    fn from_arena(root_arena: &'a AstArena, mapper: &Utf16Mapper<'_>) -> Self {
        let mut small: Vec<(&'a str, SpanDto)> = Vec::new();
        let mut indexed: Option<(UseSpanMap<'a>, usize, usize)> = None;
        let mut decl_order = 0usize;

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
                let span_dto = mapper.span_to_dto(block.span);
                if let Some((by_name, min_len, max_len)) = indexed.as_mut() {
                    let len = lbl.len();
                    if len < *min_len {
                        *min_len = len;
                    }
                    if len > *max_len {
                        *max_len = len;
                    }
                    by_name.entry(lbl).or_insert((decl_order, span_dto));
                } else if small.len() < 4 {
                    small.push((lbl, span_dto));
                } else {
                    let mut by_name: UseSpanMap<'a> = HashMap::with_capacity(8);
                    let mut min_len = usize::MAX;
                    let mut max_len = 0usize;
                    for (prev_order, (name, sp)) in
                        core::mem::take(&mut small).into_iter().enumerate()
                    {
                        let len = name.len();
                        if len < min_len {
                            min_len = len;
                        }
                        if len > max_len {
                            max_len = len;
                        }
                        by_name.entry(name).or_insert((prev_order, sp));
                    }
                    let len = lbl.len();
                    if len < min_len {
                        min_len = len;
                    }
                    if len > max_len {
                        max_len = len;
                    }
                    by_name.entry(lbl).or_insert((decl_order, span_dto));
                    indexed = Some((by_name, min_len, max_len));
                }
                decl_order = decl_order.saturating_add(1);
            }
        }

        if let Some((by_name, min_len, max_len)) = indexed {
            Self::Indexed {
                by_name,
                min_len,
                max_len,
            }
        } else if small.is_empty() {
            Self::Empty
        } else {
            // Stable sort preserves earliest declaration order on equal lengths.
            small.sort_by_key(|a| core::cmp::Reverse(a.0.len()));
            Self::Small(small)
        }
    }

    #[cfg(test)]
    fn from_pairs(raw: &[(&'a str, SourceSpan)], mapper: &Utf16Mapper<'_>) -> Self {
        if raw.is_empty() {
            return Self::Empty;
        }
        if raw.len() <= 4 {
            let mut small: Vec<(&'a str, SpanDto)> = raw
                .iter()
                .map(|&(name, sp)| (name, mapper.span_to_dto(sp)))
                .collect();
            small.sort_by_key(|a| core::cmp::Reverse(a.0.len()));
            return Self::Small(small);
        }
        let mut by_name: HashMap<&'a str, (usize, SpanDto)> = HashMap::with_capacity(raw.len());
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        for (decl_order, &(name, sp)) in raw.iter().enumerate() {
            let len = name.len();
            if len < min_len {
                min_len = len;
            }
            if len > max_len {
                max_len = len;
            }
            by_name
                .entry(name)
                .or_insert_with(|| (decl_order, mapper.span_to_dto(sp)));
        }
        Self::Indexed {
            by_name,
            min_len,
            max_len,
        }
    }

    fn lookup_label(&self, label_hint: &str) -> Option<SpanDto> {
        self.lookup_name_and_span(label_hint).map(|(_, sp)| sp)
    }

    fn lookup_name(&self, label_hint: &str) -> Option<&'a str> {
        self.lookup_name_and_span(label_hint).map(|(name, _)| name)
    }

    fn lookup_name_and_span(&self, label_hint: &str) -> Option<(&'a str, SpanDto)> {
        match self {
            Self::Empty => None,
            Self::Small(entries) => {
                for &(use_name, span_dto) in entries {
                    let matches = label_hint == use_name
                        || label_hint
                            .strip_prefix(use_name)
                            .is_some_and(|rest| rest.starts_with('_') || rest.starts_with('.'))
                        || contains_delimited_use_prefix(label_hint, use_name);
                    if matches {
                        return Some((use_name, span_dto));
                    }
                }
                None
            }
            Self::Indexed {
                by_name,
                min_len,
                max_len,
            } => lookup_indexed_use_span(label_hint, by_name, *min_len, *max_len),
        }
    }
}

fn lookup_indexed_use_span<'a>(
    label_hint: &str,
    by_name: &HashMap<&'a str, (usize, SpanDto)>,
    min_len: usize,
    max_len: usize,
) -> Option<(&'a str, SpanDto)> {
    if (min_len..=max_len).contains(&label_hint.len())
        && let Some((&use_name, &(_, span_dto))) = by_name.get_key_value(label_hint)
    {
        return Some((use_name, span_dto));
    }

    let mut best: Option<(usize, usize, &'a str, SpanDto)> = None;
    let consider = |best: &mut Option<(usize, usize, &'a str, SpanDto)>, cand: &str| {
        if let Some((&use_name, &(decl_order, span_dto))) = by_name.get_key_value(cand) {
            let cand_len = cand.len();
            let beats = best.is_none_or(|(best_len, best_decl, _, _)| {
                cand_len > best_len || (cand_len == best_len && decl_order < best_decl)
            });
            if beats {
                *best = Some((cand_len, decl_order, use_name, span_dto));
            }
        }
    };

    // Prefix matches: `label_hint` begins with `<use_name>_` or `<use_name>.`.
    for (end, b) in label_hint.bytes().enumerate().rev() {
        if b != b'_' && b != b'.' {
            continue;
        }
        if best.is_some_and(|(best_len, _, _, _)| end < best_len) {
            break;
        }
        if (min_len..=max_len).contains(&end)
            && let Some(cand) = label_hint.get(..end)
        {
            consider(&mut best, cand);
        }
    }

    // Delimited matches: `.` or `:` followed by `<use_name>_`.
    for (delim_idx, b) in label_hint.bytes().enumerate() {
        if b != b'.' && b != b':' {
            continue;
        }
        let start = delim_idx.saturating_add(1);
        if best.is_some_and(|(best_len, _, _, _)| label_hint.len().saturating_sub(start) < best_len)
        {
            break;
        }
        for (end, eb) in label_hint.bytes().enumerate().rev() {
            if end < start {
                break;
            }
            if eb != b'_' {
                continue;
            }
            let cand_len = end.saturating_sub(start);
            if best.is_some_and(|(best_len, _, _, _)| cand_len < best_len) {
                break;
            }
            if (min_len..=max_len).contains(&cand_len)
                && let Some(cand) = label_hint.get(start..end)
            {
                consider(&mut best, cand);
            }
        }
    }

    best.map(|(_, _, name, sp)| (name, sp))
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
    use_spans: &UseSpanIndex<'_>,
    mapper: &Utf16Mapper<'_>,
) -> Option<SpanDto> {
    if let Some(span) = raw_span
        && span.file_id == FileId(0)
    {
        return Some(mapper.span_to_dto(span));
    }
    // Remap template-expanded FileId(1+) spans back to the owning `use "<name>"` span in FileId(0).
    use_spans.lookup_label(label_hint)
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
    use std::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};

    use hpm_hcl::blake3_hash_bytes;
    use hpm_hcl::intel::diagnostics_for_span;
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
        if let Some(doc) = cached.as_mut() {
            doc.store_response_with_key(1, req.source, req.path, req.input_bindings, resp);
        }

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
    fn recovered_assignment_queries_respect_cursor_specific_repairs() {
        for (rhs, cursor_independent) in [("asset.usd", true), ("asset.", false), ("units(", false)]
        {
            let source = format!(
                "# 🦀\r\nasset \"usd\" {{\r\n decimals = 6\r\n}}\r\nposition \"pending\" {{\r\n receipt_asset = {rhs}\r\n"
            );
            let cursor_utf16 = source.trim_end().encode_utf16().count();
            let req = HclAnalyzeRequest {
                version: 1,
                source: source.clone(),
                path: None,
                cursor_utf16: Some(cursor_utf16),
                input_bindings: BTreeMap::new(),
            };
            let (response, cache) = analyze_hcl_internal(None, &req, RetainCache::Populate);
            assert!(!response.ok);
            let mut doc = cache.expect("small document");
            doc.store_response_with_key(1, req.source, req.path, req.input_bindings, response);
            let cursor = HclCursorRequest {
                source,
                cursor_utf16,
                path: None,
            };
            assert_eq!(
                definition_hcl_with_cache(None, &cursor, Some(&mut doc)),
                definition_hcl(None, &cursor),
            );
            assert!(doc.recovered.as_ref().is_some_and(|rec| {
                rec.syms.is_some() && rec.patch_key.is_none() == cursor_independent
            }));
            assert_eq!(
                hover_hcl_with_cache(None, &cursor, Some(&mut doc)),
                hover_hcl(None, &cursor),
            );
            assert_eq!(
                complete_hcl_with_cache(None, &cursor, Some(&mut doc)),
                complete_hcl(None, &cursor),
            );
            assert!(doc.recovered.as_ref().is_some_and(|rec| {
                rec.syms.is_some() && rec.patch_key.is_none() == cursor_independent
            }));
        }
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

    fn linear_reference_use_span(
        raw_uses: &[(&str, SourceSpan)],
        label_hint: &str,
        mapper: &Utf16Mapper<'_>,
    ) -> Option<SpanDto> {
        let mut sorted: Vec<(&str, SourceSpan)> = raw_uses.to_vec();
        sorted.sort_by_key(|a| core::cmp::Reverse(a.0.len()));
        for &(use_name, use_span) in &sorted {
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

    fn linear_reference_diagnostics(
        span: SpanDto,
        diagnostics: &[IntelDiagnosticDto],
    ) -> (Option<DiagnosticSeverityDto>, usize) {
        let span_end_eff = span.end_byte.max(span.start_byte.saturating_add(1));
        let mut best: Option<DiagnosticSeverityDto> = None;
        let mut count = 0usize;
        for d in diagnostics {
            let d_end_eff = d.span.end_byte.max(d.span.start_byte.saturating_add(1));
            if d.span.start_byte < span_end_eff && d_end_eff > span.start_byte {
                count = count.saturating_add(1);
                best = Some(match best {
                    Some(prev) if prev <= d.severity => prev,
                    _ => d.severity,
                });
            }
        }
        (best, count)
    }

    fn make_diag(
        id: &str,
        start_byte: usize,
        end_byte: usize,
        severity: DiagnosticSeverityDto,
    ) -> IntelDiagnosticDto {
        IntelDiagnosticDto {
            id: id.to_owned(),
            code: "W2005".to_owned(),
            hpm_code: "HPM-W2005".to_owned(),
            severity,
            span: SpanDto {
                start_utf16: start_byte,
                end_utf16: end_byte,
                start_byte,
                end_byte,
                line: 1,
                col: u32::try_from(start_byte.saturating_add(1)).unwrap_or(u32::MAX),
                end_line: 1,
                end_col: u32::try_from(end_byte.saturating_add(1)).unwrap_or(u32::MAX),
                length: end_byte.saturating_sub(start_byte),
            },
            message: String::new(),
            help: None,
            quick_fixes: Vec::new(),
        }
    }

    #[test]
    fn use_span_index_matches_linear_reference_across_all_edge_cases() {
        let dummy_src = "a".repeat(256);
        let mapper = Utf16Mapper::new(&dummy_src);
        let mk = |start: u32, end: u32| SourceSpan::new(FileId(0), start, end);

        let probes = [
            "",
            "_",
            ".",
            "._",
            ":_",
            "foo",
            "foo_bar",
            "foo_bar_baz",
            "foo.bar",
            "call.foo_bar_inner",
            "pos:foo_bar_baz_leaf",
            "foo_a.bar_b_x",
            "bar_b.foo_a_x",
            "call.a.b_c_d",
            "x:dup_inner",
            "dup",
            "unmatched_label",
            "call.wrap_eth_other",
        ];

        // 1. Empty (0 uses)
        let empty_idx = UseSpanIndex::from_pairs(&[], &mapper);
        for probe in probes {
            assert_eq!(
                empty_idx.lookup_label(probe),
                linear_reference_use_span(&[], probe, &mapper),
                "empty mismatch on {probe:?}"
            );
        }

        // 2. Small (<= 4 uses)
        let small_raw = [
            ("foo", mk(0, 5)),
            ("foo_bar", mk(6, 15)),
            ("dup", mk(16, 20)),
            ("dup", mk(21, 25)),
        ];
        let small_idx = UseSpanIndex::from_pairs(&small_raw, &mapper);
        for probe in probes {
            assert_eq!(
                small_idx.lookup_label(probe),
                linear_reference_use_span(&small_raw, probe, &mapper),
                "small mismatch on {probe:?}"
            );
        }

        // 3. Indexed (> 4 uses): duplicates, equal-length ties, dot/colon/underscore in names, empty name.
        let indexed_raw = [
            ("foo", mk(0, 3)),
            ("foo_a", mk(4, 9)),
            ("bar_b", mk(10, 15)),
            ("foo_bar", mk(16, 23)),
            ("foo_bar_baz", mk(24, 35)),
            ("a.b_c", mk(36, 41)),
            ("dup", mk(42, 45)),
            ("dup", mk(46, 49)),
            ("", mk(50, 51)),
        ];
        let indexed = UseSpanIndex::from_pairs(&indexed_raw, &mapper);
        for probe in probes {
            assert_eq!(
                indexed.lookup_label(probe),
                linear_reference_use_span(&indexed_raw, probe, &mapper),
                "indexed mismatch on {probe:?}"
            );
        }
    }

    #[test]
    fn diagnostic_span_index_matches_linear_reference_on_boundary_nested_zero_width_and_unsorted() {
        let mk_span = |start: usize, end: usize| SpanDto {
            start_utf16: start,
            end_utf16: end,
            start_byte: start,
            end_byte: end,
            line: 1,
            col: 1,
            end_line: 1,
            end_col: 1,
            length: end.saturating_sub(start),
        };

        // 1. Empty
        let empty_idx = DiagnosticSpanIndex::new(&[]);
        assert_eq!(empty_idx.for_span(mk_span(0, 10)), (None, 0));

        // 2. Small (<= 8)
        let small = vec![
            make_diag("d0", 5, 5, DiagnosticSeverityDto::Warning),
            make_diag("d1", 10, 20, DiagnosticSeverityDto::Error),
        ];
        let small_idx = DiagnosticSpanIndex::new(&small);
        for s in 0..25 {
            for e in [s, s + 1, s + 5] {
                let sp = mk_span(s, e);
                assert_eq!(small_idx.for_span(sp), diagnostics_for_span(sp, &small));
                assert_eq!(
                    small_idx.for_span(sp),
                    linear_reference_diagnostics(sp, &small)
                );
            }
        }

        // 3. Sorted (> 8) with nested, overlapping, identical-start, touching, and zero-width spans.
        let sorted = vec![
            make_diag("outer", 0, 100, DiagnosticSeverityDto::Info),
            make_diag("same_start_short", 10, 10, DiagnosticSeverityDto::Warning),
            make_diag("same_start_mid", 10, 15, DiagnosticSeverityDto::Error),
            make_diag("same_start_long", 10, 60, DiagnosticSeverityDto::Info),
            make_diag("touch_left", 15, 20, DiagnosticSeverityDto::Warning),
            make_diag("zero_20", 20, 20, DiagnosticSeverityDto::Error),
            make_diag("mid_25_30", 25, 30, DiagnosticSeverityDto::Warning),
            make_diag("mid_28_35", 28, 35, DiagnosticSeverityDto::Info),
            make_diag("late_50_55", 50, 55, DiagnosticSeverityDto::Warning),
            make_diag("late_70_70", 70, 70, DiagnosticSeverityDto::Error),
            make_diag("tail_90_95", 90, 95, DiagnosticSeverityDto::Info),
            make_diag("after_120_130", 120, 130, DiagnosticSeverityDto::Error),
        ];
        let sorted_idx = DiagnosticSpanIndex::new(&sorted);
        assert!(
            !sorted_idx.prefix_max_end.is_empty(),
            "sorted >8 diagnostics must use indexed prefix_max_end"
        );
        for start in [
            0, 9, 10, 11, 14, 15, 19, 20, 21, 27, 35, 52, 60, 70, 99, 100, 125, 140,
        ] {
            for width in [0, 1, 5, 25] {
                let sp = mk_span(start, start + width);
                let got = sorted_idx.for_span(sp);
                assert_eq!(
                    got,
                    diagnostics_for_span(sp, &sorted),
                    "mismatch vs diagnostics_for_span at {sp:?}"
                );
                assert_eq!(
                    got,
                    linear_reference_diagnostics(sp, &sorted),
                    "mismatch vs linear reference at {sp:?}"
                );
            }
        }

        // 4. Unsorted (> 8): must fall back to full linear scan and match linear reference identically.
        let mut unsorted = sorted;
        unsorted.reverse();
        let unsorted_idx = DiagnosticSpanIndex::new(&unsorted);
        assert!(
            unsorted_idx.prefix_max_end.is_empty(),
            "unsorted diagnostics must fall back cleanly to linear scan"
        );
        for start in [0, 10, 15, 20, 52, 70, 125] {
            for width in [0, 1, 10] {
                let sp = mk_span(start, start + width);
                assert_eq!(
                    unsorted_idx.for_span(sp),
                    linear_reference_diagnostics(sp, &unsorted),
                    "unsorted mismatch at {sp:?}"
                );
            }
        }
    }

    fn build_framed_catalog_payload(
        manifest_json: &str,
        abis: &BTreeMap<String, String>,
        modules: &BTreeMap<String, String>,
    ) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("HPMCAT1\n");
        let _ = writeln!(out, "M {}", manifest_json.len());
        out.push_str(manifest_json);
        out.push('\n');
        for (k, v) in abis {
            let _ = writeln!(out, "A {} {}", k.len(), v.len());
            out.push_str(k);
            out.push_str(v);
            out.push('\n');
        }
        for (k, v) in modules {
            let _ = writeln!(out, "P {} {}", k.len(), v.len());
            out.push_str(k);
            out.push_str(v);
            out.push('\n');
        }
        out
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs multi-bundle fixture with intra-bundle edges, cycles, and duplicate dependent bundles"
    )]
    fn async_boundary_index_matches_linear_reference_across_multi_bundle_edges() {
        let mk_node = |id: &str, kind: &str, outputs: Vec<&str>| LiveGraphNodeDto {
            id: id.to_owned(),
            label: id.to_owned(),
            kind: kind.to_owned(),
            category: GraphNodeCategoryDto::Action,
            chain: "base".to_owned(),
            protocol: None,
            wave: 0,
            bundle_id: None,
            stage: GraphStageDto::Tx,
            state: GraphNodeStateDto::Ready,
            position_id: None,
            inputs: vec!["ETH".to_owned()],
            outputs: outputs.into_iter().map(str::to_owned).collect(),
            span: None,
            diagnostic_severity: None,
            diagnostic_count: 0,
        };
        let nodes = vec![
            mk_node("dag:0", "swap", vec!["USDC"]),
            mk_node("dag:1", "bridge", vec!["USDC_BASE"]),
            mk_node("dag:2", "swap", vec!["WETH"]),
            mk_node("dag:3", "deposit", vec!["aWETH"]),
            mk_node("dag:4", "swap", vec!["DAI"]),
            mk_node("dag:5", "deposit", vec!["sDAI"]),
        ];
        let bundles = vec![
            LiveGraphBundleDto {
                bundle_id: 10,
                wave: 0,
                chain: "mainnet".to_owned(),
                target: "multicall3".to_owned(),
                node_ids: vec!["dag:0".to_owned(), "dag:1".to_owned()],
                required_boundaries: vec![],
            },
            LiveGraphBundleDto {
                bundle_id: 20,
                wave: 1,
                chain: "base".to_owned(),
                target: "multicall3".to_owned(),
                // dag:2 has intra-bundle incoming edge from dag:3, so dag:3 is entry node!
                node_ids: vec!["dag:2".to_owned(), "dag:3".to_owned()],
                required_boundaries: vec![1],
            },
            LiveGraphBundleDto {
                bundle_id: 30,
                wave: 1,
                chain: "base".to_owned(),
                target: "multicall3".to_owned(),
                // Cycle inside bundle -> falls back to first node (`dag:4`)!
                node_ids: vec!["dag:4".to_owned(), "dag:5".to_owned()],
                required_boundaries: vec![1],
            },
        ];
        let base_edges = vec![
            LiveGraphEdgeDto {
                id: "e:0".to_owned(),
                from: "dag:3".to_owned(),
                to: "dag:2".to_owned(),
                kind: GraphEdgeKindDto::AssetFlow,
                label: None,
                asset: None,
                amount_display: None,
            },
            LiveGraphEdgeDto {
                id: "e:1".to_owned(),
                from: "dag:4".to_owned(),
                to: "dag:5".to_owned(),
                kind: GraphEdgeKindDto::AssetFlow,
                label: None,
                asset: None,
                amount_display: None,
            },
            LiveGraphEdgeDto {
                id: "e:2".to_owned(),
                from: "dag:5".to_owned(),
                to: "dag:4".to_owned(),
                kind: GraphEdgeKindDto::Order,
                label: None,
                asset: None,
                amount_display: None,
            },
        ];
        let boundaries = vec![LiveGraphBoundaryDto {
            boundary_id: 1,
            from_wave: 0,
            to_wave: 1,
            source_chain: "mainnet".to_owned(),
            dest_chain: "base".to_owned(),
            bridge_protocol: "across_v3".to_owned(),
            source_bundle_id: 10,
            dependent_bundle_ids: vec![20, 30, 20],
            eta_p50_secs: 15,
            eta_p95_secs: 60,
        }];

        let mut edges = base_edges;
        let mut seq = edges.len();
        ensure_async_boundary_edges(&boundaries, &bundles, &nodes, &mut edges, &mut seq);

        let async_edges: Vec<_> = edges
            .iter()
            .filter(|e| e.kind == GraphEdgeKindDto::AsyncBridge)
            .collect();
        assert_eq!(
            async_edges.len(),
            2,
            "duplicate dep_bundle_id must be deduped"
        );
        assert_eq!(
            async_edges
                .first()
                .map(|e| (e.from.as_str(), e.to.as_str(), e.asset.as_deref())),
            Some(("dag:1", "dag:3", Some("USDC_BASE")))
        );
        assert_eq!(
            async_edges
                .get(1)
                .map(|e| (e.from.as_str(), e.to.as_str(), e.asset.as_deref())),
            Some(("dag:1", "dag:4", Some("USDC_BASE")))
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
    #[expect(
        clippy::too_many_lines,
        reason = "builds 500-use and 1000-use+1000-W2005 strategies to verify E2E span/diagnostic/BLAKE3 parity"
    )]
    fn large_use_and_warning_documents_preserve_exact_spans_diagnostics_and_blake3_determinism() {
        let cat = load_real_catalog();
        let weth_mod = cat
            .index
            .get_module("protocols/weth/protocol.hcl")
            .expect("weth module");
        let build_large = |n_use: usize, n_warn: usize| -> String {
            let mut s = format!(
                r#"workspace "parity_strategy" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  async_strategy  = "parallel_pre_async"
  base_currency   = asset.usdc_base
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "{ver}"
  sha256  = "sha256:{sha}"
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
                ver = weth_mod.version,
                sha = weth_mod.sha256_hex,
            );
            for i in 0..n_warn {
                let _ = write!(
                    s,
                    "\ninput \"amt_{i}\" {{\n  type = \"quantity(asset.weth_base)\"\n}}\n"
                );
            }
            for i in 0..n_use {
                let _ = write!(
                    s,
                    r#"
use "weth_pos_{i}" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}
"#
                );
            }
            s.push_str(
                r#"
use "wrap_eth" {
  template = "weth.wrap_base"
  params = {
    amount = 1000000000000000000
  }
}
"#,
            );
            s
        };

        for (n_use, n_warn) in [(500usize, 0usize), (1000usize, 1000usize)] {
            let src = build_large(n_use, n_warn);
            let req = HclAnalyzeRequest {
                version: 1,
                path: Some("strategy.hcl".to_owned()),
                source: src,
                cursor_utf16: None,
                input_bindings: BTreeMap::new(),
            };
            let resp_a = analyze_hcl(Some(&cat), &req);
            let resp_b = analyze_hcl(Some(&cat), &req);
            assert!(
                resp_a.ok,
                "large document ({n_use},{n_warn}) must compile cleanly"
            );
            assert_eq!(resp_a.diagnostics.len(), n_warn);
            assert_eq!(resp_a.graph.summary.position_count, n_use + 1);
            assert_eq!(resp_a.graph.summary.action_count, 1);

            // Verify every node's diagnostic metadata matches `diagnostics_for_span` verbatim.
            for node in &resp_a.graph.nodes {
                let sp = node
                    .span
                    .expect("every expanded node must map to FileId(0) span");
                let (expected_sev, expected_cnt) = diagnostics_for_span(sp, &resp_a.diagnostics);
                assert_eq!(
                    (node.diagnostic_severity, node.diagnostic_count),
                    (expected_sev, expected_cnt)
                );
            }

            let json_a = serde_json::to_string(&resp_a).unwrap();
            let json_b = serde_json::to_string(&resp_b).unwrap();
            assert_eq!(
                blake3_hash_bytes(json_a.as_bytes()),
                blake3_hash_bytes(json_b.as_bytes()),
                "analyze_hcl JSON must be 100% BLAKE3 deterministic"
            );
        }
    }

    #[test]
    fn multi_position_contract_calls_avoid_cartesian_edge_explosion() {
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

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive parity test across eager vs lazy catalog, all desired-state examples, every-line cursors, and contract hover/completion"
    )]
    fn lazy_framed_catalog_matches_eager_json_catalog_across_all_examples_and_every_line_cursor() {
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

        // 1. Compare eager ContractRegistry::from_in_memory vs lazy HPMCAT1 LoadedCatalog!
        let eager_registry = ContractRegistry::from_in_memory(&manifest_json, &abis).unwrap();
        let (eager_index, eager_module_cache) =
            ProtocolCatalogIndex::build_with_module_cache(&modules, Some(&eager_registry));
        let eager_registry_digest = eager_module_cache
            .registry_digest()
            .unwrap_or_else(|| CompiledModuleCache::registry_fingerprint(&eager_registry));
        let eager_cat = LoadedCatalog {
            registry: eager_registry,
            modules: Arc::new(modules.clone()),
            index: eager_index,
            module_cache: Arc::new(eager_module_cache),
            registry_digest: eager_registry_digest,
        };

        let framed_payload = build_framed_catalog_payload(&manifest_json, &abis, &modules);
        let lazy_framed = LoadedCatalog::from_bundle_json(&framed_payload)
            .expect("HPMCAT1 framed catalog loads cleanly");
        assert_eq!(lazy_framed.init_summary(), eager_cat.init_summary());

        let json_payload = serde_json::to_string(&json!({
            "manifest_json": manifest_json,
            "abis": abis,
            "modules": modules,
        }))
        .unwrap();
        let lazy_json = LoadedCatalog::from_bundle_json(&json_payload)
            .expect("legacy JSON catalog loads cleanly");
        assert_eq!(lazy_json.init_summary(), eager_cat.init_summary());

        // 2. Verify 100% identical analyze/complete/hover/definition across all desired-state examples!
        let examples_dir = root.join("examples/desired-state");
        let mut example_paths: Vec<PathBuf> = fs::read_dir(&examples_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("hcl"))
            .collect();
        example_paths.sort();
        assert!(
            example_paths.len() >= 4,
            "expected all desired-state examples"
        );

        for example_path in &example_paths {
            let source = fs::read_to_string(example_path).unwrap();
            let file_name = example_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("example.hcl");
            let req = HclAnalyzeRequest {
                version: 1,
                path: Some(file_name.to_owned()),
                source: source.clone(),
                cursor_utf16: Some(source.len() / 2),
                input_bindings: BTreeMap::new(),
            };
            let eager_resp = analyze_hcl(Some(&eager_cat), &req);
            let lazy_resp = analyze_hcl(Some(&lazy_framed), &req);
            assert_eq!(
                lazy_resp, eager_resp,
                "lazy framed catalog analyze must match eager catalog on {file_name}"
            );
        }

        // 3. Verify cursor-at-every-line parity (analyze + hover + complete + definition) on starter HCL.
        let starter = build_starter_hcl_verbatim(&lazy_framed);
        let mapper = Utf16Mapper::new(&starter);
        let mut byte_offset = 0usize;
        for line in starter.split_inclusive('\n') {
            let mid_byte = byte_offset + line.len() / 2;
            let cursor_utf16 = mapper.byte_to_utf16(mid_byte);
            let req = HclAnalyzeRequest {
                version: 10,
                path: Some("strategy.hcl".to_owned()),
                source: starter.clone(),
                cursor_utf16: Some(cursor_utf16),
                input_bindings: BTreeMap::new(),
            };
            let eager_a = analyze_hcl(Some(&eager_cat), &req);
            let lazy_a = analyze_hcl(Some(&lazy_framed), &req);
            assert_eq!(lazy_a, eager_a, "analyze mismatch at cursor {cursor_utf16}");

            let cur_req = HclCursorRequest {
                source: starter.clone(),
                cursor_utf16,
                path: Some("strategy.hcl".to_owned()),
            };
            assert_eq!(
                hover_hcl(Some(&lazy_framed), &cur_req),
                hover_hcl(Some(&eager_cat), &cur_req),
                "hover mismatch at cursor {cursor_utf16}"
            );
            assert_eq!(
                complete_hcl(Some(&lazy_framed), &cur_req),
                complete_hcl(Some(&eager_cat), &cur_req),
                "complete mismatch at cursor {cursor_utf16}"
            );
            assert_eq!(
                definition_hcl(Some(&lazy_framed), &cur_req),
                definition_hcl(Some(&eager_cat), &cur_req),
                "definition mismatch at cursor {cursor_utf16}"
            );
            byte_offset += line.len();
        }

        // 4. Verify contract hover & method completion parity on a registry contract ID.
        let contract_hcl = "contract \"weth\" {\n  chain = \"base\"\n  registry_ref = \"weth_base\"\n}\naction \"x\" {\n  call = weth::dep\n}\n";
        let ref_cursor = contract_hcl.find("weth_base").unwrap() + 3;
        let method_cursor = contract_hcl.find("weth::dep").unwrap() + "weth::dep".len();
        let ref_req = HclCursorRequest {
            source: contract_hcl.to_owned(),
            cursor_utf16: ref_cursor,
            path: None,
        };
        let method_req = HclCursorRequest {
            source: contract_hcl.to_owned(),
            cursor_utf16: method_cursor,
            path: None,
        };
        let lazy_hover = hover_hcl(Some(&lazy_framed), &ref_req);
        let eager_hover = hover_hcl(Some(&eager_cat), &ref_req);
        assert_eq!(lazy_hover, eager_hover);
        assert!(
            lazy_hover
                .hover
                .as_ref()
                .is_some_and(|h| h.facts.iter().any(|f| f.value.contains("functions")))
        );
        assert_eq!(
            complete_hcl(Some(&lazy_framed), &method_req),
            complete_hcl(Some(&eager_cat), &method_req)
        );

        // 5. Verify malformed HPMCAT1 frames fail closed cleanly.
        assert!(LoadedCatalog::from_bundle_json("HPMCAT1\nM 999999\nabc\n").is_err());
        assert!(LoadedCatalog::from_bundle_json("HPMCAT1\nX 1 1\nab\n").is_err());
        assert!(LoadedCatalog::from_bundle_json("HPMCAT1\n").is_err());

        // 6. All lazily held ABIs pass full cryptographic SHA-256 verification.
        lazy_framed
            .registry
            .verify_all_abis()
            .expect("all workspace ABIs pass SHA-256 verification");
    }
}

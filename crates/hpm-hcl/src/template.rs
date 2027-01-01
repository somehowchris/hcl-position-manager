//! Bounded `template` and content-addressed recursive `module` expansion (`SPEC-01 §2.2`, `HCL-002`).
//!
//! Enforces:
//! - Deterministic SHA-256 content pinning for `module` imports (`E2011`), including diamond re-imports
//! - Transitive/recursive `module` dependency graphs with diamond-dependency deduplication
//! - Exported module templates (`"<module_alias>.<template_name>"` & transitive paths)
//! - Cycle detection across `module` -> `module` and `template` -> `use` -> `template` graphs (`E2003`)
//! - Bounded nesting depth `MAX_TEMPLATE_DEPTH = 16` (`E2012`)
//! - Bounded total expanded nodes `MAX_EXPANDED_NODES = 65_536` (`E2012`)

use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::sync::Arc;

use alloy_primitives::B256;
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FileId, SourceFile, SourceSpan,
};
use hpm_execution_ir::IrType;
use sha2::{Digest, Sha256};

use crate::ast::{AstArena, BlockId, BlockKind, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind};
use crate::compiler::ModuleResolutionPolicy;
use crate::eval::{
    ConstMapIndexCache, ConstValue, EvalEnv, EvalPayload, EvalScope, MAX_EXPANDED_NODES,
    MAX_TEMPLATE_DEPTH, TypedValue, eval_expr_in_scope,
};
use crate::module_cache::CompiledModuleCache;
use crate::parser::parse_source;
use crate::schema::{parse_b256_literal, require_single_label};

/// Either a freshly parsed owned [`AstArena`] (always index `0` for the root file, or uncached
/// module overrides) or a zero-copy `Arc`-shared cached immutable module [`AstArena`].
#[derive(Debug)]
pub(crate) enum ModuleArena {
    Owned(Box<AstArena>),
    Shared(Arc<AstArena>),
}

impl core::ops::Deref for ModuleArena {
    type Target = AstArena;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(arena) => arena,
            Self::Shared(arena) => arena,
        }
    }
}

impl ModuleArena {
    pub(crate) fn into_owned_or_default(self) -> AstArena {
        match self {
            Self::Owned(arena) => *arena,
            Self::Shared(_) => AstArena::new(),
        }
    }
}

/// Single block scheduled for compilation, either directly from the root document or expanded
/// from a parameterized `template` / `module`.
#[derive(Clone, Debug)]
pub(crate) struct ScheduledBlock {
    /// Index into `ExpansionResult::arenas` (`0` = root document arena).
    pub arena_idx: usize,
    /// Block handle inside `arenas[arena_idx]`.
    pub block_id: BlockId,
    /// Optional instance prefix applied to nested labels during template/module expansion.
    pub instance_prefix: Option<Arc<str>>,
    /// Canonical namespace of the owning `module` when this block was declared inside a module
    /// (enables module-local `contract`/`asset`/`local` resolution inside exported templates).
    pub module_namespace: Option<Arc<str>>,
    /// Shared parameter bindings active for this expanded block (`param.<name>` / `var.<name>`).
    pub param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
}

/// Output of Pass 3 template & module expansion.
#[derive(Debug)]
pub(crate) struct ExpansionResult {
    /// Backing arenas (`[0]` is always the root parsed AST; `1..` are parsed `module` arenas).
    pub arenas: Vec<ModuleArena>,
    /// Flattened, bounded list of concrete blocks to compile.
    pub blocks: Vec<ScheduledBlock>,
    /// SHA-256 content digests recorded for every resolved `module` (written to `ProgramIr::template_digests`).
    pub module_digests: BTreeMap<String, B256>,
}

/// Template registration entry scoped to an arena.
#[derive(Clone, Debug)]
struct TemplateEntry {
    arena_idx: usize,
    block_id: BlockId,
    raw_name: Arc<str>,
    span: SourceSpan,
    module_namespace: Option<Arc<str>>,
}

/// Keep one edge per successful import. A diamond can have exponentially many
/// qualified template names even when only a handful of modules are loaded.
#[derive(Default)]
struct TemplateScope {
    local: BTreeMap<String, TemplateEntry>,
    imports: BTreeMap<String, Vec<TemplateImport>>,
}

struct TemplateImport {
    /// Alias text after the first dot, including the final separator, or empty.
    suffix: String,
    child: usize,
}

/// Cached unique loaded module for diamond-dependency deduplication (`R2-M8`).
#[derive(Clone, Debug)]
struct LoadedModule {
    arena_idx: usize,
    sha256: B256,
    param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
    max_subtree_depth: usize,
}

/// Resolved identity of an active template instantiation on the expansion call stack (`E2003`).
#[derive(Clone, Debug)]
struct ResolvedTemplateFrame {
    arena_idx: usize,
    block_id: BlockId,
    canonical_label: String,
}

/// Pending top-level `use` block discovered inside an imported module.
#[derive(Clone, Debug)]
struct PendingModuleUse {
    arena_idx: usize,
    block_id: BlockId,
    module_namespace: Arc<str>,
    param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
}

/// Intermediate state between Phase A (recursive `module` loading) and Phase B (`use` expansion),
/// allowing the compiler to index module-exported `asset` blocks before evaluating `use` params.
pub(crate) struct ModuleLoadState {
    pub arenas: Vec<ModuleArena>,
    pub arena_identities: Vec<String>,
    pub module_singleton_blocks: Vec<ScheduledBlock>,
    pub module_digests: BTreeMap<String, B256>,
    arena_templates: Vec<TemplateScope>,
    pending_module_uses: Vec<PendingModuleUse>,
    expanded_nodes: usize,
}

/// Parses an HCL document and returns every static `module "<name>" { source = "..." }` import
/// path declared at top level, enabling strict AST-vs-manifest dependency graph verification.
///
/// # Errors
///
/// Returns an error string if the source fails UTF-8 / size validation or parsing, or if any
/// `module` block omits a static string literal `source`.
pub fn extract_module_import_sources(path: &str, text: &str) -> Result<Vec<String>, String> {
    let source = SourceFile::new(FileId(0), path, text)
        .map_err(|err| format!("invalid HCL source: {err}"))?;
    let parsed = parse_source(&source);
    if parsed.diagnostics.has_errors() {
        return Err(format!(
            "HCL parse failed while inspecting module imports in `{path}`"
        ));
    }
    let mut imports = Vec::new();
    for &bid in &parsed.arena.top_blocks {
        let Some(block) = parsed.arena.get_block(bid) else {
            continue;
        };
        if block.kind != BlockKind::Module {
            continue;
        }
        let Some(src_attr) = parsed.arena.find_attr(block, "source") else {
            return Err(format!(
                "module block in `{path}` is missing required `source` attribute"
            ));
        };
        let Some(expr) = parsed.arena.get_expr(src_attr.value) else {
            return Err(format!("invalid `module.source` expression in `{path}`"));
        };
        let ExprKind::String(sym) = expr.kind else {
            return Err(format!(
                "module `source` in `{path}` must be a static string literal"
            ));
        };
        let Some(src_str) = parsed.arena.resolve(sym) else {
            return Err(format!("unresolved string symbol in `{path}`"));
        };
        imports.push(String::from(src_str));
    }
    Ok(imports)
}

/// Phase A of Pass 3: registers root templates and recursively resolves all `module` imports
/// (with SHA-256 pinning, cycle detection, depth limits, exported template registration, and
/// diamond-dependency deduplication).
#[expect(
    clippy::too_many_arguments,
    reason = "internal Phase-A module loader wiring root AST, virtual modules, optional cache, and env"
)]
pub(crate) fn load_modules_pass(
    root_arena: AstArena,
    modules_map: &BTreeMap<String, String>,
    shared_modules_map: Option<&BTreeMap<String, String>>,
    module_cache: Option<&CompiledModuleCache>,
    contracts_dir: Option<&Path>,
    module_resolution: ModuleResolutionPolicy,
    base_env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> ModuleLoadState {
    let mut state = LoaderState {
        arenas: vec![ModuleArena::Owned(Box::new(root_arena))],
        arena_identities: vec![String::from("<root>")],
        module_singleton_blocks: Vec::new(),
        module_digests: BTreeMap::new(),
        arena_templates: vec![TemplateScope::default()],
        loaded_modules: BTreeMap::new(),
        pending_module_uses: Vec::new(),
        expanded_nodes: 0,
        next_module_file_id: 1,
        rejected_virtual_digests: BTreeMap::new(),
        modules_map,
        shared_modules_map,
        module_cache,
        contracts_dir,
        module_resolution,
    };

    state.register_local_templates(0, None, diagnostics);

    let root_top_len = state.arenas.first().map_or(0, |a| a.top_blocks.len());
    let root_scope = EvalScope::from_env(base_env);
    let mut module_stack: Vec<String> = Vec::new();

    for idx in 0..root_top_len {
        let Some((bid, kind)) = state.arenas.first().and_then(|a| {
            let bid = *a.top_blocks.get(idx)?;
            let kind = a.get_block(bid)?.kind;
            Some((bid, kind))
        }) else {
            continue;
        };
        if kind == BlockKind::Module {
            let _ = state.expand_module_block(0, bid, root_scope, &mut module_stack, diagnostics);
        }
    }

    ModuleLoadState {
        arenas: state.arenas,
        arena_identities: state.arena_identities,
        module_singleton_blocks: state.module_singleton_blocks,
        module_digests: state.module_digests,
        arena_templates: state.arena_templates,
        pending_module_uses: state.pending_module_uses,
        expanded_nodes: state.expanded_nodes,
    }
}

/// Phase B of Pass 3: expands all module-level and root-level `use` template invocations using the
/// fully populated asset environment (including assets imported from modules) and flattens blocks.
pub(crate) fn expand_uses_pass(
    loaded: ModuleLoadState,
    base_env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> ExpansionResult {
    let mut state = UseExpanderState {
        arenas: loaded.arenas,
        arena_identities: loaded.arena_identities,
        blocks: loaded.module_singleton_blocks,
        arena_templates: loaded.arena_templates,
        expanded_nodes: loaded.expanded_nodes,
    };

    let root_scope = EvalScope::from_env(base_env);
    let mut call_stack: Vec<ResolvedTemplateFrame> = Vec::new();

    for pending in loaded.pending_module_uses {
        let indexes = ConstMapIndexCache::new();
        let mod_scope = pending
            .param_bindings
            .as_deref()
            .map_or(root_scope, |b| root_scope.with_map(b, &indexes));
        state.expand_use_block(
            pending.arena_idx,
            pending.block_id,
            Some(&pending.module_namespace),
            Some(&pending.module_namespace),
            mod_scope,
            &mut call_stack,
            diagnostics,
        );
    }

    let root_top_len = state.arenas.first().map_or(0, |a| a.top_blocks.len());
    for idx in 0..root_top_len {
        let Some((bid, kind)) = state.arenas.first().and_then(|a| {
            let bid = *a.top_blocks.get(idx)?;
            let kind = a.get_block(bid)?.kind;
            Some((bid, kind))
        }) else {
            continue;
        };
        match kind {
            BlockKind::Template | BlockKind::Module => {
                // Already handled in Phase A.
            }
            BlockKind::Use => {
                state.expand_use_block(
                    0,
                    bid,
                    None,
                    None,
                    root_scope,
                    &mut call_stack,
                    diagnostics,
                );
            }
            _ => {
                state.blocks.push(ScheduledBlock {
                    arena_idx: 0,
                    block_id: bid,
                    instance_prefix: None,
                    module_namespace: None,
                    param_bindings: None,
                });
            }
        }
    }

    ExpansionResult {
        arenas: state.arenas,
        blocks: state.blocks,
        module_digests: loaded.module_digests,
    }
}

struct LoaderState<'a> {
    arenas: Vec<ModuleArena>,
    arena_identities: Vec<String>,
    module_singleton_blocks: Vec<ScheduledBlock>,
    module_digests: BTreeMap<String, B256>,
    arena_templates: Vec<TemplateScope>,
    loaded_modules: BTreeMap<String, LoadedModule>,
    pending_module_uses: Vec<PendingModuleUse>,
    expanded_nodes: usize,
    next_module_file_id: u32,
    // Both virtual maps and their lookup precedence are fixed for this load pass.
    // A rejected pin must never register a module or affect its eventual bindings.
    rejected_virtual_digests: BTreeMap<&'a str, B256>,
    modules_map: &'a BTreeMap<String, String>,
    shared_modules_map: Option<&'a BTreeMap<String, String>>,
    module_cache: Option<&'a CompiledModuleCache>,
    contracts_dir: Option<&'a Path>,
    module_resolution: ModuleResolutionPolicy,
}

struct UseExpanderState {
    arenas: Vec<ModuleArena>,
    arena_identities: Vec<String>,
    blocks: Vec<ScheduledBlock>,
    arena_templates: Vec<TemplateScope>,
    expanded_nodes: usize,
}

struct PreparedUseInvocation {
    inst_name: String,
    tpl_name: String,
    tpl_span: SourceSpan,
    use_span: SourceSpan,
    param_bindings: BTreeMap<String, TypedValue>,
}

struct ModuleHeader {
    mod_name: String,
    src_key: String,
    src_span: SourceSpan,
    pinned_sha: B256,
    sha_span: SourceSpan,
    block_span: SourceSpan,
    param_bindings: BTreeMap<String, TypedValue>,
}

impl LoaderState<'_> {
    fn register_local_templates(
        &mut self,
        arena_idx: usize,
        module_ns: Option<&Arc<str>>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let top_len = self.arenas.get(arena_idx).map_or(0, |a| a.top_blocks.len());
        for idx in 0..top_len {
            let extracted = self.arenas.get(arena_idx).and_then(|arena| {
                let bid = *arena.top_blocks.get(idx)?;
                let block = arena.get_block(bid)?;
                if block.kind != BlockKind::Template {
                    return None;
                }
                let (name, span) = require_single_label(arena, block, "template", diagnostics)?;
                Some((String::from(name), bid, span))
            });
            let Some((name, bid, span)) = extracted else {
                continue;
            };
            let prev_span = self
                .arena_templates
                .get(arena_idx)
                .and_then(|scope| scope.local.get(name.as_str()))
                .map(|prev| prev.span);
            if let Some(prev_span) = prev_span {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E2001,
                        format!("duplicate template declaration `{name}`"),
                    )
                    .with_span(span)
                    .with_label(DiagnosticLabel {
                        span,
                        message: String::from("redeclared here"),
                        is_primary: true,
                    })
                    .with_label(DiagnosticLabel {
                        span: prev_span,
                        message: String::from("first declared here"),
                        is_primary: false,
                    }),
                );
            } else if let Some(scope) = self.arena_templates.get_mut(arena_idx) {
                let raw_name: Arc<str> = Arc::from(name.as_str());
                scope.local.insert(
                    name,
                    TemplateEntry {
                        arena_idx,
                        block_id: bid,
                        raw_name,
                        span,
                        module_namespace: module_ns.map(Arc::clone),
                    },
                );
            }
        }
    }

    fn export_child_templates_to_parent(
        &mut self,
        parent_arena_idx: usize,
        child_arena_idx: usize,
        mod_alias: &str,
    ) {
        let Some(scope) = self.arena_templates.get_mut(parent_arena_idx) else {
            return;
        };
        // A quoted alias can itself contain dots. Keep matching prefixes in
        // declaration order to preserve first-export-wins for colliding names.
        let (head, suffix) = mod_alias.split_once('.').map_or_else(
            || (mod_alias, String::new()),
            |(head, rest)| (head, format!("{rest}.")),
        );
        scope
            .imports
            .entry(String::from(head))
            .or_default()
            .push(TemplateImport {
                suffix,
                child: child_arena_idx,
            });
    }

    fn bump_expanded_nodes(
        &mut self,
        span: SourceSpan,
        kind: &str,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        self.expanded_nodes = self.expanded_nodes.saturating_add(1);
        if self.expanded_nodes > MAX_EXPANDED_NODES {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2012,
                    format!("{kind} expansion node count exceeded maximum ({MAX_EXPANDED_NODES})"),
                )
                .with_span(span),
            );
            return false;
        }
        true
    }

    fn resolve_module_arena(
        &mut self,
        hdr: &ModuleHeader,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(B256, ModuleArena)> {
        if !self.modules_map.contains_key(&hdr.src_key)
            && !self
                .shared_modules_map
                .is_some_and(|shared| shared.contains_key(&hdr.src_key))
            && let Some(cached) = self.module_cache.and_then(|c| c.get_parsed(&hdr.src_key))
        {
            if cached.sha256 != hdr.pinned_sha {
                emit_sha_mismatch(hdr, cached.sha256, diagnostics);
                return None;
            }
            return Some((
                cached.sha256,
                ModuleArena::Shared(Arc::clone(&cached.arena)),
            ));
        }

        let (module_text, actual_sha) = self.load_pinned_module(hdr, diagnostics)?;

        let file_id = FileId(self.next_module_file_id);
        self.next_module_file_id = self.next_module_file_id.saturating_add(1);
        let Ok(mod_source) = SourceFile::new(file_id, hdr.src_key.as_str(), module_text) else {
            return None;
        };
        let parsed = parse_source(&mod_source);
        for d in parsed.diagnostics.diagnostics {
            diagnostics.push(d);
        }
        Some((actual_sha, ModuleArena::Owned(Box::new(parsed.arena))))
    }

    fn expand_module_block(
        &mut self,
        parent_arena_idx: usize,
        mod_block_id: BlockId,
        scope: EvalScope<'_>,
        module_stack: &mut Vec<String>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> usize {
        let Some(hdr) = self.read_module_header(parent_arena_idx, mod_block_id, scope, diagnostics)
        else {
            return 0;
        };

        if !check_module_cycle_and_depth(&hdr.src_key, hdr.src_span, module_stack, diagnostics) {
            return 0;
        }

        if let Some(depth) =
            self.try_reuse_cached_module(parent_arena_idx, &hdr, module_stack, diagnostics)
        {
            return depth;
        }

        let Some((actual_sha, module_arena)) = self.resolve_module_arena(&hdr, diagnostics) else {
            return 0;
        };

        let new_arena_idx = self.arenas.len();
        let top_len = module_arena.top_blocks.len();
        self.arenas.push(module_arena);
        self.arena_templates.push(TemplateScope::default());
        self.arena_identities
            .push(String::from(hdr.src_key.as_str()));

        let canonical_ns = canonical_module_namespace(&hdr.src_key);
        let shared_bindings = if hdr.param_bindings.is_empty() {
            None
        } else {
            Some(Arc::new(hdr.param_bindings))
        };
        let indexes = ConstMapIndexCache::new();
        let child_scope = shared_bindings
            .as_deref()
            .map_or(scope, |bindings| scope.with_map(bindings, &indexes));

        // Commit digest under canonical module source identity (NEVER unqualified local alias)
        // so diamond imports under arbitrary aliases remain 100% order- and alias-independent.
        self.module_digests
            .insert(String::from(hdr.src_key.as_str()), actual_sha);
        self.loaded_modules.insert(
            String::from(hdr.src_key.as_str()),
            LoadedModule {
                arena_idx: new_arena_idx,
                sha256: actual_sha,
                param_bindings: shared_bindings.as_ref().map(Arc::clone),
                max_subtree_depth: 0,
            },
        );

        self.register_local_templates(new_arena_idx, Some(&canonical_ns), diagnostics);

        // Recursively expand transitive `module` dependencies BEFORE scheduling this module's own
        // declarations so contracts/protocols appear in dependency-first topological order.
        module_stack.push(hdr.src_key);
        let mut max_child_depth = 0usize;
        for idx in 0..top_len {
            let Some((bid, kind)) = self.arenas.get(new_arena_idx).and_then(|a| {
                let bid = *a.top_blocks.get(idx)?;
                let kind = a.get_block(bid)?.kind;
                Some((bid, kind))
            }) else {
                continue;
            };
            if kind == BlockKind::Module {
                let child_subtree = self.expand_module_block(
                    new_arena_idx,
                    bid,
                    child_scope,
                    module_stack,
                    diagnostics,
                );
                let edge_depth = child_subtree.saturating_add(1);
                if edge_depth > max_child_depth {
                    max_child_depth = edge_depth;
                }
            }
        }
        if let Some(src_key_saved) = module_stack.pop()
            && let Some(entry) = self.loaded_modules.get_mut(&src_key_saved)
        {
            entry.max_subtree_depth = max_child_depth;
        }

        // Export direct + transitive templates from `new_arena_idx` to `parent_arena_idx`.
        self.export_child_templates_to_parent(parent_arena_idx, new_arena_idx, &hdr.mod_name);

        self.schedule_module_blocks(
            new_arena_idx,
            top_len,
            hdr.block_span,
            &canonical_ns,
            shared_bindings.as_ref(),
            diagnostics,
        );
        max_child_depth
    }

    /// Diamond-dependency fast path: verifies SHA-256 pin, rejects conflicting bindings, enforces
    /// cached subtree depth limit (`E2012`), records digest under canonical `src_key`, and
    /// exports templates without re-scheduling singleton blocks.
    fn try_reuse_cached_module(
        &mut self,
        parent_arena_idx: usize,
        hdr: &ModuleHeader,
        module_stack: &[String],
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<usize> {
        let existing = self.loaded_modules.get(&hdr.src_key)?;
        let cached_arena_idx = existing.arena_idx;
        let cached_sha = existing.sha256;
        let cached_subtree_depth = existing.max_subtree_depth;
        if cached_sha != hdr.pinned_sha {
            emit_sha_mismatch(hdr, cached_sha, diagnostics);
            return Some(cached_subtree_depth);
        }
        if !param_bindings_equal(existing.param_bindings.as_deref(), &hdr.param_bindings) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2011,
                    format!(
                        "conflicting parameter bindings on diamond re-import of module `{}` (alias \"{}\")",
                        hdr.src_key, hdr.mod_name
                    ),
                )
                .with_span(hdr.block_span)
                .with_help(
                    "diamond imports of the same canonical module source must pass identical parameter bindings",
                ),
            );
            return Some(cached_subtree_depth);
        }
        let effective_depth = module_stack
            .len()
            .saturating_add(1)
            .saturating_add(cached_subtree_depth);
        if effective_depth > MAX_TEMPLATE_DEPTH {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2012,
                    format!(
                        "module dependency depth exceeded maximum ({MAX_TEMPLATE_DEPTH}) via cached subtree `{}` (effective depth {effective_depth})",
                        hdr.src_key
                    ),
                )
                .with_span(hdr.src_span),
            );
            return Some(cached_subtree_depth);
        }
        self.module_digests
            .entry(String::from(hdr.src_key.as_str()))
            .or_insert(cached_sha);
        self.export_child_templates_to_parent(parent_arena_idx, cached_arena_idx, &hdr.mod_name);
        Some(cached_subtree_depth)
    }

    fn schedule_module_blocks(
        &mut self,
        arena_idx: usize,
        top_len: usize,
        block_span: SourceSpan,
        canonical_ns: &Arc<str>,
        shared_bindings: Option<&Arc<BTreeMap<String, TypedValue>>>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        for idx in 0..top_len {
            if !self.bump_expanded_nodes(block_span, "module", diagnostics) {
                break;
            }
            let Some((bid, kind)) = self.arenas.get(arena_idx).and_then(|a| {
                let bid = *a.top_blocks.get(idx)?;
                let kind = a.get_block(bid)?.kind;
                Some((bid, kind))
            }) else {
                break;
            };
            match kind {
                BlockKind::Template | BlockKind::Module => {}
                BlockKind::Use => {
                    self.pending_module_uses.push(PendingModuleUse {
                        arena_idx,
                        block_id: bid,
                        module_namespace: Arc::clone(canonical_ns),
                        param_bindings: shared_bindings.map(Arc::clone),
                    });
                }
                _ => {
                    self.module_singleton_blocks.push(ScheduledBlock {
                        arena_idx,
                        block_id: bid,
                        instance_prefix: Some(Arc::clone(canonical_ns)),
                        module_namespace: Some(Arc::clone(canonical_ns)),
                        param_bindings: shared_bindings.map(Arc::clone),
                    });
                }
            }
        }
    }

    fn load_pinned_module(
        &mut self,
        hdr: &ModuleHeader,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<(String, B256)> {
        if let Some((path, text)) = self.modules_map.get_key_value(&hdr.src_key).or_else(|| {
            self.shared_modules_map
                .and_then(|shared| shared.get_key_value(&hdr.src_key))
        }) {
            let actual_sha = self
                .rejected_virtual_digests
                .get(path.as_str())
                .copied()
                .unwrap_or_else(|| B256::from_slice(&Sha256::digest(text.as_bytes())));
            if actual_sha != hdr.pinned_sha {
                self.rejected_virtual_digests
                    .insert(path.as_str(), actual_sha);
                emit_sha_mismatch(hdr, actual_sha, diagnostics);
                return None;
            }
            return Some((String::from(text.as_str()), actual_sha));
        }
        if self.module_resolution == ModuleResolutionPolicy::RegistryOnly {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!(
                        "unregistered module source `{}` rejected under RegistryOnly policy",
                        hdr.src_key
                    ),
                )
                .with_span(hdr.src_span)
                .with_help(
                    "register the module in ProtocolModuleRegistry / CompileOptions.modules; filesystem fallback is disabled",
                ),
            );
            return None;
        }
        // Files can change between reads, so always verify the bytes just read.
        let text =
            read_safe_module_file(&hdr.src_key, hdr.src_span, self.contracts_dir, diagnostics)?;
        let actual_sha = B256::from_slice(&Sha256::digest(text.as_bytes()));
        if actual_sha != hdr.pinned_sha {
            emit_sha_mismatch(hdr, actual_sha, diagnostics);
            return None;
        }
        Some((text, actual_sha))
    }

    fn read_module_header(
        &self,
        arena_idx: usize,
        mod_block_id: BlockId,
        scope: EvalScope<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<ModuleHeader> {
        let arena = self.arenas.get(arena_idx)?;
        let &mod_block = arena.get_block(mod_block_id)?;
        let (mod_name, _) = require_single_label(arena, &mod_block, "module", diagnostics)?;

        let source_str = if let Some(a) = arena.find_attr(&mod_block, "source") {
            eval_expr_in_scope(arena, a.value, scope, diagnostics).and_then(|v| {
                let v_span = v.span;
                if let EvalPayload::Const(ConstValue::String(s)) = v.payload {
                    Some((s, v_span))
                } else {
                    diagnostics.push(
                        Diagnostic::new(DiagCode::E3004, "`module.source` must be a string")
                            .with_span(v_span),
                    );
                    None
                }
            })
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    format!("module \"{mod_name}\" requires `source` attribute"),
                )
                .with_span(mod_block.ident_span),
            );
            None
        };

        let expected_sha = if let Some(a) = arena.find_attr(&mod_block, "sha256") {
            eval_expr_in_scope(arena, a.value, scope, diagnostics).and_then(|v| {
                if let Some(ConstValue::String(s)) = v.as_const() {
                    parse_b256_literal(s, "sha256", v.span, diagnostics).map(|h| (h, v.span))
                } else {
                    diagnostics.push(
                        Diagnostic::new(DiagCode::E3004, "`module.sha256` must be a hex string")
                            .with_span(v.span),
                    );
                    None
                }
            })
        } else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    format!("module \"{mod_name}\" requires pinned `sha256` digest"),
                )
                .with_span(mod_block.ident_span),
            );
            None
        };

        if let Some(ver_attr) = arena.find_attr(&mod_block, "version")
            && let Some(v) = eval_expr_in_scope(arena, ver_attr.value, scope, diagnostics)
            && !matches!(v.as_const(), Some(ConstValue::String(_)))
        {
            diagnostics.push(
                Diagnostic::new(DiagCode::E3004, "`module.version` must be a string")
                    .with_span(v.span),
            );
        }

        let (src_key, src_span) = source_str?;
        if let Err(msg) = validate_canonical_relative_path(&src_key) {
            diagnostics.push(
                Diagnostic::new(DiagCode::E8001, format!("module \"{mod_name}\": {msg}"))
                    .with_span(src_span),
            );
            return None;
        }
        let (pinned_sha, sha_span) = expected_sha?;
        let param_bindings = collect_param_bindings(
            arena,
            &mod_block,
            &["source", "version", "sha256"],
            scope,
            diagnostics,
        );
        Some(ModuleHeader {
            mod_name: String::from(mod_name),
            src_key,
            src_span,
            pinned_sha,
            sha_span,
            block_span: mod_block.span,
            param_bindings,
        })
    }
}

impl UseExpanderState {
    fn lookup_template(&self, arena_idx: usize, name: &str) -> Option<&TemplateEntry> {
        let mut visited = std::collections::BTreeSet::new();
        self.lookup_qualified(arena_idx, name, &mut visited)
            .or_else(|| {
                (arena_idx != 0)
                    .then(|| self.lookup_qualified(0, name, &mut visited))
                    .flatten()
            })
    }

    fn lookup_qualified(
        &self,
        arena_idx: usize,
        name: &str,
        visited: &mut std::collections::BTreeSet<(usize, usize)>,
    ) -> Option<&TemplateEntry> {
        let scope = self.arena_templates.get(arena_idx)?;
        if let Some(entry) = scope.local.get(name) {
            return Some(entry);
        }
        let (head, tail) = name.split_once('.')?;
        let imports = scope.imports.get(head)?;
        // Every recursive call examines a suffix of the same name. At ambiguous
        // prefixes visit each (arena, suffix) once, even on repeated misses.
        if imports.len() > 1 && !visited.insert((arena_idx, name.len())) {
            return None;
        }
        imports.iter().find_map(|import| {
            let rest = tail.strip_prefix(import.suffix.as_str())?;
            self.lookup_qualified(import.child, rest, visited)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "recursive template expansion tracks caller arena, use block, instance prefix, module namespace, scope, call stack, and diagnostics"
    )]
    fn expand_use_block(
        &mut self,
        arena_idx: usize,
        use_block_id: BlockId,
        parent_prefix: Option<&str>,
        caller_module_ns: Option<&Arc<str>>,
        scope: EvalScope<'_>,
        call_stack: &mut Vec<ResolvedTemplateFrame>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(inv) = self.prepare_use_invocation(arena_idx, use_block_id, scope, diagnostics)
        else {
            return;
        };
        let Some(entry) = self.lookup_template(arena_idx, inv.tpl_name.as_str()) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2002,
                    format!("unknown template `{}`", inv.tpl_name),
                )
                .with_span(inv.tpl_span),
            );
            return;
        };
        let tpl_arena_idx = entry.arena_idx;
        let tpl_block_id = entry.block_id;
        let owner_id = self
            .arena_identities
            .get(tpl_arena_idx)
            .map_or("<root>", String::as_str);
        let canonical_label = format!("{owner_id}::{}", entry.raw_name);
        if !check_template_cycle_and_depth(
            tpl_arena_idx,
            tpl_block_id,
            &canonical_label,
            inv.tpl_span,
            call_stack,
            diagnostics,
        ) {
            return;
        }
        let tpl_module_ns = entry
            .module_namespace
            .as_ref()
            .or(caller_module_ns)
            .map(Arc::clone);
        let full_prefix: Arc<str> = parent_prefix.map_or_else(
            || Arc::from(inv.inst_name.as_str()),
            |p| Arc::from(format!("{p}_{}", inv.inst_name)),
        );
        let child_len = self
            .arenas
            .get(tpl_arena_idx)
            .and_then(|a| {
                a.get_block(tpl_block_id)
                    .map(|b| a.child_blocks(b.blocks).len())
            })
            .unwrap_or(0);
        let shared_bindings =
            (!inv.param_bindings.is_empty()).then(|| Arc::new(inv.param_bindings));
        let indexes = ConstMapIndexCache::new();
        let child_scope = shared_bindings
            .as_deref()
            .map_or(scope, |bindings| scope.with_map(bindings, &indexes));

        call_stack.push(ResolvedTemplateFrame {
            arena_idx: tpl_arena_idx,
            block_id: tpl_block_id,
            canonical_label,
        });
        for child_idx in 0..child_len {
            if !self.bump_expanded_nodes(inv.use_span, "template", diagnostics) {
                break;
            }
            let Some((child_id, child_kind)) = self.arenas.get(tpl_arena_idx).and_then(|a| {
                let tpl_block = a.get_block(tpl_block_id)?;
                let child_id = *a.child_blocks(tpl_block.blocks).get(child_idx)?;
                let child_kind = a.get_block(child_id)?.kind;
                Some((child_id, child_kind))
            }) else {
                continue;
            };
            if child_kind == BlockKind::Use {
                self.expand_use_block(
                    tpl_arena_idx,
                    child_id,
                    Some(&full_prefix),
                    tpl_module_ns.as_ref(),
                    child_scope,
                    call_stack,
                    diagnostics,
                );
            } else if child_kind != BlockKind::Params {
                self.blocks.push(ScheduledBlock {
                    arena_idx: tpl_arena_idx,
                    block_id: child_id,
                    instance_prefix: Some(Arc::clone(&full_prefix)),
                    module_namespace: tpl_module_ns.as_ref().map(Arc::clone),
                    param_bindings: shared_bindings.as_ref().map(Arc::clone),
                });
            }
        }
        call_stack.pop();
    }

    fn prepare_use_invocation(
        &self,
        arena_idx: usize,
        use_block_id: BlockId,
        scope: EvalScope<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> Option<PreparedUseInvocation> {
        let arena = self.arenas.get(arena_idx)?;
        let &use_block = arena.get_block(use_block_id)?;
        let (inst_name, _) = require_single_label(arena, &use_block, "use", diagnostics)?;
        let Some(tpl_attr) = arena.find_attr(&use_block, "template") else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    format!("`use \"{inst_name}\"` requires `template = \"<name>\"`"),
                )
                .with_span(use_block.ident_span),
            );
            return None;
        };
        let tpl_val = eval_expr_in_scope(arena, tpl_attr.value, scope, diagnostics)?;
        let tpl_span = tpl_val.span;
        let EvalPayload::Const(ConstValue::String(tpl_name)) = tpl_val.payload else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "`use.template` must evaluate to a template name string",
                )
                .with_span(tpl_span),
            );
            return None;
        };
        let param_bindings =
            collect_param_bindings(arena, &use_block, &["template"], scope, diagnostics);
        Some(PreparedUseInvocation {
            inst_name: String::from(inst_name),
            tpl_name,
            tpl_span,
            use_span: use_block.span,
            param_bindings,
        })
    }

    fn bump_expanded_nodes(
        &mut self,
        span: SourceSpan,
        kind: &str,
        diagnostics: &mut DiagnosticEnvelope,
    ) -> bool {
        self.expanded_nodes = self.expanded_nodes.saturating_add(1);
        if self.expanded_nodes > MAX_EXPANDED_NODES {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2012,
                    format!("{kind} expansion node count exceeded maximum ({MAX_EXPANDED_NODES})"),
                )
                .with_span(span),
            );
            return false;
        }
        true
    }
}

#[test]
fn rejected_virtual_pins_do_not_commit_bindings_or_suppress_later_imports() -> Result<(), String> {
    let path = "desks.hcl";
    let body = "deposit \"desk\" {}\n";
    let actual = B256::from_slice(&Sha256::digest(body.as_bytes()));
    let stale = B256::from_slice(&Sha256::digest(b"# older module"));
    let import = |alias: &str, pin: B256, value: u8| {
        format!(
            "module \"{alias}\" {{\n source = \"{path}\"\n sha256 = \"{pin}\"\n amount = {value}\n}}\n"
        )
    };
    let modules = BTreeMap::from([(String::from(path), String::from(body))]);
    let shadowed = BTreeMap::from([(String::from(path), String::from("# older module"))]);
    let empty = BTreeMap::new();
    for (local, shared) in [(&modules, &shadowed), (&empty, &modules)] {
        let root = [
            import("first", stale, 1),
            import("second", B256::ZERO, 2),
            import("current", actual, 3),
            import("alias", actual, 3),
            import("last", stale, 4),
        ]
        .concat();
        let source = SourceFile::new(FileId(0), "root.hcl", root).map_err(|e| e.to_string())?;
        let parsed = parse_source(&source);
        let mut diagnostics = parsed.diagnostics;
        let loaded = load_modules_pass(
            parsed.arena,
            local,
            Some(shared),
            None,
            None,
            ModuleResolutionPolicy::RegistryOnly,
            &EvalEnv::default(),
            &mut diagnostics,
        );
        if loaded.module_digests.get(path) != Some(&actual)
            || loaded.module_singleton_blocks.len() != 1
            || diagnostics.diagnostics.len() != 3
        {
            return Err(format!(
                "expected one admitted module and three errors: {diagnostics:?}"
            ));
        }
        for (diag, alias) in diagnostics
            .diagnostics
            .iter()
            .zip(["first", "second", "last"])
        {
            if diag.code != DiagCode::E2011
                || !diag.message.contains(alias)
                || !diag.message.ends_with(&format!("actual {actual}"))
            {
                return Err(format!("unexpected mismatch for {alias}: {diag:?}"));
            }
        }
    }
    Ok(())
}

fn emit_sha_mismatch(hdr: &ModuleHeader, actual_sha: B256, diagnostics: &mut DiagnosticEnvelope) {
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2011,
            format!(
                "module \"{}\" SHA-256 mismatch: expected {}, actual {actual_sha}",
                hdr.mod_name, hdr.pinned_sha
            ),
        )
        .with_span(hdr.sha_span)
        .with_label(DiagnosticLabel {
            span: hdr.sha_span,
            message: format!("actual content SHA-256 is {actual_sha}"),
            is_primary: true,
        })
        .with_help("verify the module file contents and update `sha256` only after audit"),
    );
}

fn check_module_cycle_and_depth(
    src_key: &str,
    src_span: SourceSpan,
    module_stack: &[String],
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if let Some(cycle_start) = module_stack.iter().position(|n| n == src_key) {
        let mut path: Vec<&str> = module_stack
            .get(cycle_start..)
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        path.push(src_key);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2003,
                format!("cyclic module dependency detected: {}", path.join(" -> ")),
            )
            .with_span(src_span)
            .with_label(DiagnosticLabel {
                span: src_span,
                message: format!("module `{src_key}` transitively depends on itself"),
                is_primary: true,
            }),
        );
        return false;
    }
    if module_stack.len() >= MAX_TEMPLATE_DEPTH {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2012,
                format!(
                    "module dependency depth exceeded maximum ({MAX_TEMPLATE_DEPTH}) at `{src_key}`"
                ),
            )
            .with_span(src_span),
        );
        return false;
    }
    true
}

fn check_template_cycle_and_depth(
    arena_idx: usize,
    block_id: BlockId,
    canonical_label: &str,
    tpl_span: SourceSpan,
    call_stack: &[ResolvedTemplateFrame],
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if let Some(cycle_start) = call_stack
        .iter()
        .position(|f| f.arena_idx == arena_idx && f.block_id == block_id)
    {
        let mut path: Vec<&str> = call_stack
            .get(cycle_start..)
            .unwrap_or(&[])
            .iter()
            .map(|f| f.canonical_label.as_str())
            .collect();
        path.push(canonical_label);
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2003,
                format!(
                    "cyclic template instantiation detected: {}",
                    path.join(" -> ")
                ),
            )
            .with_span(tpl_span)
            .with_label(DiagnosticLabel {
                span: tpl_span,
                message: format!("template `{canonical_label}` recursively instantiates itself"),
                is_primary: true,
            }),
        );
        return false;
    }
    if call_stack.len() >= MAX_TEMPLATE_DEPTH {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2012,
                format!(
                    "template expansion depth exceeded maximum ({MAX_TEMPLATE_DEPTH}) at `{canonical_label}`"
                ),
            )
            .with_span(tpl_span),
        );
        return false;
    }
    true
}

/// Derives an order-independent, alias-independent, injective canonical namespace strictly from
/// the module's canonical `source` path (`R2-M8`).
fn canonical_module_namespace(src_key: &str) -> Arc<str> {
    let mut slug = String::with_capacity(src_key.len().min(32));
    for ch in src_key.chars() {
        if slug.len() >= 28 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else {
            slug.push('_');
        }
    }
    let hash = blake3::hash(src_key.as_bytes());
    let short_hex = hex::encode(hash.as_bytes().get(..4).unwrap_or(&[]));
    Arc::from(format!("mod_{slug}_{short_hex}"))
}

/// Compares two module parameter binding maps strictly by semantic payload & type (ignoring
/// cosmetic call-site `SourceSpan` differences so valid diamond re-imports succeed while
/// conflicting values fail closed).
fn param_bindings_equal(
    lhs: Option<&BTreeMap<String, TypedValue>>,
    rhs: &BTreeMap<String, TypedValue>,
) -> bool {
    let Some(lhs) = lhs else {
        return rhs.is_empty();
    };
    if lhs.len() != rhs.len() {
        return false;
    }
    lhs.iter().all(|(k, lv)| {
        rhs.get(k)
            .is_some_and(|rv| lv.ty == rv.ty && lv.payload == rv.payload)
    })
}

/// Evaluates a single `use`/`module` parameter expression, gracefully deferring
/// `position.<name>` (including nested module paths like `position.weth_pos.inner.wrapped`)
/// declared later in Pass 5a as symbolic position-name string references.
fn eval_param_value(
    arena: &AstArena,
    expr_id: ExprId,
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<TypedValue> {
    if let Some(expr) = arena.get_expr(expr_id)
        && let ExprKind::Traversal { root, ops } = expr.kind
        && let Some(root_node) = arena.get_expr(root)
        && let ExprKind::Var(r_sym) = root_node.kind
        && arena.resolve(r_sym) == Some("position")
    {
        let ops_slice = arena.traversal_ops(ops);
        if !ops_slice.is_empty()
            && ops_slice
                .iter()
                .all(|op| matches!(op.kind, TraversalOpKind::GetAttr(_)))
        {
            let mut joined = String::new();
            let mut valid = true;
            for (idx, op) in ops_slice.iter().enumerate() {
                let TraversalOpKind::GetAttr(sym) = op.kind else {
                    valid = false;
                    break;
                };
                let Some(seg) = arena.resolve(sym) else {
                    valid = false;
                    break;
                };
                if idx > 0 {
                    joined.push('_');
                }
                joined.push_str(seg);
            }
            if valid && !joined.is_empty() {
                return Some(TypedValue::constant(
                    ConstValue::String(joined),
                    IrType::Bytes,
                    expr.span,
                ));
            }
        }
    }
    eval_expr_in_scope(arena, expr_id, scope, diagnostics)
}

fn collect_param_bindings(
    arena: &AstArena,
    block: &crate::ast::BlockNode,
    skip_keys: &[&str],
    scope: EvalScope<'_>,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<String, TypedValue> {
    let mut param_bindings = BTreeMap::new();
    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let key = arena.resolve(attr.key).unwrap_or("");
        if skip_keys.contains(&key) {
            continue;
        }
        // Support `params = { k1 = v1, k2 = v2 }` object literals by unpacking entries directly
        // into `param.<k1>` bindings (in addition to supporting flat attributes on `use`/`module`).
        if key == "params"
            && let Some(expr) = arena.get_expr(attr.value)
            && let ExprKind::Object(entries) = expr.kind
        {
            for entry in arena.object_entries(entries) {
                let entry_key = match entry.key {
                    ObjectKeyKind::Ident(sym) => arena.resolve(sym).map(String::from),
                    ObjectKeyKind::Expr(k_expr) => {
                        eval_expr_in_scope(arena, k_expr, scope, diagnostics).and_then(|v| {
                            if let EvalPayload::Const(ConstValue::String(s)) = v.payload {
                                Some(s)
                            } else {
                                None
                            }
                        })
                    }
                };
                if let Some(k) = entry_key
                    && let Some(val) = eval_param_value(arena, entry.value, scope, diagnostics)
                {
                    param_bindings.insert(k, val);
                }
            }
            continue;
        }
        if let Some(val) = eval_param_value(arena, attr.value, scope, diagnostics) {
            param_bindings.insert(String::from(key), val);
        }
    }

    // Also support nested `params { k = v }` child block inside `use` / `module`.
    for &child_id in arena.child_blocks(block.blocks) {
        if let Some(child) = arena.get_block(child_id)
            && child.kind == BlockKind::Params
        {
            for &attr_id in arena.child_attrs(child.attrs) {
                if let Some(attr) = arena.get_attr(attr_id) {
                    let key = arena.resolve(attr.key).unwrap_or("");
                    if let Some(val) = eval_param_value(arena, attr.value, scope, diagnostics) {
                        param_bindings.insert(String::from(key), val);
                    }
                }
            }
        }
    }

    param_bindings
}

/// Strictly validates that `rel` is a canonical POSIX-style relative path with NO empty
/// segments (`//`), NO leading or trailing `/`, NO `.` or `..` segments, NO backslashes (`\`),
/// NO NUL bytes, and NO platform root/prefix components (`R3-M8`).
///
/// Enforcing a single canonical spelling before module caching, digest keying, and filesystem
/// opens guarantees alternate spellings (e.g. `./a.hcl`, `a//b.hcl`, `a/./b.hcl`, `a/b.hcl/`)
/// can never create distinct cache/digest keys for the same underlying file.
pub(crate) fn validate_canonical_relative_path(rel: &str) -> Result<Vec<&str>, String> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return Err(format!("non-canonical relative path `{rel}` rejected"));
    }
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(format!("absolute path `{rel}` rejected"));
    }
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("non-canonical path component rejected in `{rel}`"));
        }
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "non-canonical path segment `{seg}` rejected in `{rel}`"
            ));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(format!("empty relative path `{rel}` rejected"));
    }
    Ok(segments)
}

/// Maximum size of a confined module, ABI, or bytecode file read from disk (16 MiB).
#[cfg(unix)]
const MAX_CONFINED_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Structured error from [`read_confined_regular_file_bytes`] distinguishing missing files from
/// symlink/traversal violations so callers never fall through on security rejections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConfinedReadError {
    /// Target file or parent directory does not exist (`ENOENT`).
    #[cfg(unix)]
    NotFound(String),
    /// Non-canonical path, traversal (`..`), symlink (`ELOOP`), or non-regular file rejected.
    SymlinkOrTraversal(String),
    /// File exceeded [`MAX_CONFINED_FILE_BYTES`].
    #[cfg(unix)]
    TooLarge(String),
    /// Any other I/O or platform error.
    Other(String),
}

impl core::fmt::Display for ConfinedReadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(unix)]
            Self::NotFound(m) | Self::TooLarge(m) => f.write_str(m),
            Self::SymlinkOrTraversal(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

/// Top-level `module "<alias>" { source = "...", version = "...", sha256 = "..." }` declaration
/// exported for schema 2.0.0 provider loading (`design §3.2`, PR-16/PR-17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModuleAliasDecl {
    /// Alias label declared on the `module` block.
    pub alias: String,
    /// Workspace-relative canonical module source path.
    pub source: String,
    /// Optional declared semantic version string (checked against `protocols/manifest.toml` in v2).
    pub version: Option<(String, SourceSpan)>,
    /// Required SHA-256 content pin (`sha256:...`), if validly parsed.
    pub sha256: Option<(B256, SourceSpan)>,
    /// Span of the `module` block.
    pub span: SourceSpan,
    /// Span of the `source` attribute.
    pub source_span: SourceSpan,
}

fn extract_optional_module_str(
    arena: &AstArena,
    block: &crate::ast::BlockNode,
    alias: &str,
    attr_name: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(String, SourceSpan)> {
    let attr = arena.find_attr(block, attr_name)?;
    let expr = arena.get_expr(attr.value)?;
    if let ExprKind::String(sym) = expr.kind {
        arena.resolve(sym).map(|s| (String::from(s), expr.span))
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`module \"{alias}\"` `{attr_name}` must be a string literal"),
            )
            .with_span(expr.span),
        );
        None
    }
}

/// Extracts the top-level module alias map (`alias -> ModuleAliasDecl`) from a parsed strategy AST,
/// rejecting duplicate aliases with `E2001` and missing/non-literal attributes with `E1003`/`E3004`.
pub(crate) fn extract_module_alias_map(
    arena: &AstArena,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<String, ModuleAliasDecl> {
    let mut aliases: BTreeMap<String, ModuleAliasDecl> = BTreeMap::new();
    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Module)
    {
        let Some((alias, label_span)) = require_single_label(arena, block, "module", diagnostics)
        else {
            continue;
        };
        if let Some(prev) = aliases.get(alias) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2001,
                    format!("duplicate `module` alias `{alias}`"),
                )
                .with_span(label_span)
                .with_label(DiagnosticLabel {
                    span: label_span,
                    message: "redeclared here".to_owned(),
                    is_primary: true,
                })
                .with_label(DiagnosticLabel {
                    span: prev.span,
                    message: "first declared here".to_owned(),
                    is_primary: false,
                }),
            );
            continue;
        }
        if arena.find_attr(block, "source").is_none() {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    format!("`module \"{alias}\"` requires a `source` string literal"),
                )
                .with_span(block.ident_span),
            );
            continue;
        }
        let Some((src_str, source_span)) =
            extract_optional_module_str(arena, block, alias, "source", diagnostics)
        else {
            continue;
        };
        let version = extract_optional_module_str(arena, block, alias, "version", diagnostics);
        let sha256 = extract_optional_module_str(arena, block, alias, "sha256", diagnostics)
            .and_then(|(raw, span)| {
                parse_b256_literal(&raw, "sha256", span, diagnostics).map(|digest| (digest, span))
            });
        aliases.insert(
            String::from(alias),
            ModuleAliasDecl {
                alias: String::from(alias),
                source: src_str,
                version,
                sha256,
                span: block.span,
                source_span,
            },
        );
    }
    aliases
}

/// Resolves and reads `rel` beneath `base_dir` (or current working directory if `None`) using
/// TOCTOU-free directory-relative `openat` + `O_NOFOLLOW` + `fstat` on Unix (`R3-M8`), rejecting
/// non-canonical relative paths, symlinks in the base dir, ANY intermediate directory, or the
/// leaf file, non-regular files, and files exceeding `MAX_CONFINED_FILE_BYTES`.
pub(crate) fn read_confined_regular_file_bytes(
    base_dir: Option<&Path>,
    rel: &str,
) -> Result<Vec<u8>, ConfinedReadError> {
    let segments =
        validate_canonical_relative_path(rel).map_err(ConfinedReadError::SymlinkOrTraversal)?;
    read_confined_segments_bytes(base_dir, rel, &segments)
}

#[cfg(unix)]
fn read_confined_segments_bytes(
    base_dir: Option<&Path>,
    rel: &str,
    segments: &[&str],
) -> Result<Vec<u8>, ConfinedReadError> {
    use std::fs::File;
    use std::io::Read as _;

    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use rustix::io::Errno;

    let classify_errno = |err: Errno, detail: String| match err {
        Errno::NOENT => ConfinedReadError::NotFound(detail),
        Errno::LOOP | Errno::NOTDIR => ConfinedReadError::SymlinkOrTraversal(detail),
        _ => ConfinedReadError::Other(detail),
    };

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir_fd = match base_dir {
        Some(root) => openat(CWD, root, dir_flags, Mode::empty()).map_err(|err| {
            classify_errno(
                err,
                format!(
                    "failed to open base directory `{}` without following symlinks: {err}",
                    root.display()
                ),
            )
        })?,
        None => openat(
            CWD,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            ConfinedReadError::Other(format!("failed to open working directory: {err}"))
        })?,
    };

    let Some((leaf, parents)) = segments.split_last() else {
        return Err(ConfinedReadError::SymlinkOrTraversal(format!(
            "empty relative path `{rel}` rejected"
        )));
    };
    for seg in parents {
        dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty()).map_err(|err| {
            classify_errno(
                err,
                format!(
                    "confined directory open rejected component `{seg}` while resolving `{rel}`: {err}"
                ),
            )
        })?;
    }

    let leaf_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let file_fd = openat(&dir_fd, *leaf, leaf_flags, Mode::empty()).map_err(|err| {
        classify_errno(err, format!("confined file open rejected `{rel}`: {err}"))
    })?;
    let stat = fstat(&file_fd)
        .map_err(|err| ConfinedReadError::Other(format!("failed to fstat `{rel}`: {err}")))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(ConfinedReadError::SymlinkOrTraversal(format!(
            "path `{rel}` is not a regular file"
        )));
    }

    let limit_plus_one =
        u64::try_from(MAX_CONFINED_FILE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    let mut file = File::from(file_fd).take(limit_plus_one);
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|err| ConfinedReadError::Other(format!("failed reading `{rel}`: {err}")))?;
    if buf.len() > MAX_CONFINED_FILE_BYTES {
        return Err(ConfinedReadError::TooLarge(format!(
            "file `{rel}` exceeds maximum allowed size of {MAX_CONFINED_FILE_BYTES} bytes"
        )));
    }
    Ok(buf)
}

#[cfg(not(unix))]
fn read_confined_segments_bytes(
    _base_dir: Option<&Path>,
    rel: &str,
    _segments: &[&str],
) -> Result<Vec<u8>, ConfinedReadError> {
    Err(ConfinedReadError::Other(format!(
        "cannot read `{rel}`: TOCTOU-free O_NOFOLLOW directory-relative open requires Unix; use in-memory RegistryOnly modules on non-Unix targets"
    )))
}

fn read_safe_module_file(
    rel: &str,
    span: SourceSpan,
    base_dir: Option<&Path>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<String> {
    let bytes = match read_confined_regular_file_bytes(base_dir, rel) {
        Ok(b) => b,
        Err(msg) => {
            diagnostics.push(
                Diagnostic::new(DiagCode::E8001, format!("module `{rel}`: {msg}")).with_span(span),
            );
            return None;
        }
    };
    match String::from_utf8(bytes) {
        Ok(txt) => Some(txt),
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8003,
                    format!("failed reading module file `{rel}` as UTF-8: {err}"),
                )
                .with_span(span),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diamond_exports_resolve_in_declaration_order_without_copying_templates() -> Result<(), String>
    {
        fn import(alias: &str, path: &str, body: &str) -> String {
            let sha = hex::encode(Sha256::digest(body.as_bytes()));
            format!("module \"{alias}\" {{\n source = \"{path}\"\n sha256 = \"sha256:{sha}\"\n}}\n")
        }

        let leaf = "template \"stake\" {\n deposit \"leaf\" {}\n}\n";
        let direct = "template \"stake\" {\n deposit \"direct\" {}\n}\n";
        let branch = import("inner", "leaf.hcl", leaf);
        let modules = BTreeMap::from([
            (String::from("leaf.hcl"), String::from(leaf)),
            (String::from("direct.hcl"), String::from(direct)),
            (String::from("branch.hcl"), String::from(branch.as_str())),
        ]);
        let left = import("left", "branch.hcl", &branch);
        let right = import("right", "branch.hcl", &branch);
        let dotted = import("left.inner", "direct.hcl", direct);
        let local = "template \"left.inner.stake\" {\n deposit \"local\" {}\n}\n";
        let env = EvalEnv::default();
        for (imports, winner, locals) in [
            (format!("{left}{dotted}"), "leaf.hcl", 2),
            (format!("{dotted}{left}"), "direct.hcl", 2),
            (format!("{dotted}{left}{local}"), "<root>", 3),
        ] {
            let root = format!(
                "{imports}{right}use \"a\" {{ template = \"left.inner.stake\" }}\nuse \"b\" {{ template = \"right.inner.stake\" }}\n"
            );
            let source = SourceFile::new(FileId(0), "root.hcl", root).map_err(|e| e.to_string())?;
            let parsed = parse_source(&source);
            let mut diagnostics = parsed.diagnostics;
            let loaded = load_modules_pass(
                parsed.arena,
                &modules,
                None,
                None,
                None,
                ModuleResolutionPolicy::RegistryOnly,
                &env,
                &mut diagnostics,
            );
            let count: usize = loaded
                .arena_templates
                .iter()
                .map(|scope| scope.local.len())
                .sum();
            if count != locals {
                return Err(format!(
                    "expected {locals} local declarations, found {count}"
                ));
            }
            let owner = |name: &str| {
                loaded
                    .arena_identities
                    .iter()
                    .position(|s| s == name)
                    .ok_or_else(|| format!("missing module {name}"))
            };
            let expected = [owner(winner)?, owner("leaf.hcl")?];
            let expanded = expand_uses_pass(loaded, &env, &mut diagnostics);
            if diagnostics.has_errors() {
                return Err(format!("unexpected errors: {diagnostics:?}"));
            }
            let owners: Vec<_> = expanded
                .blocks
                .iter()
                .map(|block| block.arena_idx)
                .collect();
            if owners != expected {
                return Err(format!(
                    "expected template arenas {expected:?}, found {owners:?}"
                ));
            }
        }
        Ok(())
    }
}

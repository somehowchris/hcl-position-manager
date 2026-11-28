//! Bounded `template` and content-addressed `module` expansion (`SPEC-01 §2.2`, `HCL-002`).
//!
//! Enforces:
//! - Deterministic SHA-256 content pinning for `module` imports (`E2011`)
//! - Cycle detection across `template` -> `use` -> `template` graphs (`E2003`)
//! - Bounded nesting depth `MAX_TEMPLATE_DEPTH = 16` (`E2012`)
//! - Bounded total expanded nodes `MAX_EXPANDED_NODES = 65_536` (`E2012`)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use alloy_primitives::B256;
use hpm_domain::{
    DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel, FileId, SourceFile, SourceSpan,
};
use sha2::{Digest, Sha256};

use crate::ast::{AstArena, BlockId, BlockKind};
use crate::eval::{
    ConstValue, EvalEnv, EvalPayload, EvalScope, MAX_EXPANDED_NODES, MAX_TEMPLATE_DEPTH,
    TypedValue, eval_expr_in_scope,
};
use crate::parser::parse_source;
use crate::schema::{parse_b256_literal, require_single_label};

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
    /// Shared parameter bindings active for this expanded block (`param.<name>` / `var.<name>`).
    pub param_bindings: Option<Arc<BTreeMap<String, TypedValue>>>,
}

/// Output of Pass 3 template & module expansion.
#[derive(Debug)]
pub(crate) struct ExpansionResult {
    /// Backing arenas (`[0]` is always the root parsed AST; `1..` are parsed `module` arenas).
    pub arenas: Vec<AstArena>,
    /// Flattened, bounded list of concrete blocks to compile.
    pub blocks: Vec<ScheduledBlock>,
    /// SHA-256 content digests recorded for every resolved `module` (written to `ProgramIr::template_digests`).
    pub module_digests: BTreeMap<String, B256>,
}

/// Expands all `use "<instance>"` template instantiations and `module "<name>"` imports with
/// cycle detection (`E2003`), SHA-256 pinning (`E2011`), and depth/node bounds (`E2012`).
pub(crate) fn expand_templates_and_modules(
    root_arena: AstArena,
    modules_map: &BTreeMap<String, String>,
    contracts_dir: Option<&Path>,
    base_env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> ExpansionResult {
    let mut templates: BTreeMap<String, (usize, BlockId, SourceSpan)> = BTreeMap::new();
    for &bid in &root_arena.top_blocks {
        if let Some(block) = root_arena.get_block(bid)
            && block.kind == BlockKind::Template
            && let Some((name, span)) =
                require_single_label(&root_arena, block, "template", diagnostics)
        {
            if let Some(&(_, _, prev_span)) = templates.get(name) {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E2001,
                        format!("duplicate template declaration `{name}`"),
                    )
                    .with_span(span)
                    .with_label(DiagnosticLabel {
                        span,
                        message: "redeclared here".to_owned(),
                        is_primary: true,
                    })
                    .with_label(DiagnosticLabel {
                        span: prev_span,
                        message: "first declared here".to_owned(),
                        is_primary: false,
                    }),
                );
            } else {
                templates.insert(name.to_owned(), (0, bid, span));
            }
        }
    }

    let mut state = ExpanderState {
        arenas: vec![root_arena],
        blocks: Vec::new(),
        module_digests: BTreeMap::new(),
        templates,
        expanded_nodes: 0,
        next_module_file_id: 1,
        modules_map,
        contracts_dir,
    };

    let root_top_len = state.arenas.first().map_or(0, |a| a.top_blocks.len());
    let root_scope = EvalScope::from_env(base_env);

    let mut call_stack: Vec<String> = Vec::new();
    for idx in 0..root_top_len {
        let Some((bid, kind)) = state.arenas.first().and_then(|a| {
            let bid = *a.top_blocks.get(idx)?;
            let kind = a.get_block(bid)?.kind;
            Some((bid, kind))
        }) else {
            continue;
        };
        match kind {
            BlockKind::Template => {
                // Templates are declarative blueprints; only expanded on `use`.
            }
            BlockKind::Use => {
                state.expand_use_block(0, bid, None, root_scope, &mut call_stack, diagnostics);
            }
            BlockKind::Module => {
                state.expand_module_block(0, bid, root_scope, diagnostics);
            }
            _ => {
                state.blocks.push(ScheduledBlock {
                    arena_idx: 0,
                    block_id: bid,
                    instance_prefix: None,
                    param_bindings: None,
                });
            }
        }
    }

    ExpansionResult {
        arenas: state.arenas,
        blocks: state.blocks,
        module_digests: state.module_digests,
    }
}

struct ExpanderState<'a> {
    arenas: Vec<AstArena>,
    blocks: Vec<ScheduledBlock>,
    module_digests: BTreeMap<String, B256>,
    templates: BTreeMap<String, (usize, BlockId, SourceSpan)>,
    expanded_nodes: usize,
    next_module_file_id: u32,
    modules_map: &'a BTreeMap<String, String>,
    contracts_dir: Option<&'a Path>,
}

struct PreparedUseInvocation {
    inst_name: String,
    tpl_name: String,
    tpl_span: SourceSpan,
    use_span: SourceSpan,
    param_bindings: BTreeMap<String, TypedValue>,
}

impl ExpanderState<'_> {
    fn expand_use_block(
        &mut self,
        arena_idx: usize,
        use_block_id: BlockId,
        parent_prefix: Option<&str>,
        scope: EvalScope<'_>,
        call_stack: &mut Vec<String>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(inv) = self.prepare_use_invocation(arena_idx, use_block_id, scope, diagnostics)
        else {
            return;
        };
        if !check_template_cycle_and_depth(&inv.tpl_name, inv.tpl_span, call_stack, diagnostics) {
            return;
        }
        let Some(&(tpl_arena_idx, tpl_block_id, _)) = self.templates.get(&inv.tpl_name) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E2002,
                    format!("unknown template `{}`", inv.tpl_name),
                )
                .with_span(inv.tpl_span),
            );
            return;
        };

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
        let shared_bindings = if inv.param_bindings.is_empty() {
            None
        } else {
            Some(Arc::new(inv.param_bindings))
        };
        let child_scope = shared_bindings
            .as_deref()
            .map_or(scope, |bindings| scope.with_map(bindings));

        call_stack.push(inv.tpl_name);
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
                    child_scope,
                    call_stack,
                    diagnostics,
                );
            } else if child_kind != BlockKind::Params {
                self.blocks.push(ScheduledBlock {
                    arena_idx: tpl_arena_idx,
                    block_id: child_id,
                    instance_prefix: Some(Arc::clone(&full_prefix)),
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
            inst_name: inst_name.to_owned(),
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

    fn expand_module_block(
        &mut self,
        arena_idx: usize,
        mod_block_id: BlockId,
        scope: EvalScope<'_>,
        diagnostics: &mut DiagnosticEnvelope,
    ) {
        let Some(hdr) = self.read_module_header(arena_idx, mod_block_id, scope, diagnostics) else {
            return;
        };
        let module_text = if let Some(in_mem) = self.modules_map.get(&hdr.src_key) {
            in_mem.clone()
        } else {
            let Some(loaded) =
                read_safe_module_file(&hdr.src_key, hdr.src_span, self.contracts_dir, diagnostics)
            else {
                return;
            };
            loaded
        };

        let actual_sha = B256::from_slice(&Sha256::digest(module_text.as_bytes()));
        if actual_sha != hdr.pinned_sha {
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
            return;
        }

        let file_id = FileId(self.next_module_file_id);
        self.next_module_file_id = self.next_module_file_id.saturating_add(1);
        let Ok(mod_source) = SourceFile::new(file_id, hdr.src_key, module_text) else {
            return;
        };
        let parsed = parse_source(&mod_source);
        for d in parsed.diagnostics.diagnostics {
            diagnostics.push(d);
        }

        let new_arena_idx = self.arenas.len();
        let top_len = parsed.arena.top_blocks.len();
        self.arenas.push(parsed.arena);
        let shared_prefix: Arc<str> = Arc::from(hdr.mod_name.as_str());
        let shared_bindings = if hdr.param_bindings.is_empty() {
            None
        } else {
            Some(Arc::new(hdr.param_bindings))
        };
        self.module_digests.insert(hdr.mod_name, actual_sha);

        for idx in 0..top_len {
            if !self.bump_expanded_nodes(hdr.block_span, "module", diagnostics) {
                break;
            }
            let Some(bid) = self
                .arenas
                .get(new_arena_idx)
                .and_then(|a| a.top_blocks.get(idx))
                .copied()
            else {
                break;
            };
            self.blocks.push(ScheduledBlock {
                arena_idx: new_arena_idx,
                block_id: bid,
                instance_prefix: Some(Arc::clone(&shared_prefix)),
                param_bindings: shared_bindings.as_ref().map(Arc::clone),
            });
        }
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

        if arena.find_attr(&mod_block, "version").is_none() {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    format!("module \"{mod_name}\" requires semantic `version` attribute"),
                )
                .with_span(mod_block.ident_span),
            );
        }

        let (src_key, src_span) = source_str?;
        let (pinned_sha, sha_span) = expected_sha?;
        let param_bindings = collect_param_bindings(
            arena,
            &mod_block,
            &["source", "version", "sha256"],
            scope,
            diagnostics,
        );
        Some(ModuleHeader {
            mod_name: mod_name.to_owned(),
            src_key,
            src_span,
            pinned_sha,
            sha_span,
            block_span: mod_block.span,
            param_bindings,
        })
    }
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

fn check_template_cycle_and_depth(
    tpl_name: &str,
    tpl_span: SourceSpan,
    call_stack: &[String],
    diagnostics: &mut DiagnosticEnvelope,
) -> bool {
    if let Some(cycle_start) = call_stack.iter().position(|n| n == tpl_name) {
        let mut path: Vec<&str> = call_stack
            .get(cycle_start..)
            .unwrap_or(&[])
            .iter()
            .map(String::as_str)
            .collect();
        path.push(tpl_name);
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
                message: format!("template `{tpl_name}` recursively instantiates itself"),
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
                    "template expansion depth exceeded maximum ({MAX_TEMPLATE_DEPTH}) at `{tpl_name}`"
                ),
            )
            .with_span(tpl_span),
        );
        return false;
    }
    true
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
        if let Some(attr) = arena.get_attr(attr_id) {
            let key = arena.resolve(attr.key).unwrap_or("");
            if skip_keys.contains(&key) {
                continue;
            }
            if let Some(val) = eval_expr_in_scope(arena, attr.value, scope, diagnostics) {
                param_bindings.insert(key.to_owned(), val);
            }
        }
    }
    param_bindings
}

fn read_safe_module_file(
    rel: &str,
    span: SourceSpan,
    base_dir: Option<&Path>,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<String> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E8001,
                format!("unsafe or absolute module source path `{rel}` rejected"),
            )
            .with_span(span),
        );
        return None;
    }

    let path: PathBuf = base_dir.map_or_else(|| PathBuf::from(rel_path), |dir| dir.join(rel_path));
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("symlink module path `{rel}` rejected"),
                )
                .with_span(span),
            );
            return None;
        }
        Ok(_) => {}
        Err(err) => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E8001,
                    format!("module file `{rel}` not found: {err}"),
                )
                .with_span(span),
            );
            return None;
        }
    }
    match fs::read_to_string(&path) {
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

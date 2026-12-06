//! Schema 2.0.0 workspace, asset, Stage-0 locals, and account compilation (design §3.2, task 17.1).

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, AssetKind, Chain, DiagCode, Diagnostic, DiagnosticEnvelope, DiagnosticLabel,
    ReceiptStandard, SourceSpan,
};
use hpm_execution_ir::model::{AccountDecl, Reserve};

use crate::ast::{
    AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind,
};
use crate::eval::{
    AssetDef, ConstValue, EvalEnv, EvalPayload, EvalScope, eval_expr_in_scope,
    parse_decimal_to_u256,
};
use crate::schema::{
    BlockLabel, check_allowed_attributes, parse_chain_slug, parse_checked_address,
    parse_receipt_standard,
};

/// Returns the single label of `block` without emitting a duplicate diagnostic (label arity is
/// already enforced with `E1209` by `check_block_tree`).
pub(super) fn single_label<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> Option<(&'a str, SourceSpan)> {
    let [label] = arena.labels(block.labels) else {
        return None;
    };
    Some((arena.resolve(label.value)?, label.span))
}

/// Removed v1 attributes on `workspace` that emit `E1202` in schema 2.0.0.
const REMOVED_WORKSPACE_ATTRS: &[&str] = &["owner", "default_backend", "async_strategy", "mandate"];

const ALLOWED_WORKSPACE_ATTRS: &[&str] = &["schema_version", "base_currency", "account"];

const ALLOWED_ACCOUNT_ATTRS: &[&str] = &[
    "kind",
    "address",
    "submitter",
    "chains",
    "gas_reserve",
    "reserves",
];

const ALLOWED_ASSET_ATTRS: &[&str] = &[
    "chain",
    "native",
    "address",
    "decimals",
    "symbol",
    "receipt_standard",
];

/// Compiled schema 2.0.0 workspace header.
#[derive(Clone, Debug)]
pub(super) struct V2Workspace {
    /// Workspace label.
    pub name: String,
    /// Portfolio base currency asset.
    pub base_currency: Option<AssetId>,
    /// Optional default holder account name (`workspace.account`).
    pub default_account: Option<String>,
    /// Span of the workspace block (for missing-mandate diagnostics).
    pub span: SourceSpan,
}

/// Compiled account entry alongside whether `chains` was explicitly restricted.
#[derive(Clone, Debug)]
pub(super) struct CompiledAccount {
    /// The compiled [`AccountDecl`].
    pub decl: AccountDecl,
    /// Explicit `chains` restriction (`None` means default: union of position chains).
    pub explicit_chains: Option<BTreeSet<Chain>>,
    /// Source declaration span.
    pub span: SourceSpan,
}

/// Asset decimals index keyed by [`AssetId`] for decimal scaling in reserves, initial funding,
/// and position quantity attributes.
pub(super) type AssetDecimalsMap = BTreeMap<(u64, Option<Address>), u8>;

/// Looks up the decimals for `asset` in `map`.
pub(super) fn asset_decimals(map: &AssetDecimalsMap, asset: &AssetId) -> Option<u8> {
    let key = match asset.kind {
        AssetKind::Native => (asset.chain.chain_id().0, None),
        AssetKind::Erc20(addr) => (asset.chain.chain_id().0, Some(addr)),
    };
    map.get(&key).copied()
}

/// Inserts an asset's decimals into `map`.
fn record_asset_decimals(map: &mut AssetDecimalsMap, asset: AssetId, decimals: u8) {
    let key = match asset.kind {
        AssetKind::Native => (asset.chain.chain_id().0, None),
        AssetKind::Erc20(addr) => (asset.chain.chain_id().0, Some(addr)),
    };
    map.insert(key, decimals);
}

/// Parses a schema 2.0.0 address literal: accepts ALL-lowercase `0x[0-9a-f]{40}` OR valid
/// EIP-55 checksummed hex. Any wrong mixed-case checksum emits `E3013` with a fix-it.
pub(super) fn parse_v2_address(
    raw: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Address> {
    let is_all_lowercase_hex = raw.len() == 42
        && raw.starts_with("0x")
        && raw.as_bytes().get(2..).is_some_and(|hex_part| {
            hex_part
                .iter()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        });
    if is_all_lowercase_hex && let Ok(addr) = raw.parse::<Address>() {
        return Some(addr);
    }
    parse_checked_address(raw, span, diagnostics)
}

/// Evaluates an expression as a pure Stage-0 constant in `env`.
pub(super) fn eval_const(
    arena: &AstArena,
    expr_id: ExprId,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<ConstValue> {
    let tv = eval_expr_in_scope(arena, expr_id, EvalScope::from_env(env), diagnostics)?;
    match tv.payload {
        EvalPayload::Const(val) => Some(val),
        EvalPayload::Symbolic { .. } | EvalPayload::ParamHole { .. } => {
            let span = arena.get_expr(expr_id).map_or(tv.span, |e| e.span);
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    "expected a compile-time constant expression in schema 2.0.0 strategy",
                )
                .with_span(span),
            );
            None
        }
    }
}

/// Resolves an `account.<name>` reference expression into its account label and span.
pub(super) fn resolve_account_ref<'a>(
    arena: &'a AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(&'a str, SourceSpan)> {
    let expr = arena.get_expr(expr_id)?;
    let span = expr.span;
    if let ExprKind::Traversal { root, ops } = expr.kind
        && let Some(root_expr) = arena.get_expr(root)
        && let ExprKind::Var(sym) = root_expr.kind
        && arena.resolve(sym) == Some("account")
        && let [step] = arena.traversal_ops(ops)
        && let TraversalOpKind::GetAttr(attr_sym) = step.kind
        && let Some(name) = arena.resolve(attr_sym)
    {
        return Some((name, span));
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E2102,
            "expected an account reference of the form `account.<name>`",
        )
        .with_span(if span.start == 0 && span.end == 0 {
            fallback
        } else {
            span
        }),
    );
    None
}

/// Compiles all top-level `asset` blocks into `env.assets` and returns the decimals lookup map.
pub(super) fn compile_assets(
    arena: &AstArena,
    env: &mut EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> AssetDecimalsMap {
    let mut decimals_map = AssetDecimalsMap::new();
    let mut seen: BTreeMap<String, SourceSpan> = BTreeMap::new();

    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Asset)
    {
        let Some((name, label_span)) = single_label(arena, block) else {
            continue;
        };
        if let Some(&prev) = seen.get(name) {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2001, format!("duplicate `asset` `{name}`"))
                    .with_span(label_span)
                    .with_label(DiagnosticLabel {
                        span: prev,
                        message: "first declared here".to_owned(),
                        is_primary: false,
                    }),
            );
            continue;
        }
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::BacktickNamed {
                kind: "asset",
                name,
            },
            ALLOWED_ASSET_ATTRS,
            diagnostics,
        );
        if let Some((def, dec)) = compile_one_asset(arena, block, name, label_span, diagnostics) {
            record_asset_decimals(&mut decimals_map, def.asset_id, dec);
            env.assets.insert(String::from(name), def);
            seen.insert(String::from(name), label_span);
        }
    }

    decimals_map
}

fn compile_one_asset(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    span: SourceSpan,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(AssetDef, u8)> {
    let Some(chain_attr) = arena.find_attr(block, "chain") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`asset \"{name}\"` requires `chain`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let (chain_raw, chain_span) = expect_string_lit(
        arena,
        chain_attr.value,
        chain_attr.span,
        "chain",
        diagnostics,
    )?;
    let chain = parse_chain_slug(chain_raw, chain_span, diagnostics)?;

    let asset_form = parse_asset_form(arena, block, name, diagnostics)?;
    let id = parse_asset_id(arena, block, name, chain, asset_form, diagnostics)?;
    let decimals = parse_asset_decimals(arena, block, name, asset_form, diagnostics)?;

    let symbol = match arena.find_attr(block, "symbol") {
        Some(attr) => {
            let (raw, _) = expect_string_lit(arena, attr.value, attr.span, "symbol", diagnostics)?;
            String::from(raw)
        }
        None => name.to_ascii_uppercase(),
    };

    let receipt_standard = match arena.find_attr(block, "receipt_standard") {
        Some(attr) => {
            let (raw, sp) = expect_string_lit(
                arena,
                attr.value,
                attr.span,
                "receipt_standard",
                diagnostics,
            )?;
            parse_receipt_standard(raw, sp, diagnostics)?
        }
        None => ReceiptStandard::Erc20Fungible,
    };

    Some((
        AssetDef {
            name: String::from(name),
            asset_id: id,
            decimals,
            symbol: Some(symbol),
            receipt_standard,
            span,
        },
        decimals,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AssetForm {
    Native,
    Erc20,
}

fn parse_asset_form(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AssetForm> {
    let Some(attr) = arena.find_attr(block, "native") else {
        return Some(AssetForm::Erc20);
    };
    if let Some(ExprKind::Bool(b)) = arena.get_expr(attr.value).map(|e| e.kind) {
        Some(if b {
            AssetForm::Native
        } else {
            AssetForm::Erc20
        })
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`asset \"{name}\"` `native` must be a boolean"),
            )
            .with_span(attr.span),
        );
        None
    }
}

fn parse_asset_id(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    chain: Chain,
    form: AssetForm,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<AssetId> {
    if form == AssetForm::Native {
        if let Some(addr_attr) = arena.find_attr(block, "address") {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1004,
                    format!("native `asset \"{name}\"` cannot also declare `address`"),
                )
                .with_span(addr_attr.span),
            );
            return None;
        }
        return Some(AssetId::native(chain));
    }
    let Some(addr_attr) = arena.find_attr(block, "address") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("ERC-20 `asset \"{name}\"` requires `address` (or `native = true`)"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let (raw, sp) = expect_string_lit(
        arena,
        addr_attr.value,
        addr_attr.span,
        "address",
        diagnostics,
    )?;
    let addr = parse_v2_address(raw, sp, diagnostics)?;
    Some(AssetId::erc20(chain, addr))
}

fn parse_asset_decimals(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    form: AssetForm,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<u8> {
    let Some(attr) = arena.find_attr(block, "decimals") else {
        if form == AssetForm::Native {
            return Some(18);
        }
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`asset \"{name}\"` requires `decimals`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let Some(ExprKind::Int { value, .. }) = arena.get_expr(attr.value).map(|e| e.kind) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`asset \"{name}\"` `decimals` must be an integer"),
            )
            .with_span(attr.span),
        );
        return None;
    };
    if let Ok(d) = u8::try_from(value)
        && d <= 36
    {
        return Some(d);
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!("`asset \"{name}\"` `decimals` must be between 0 and 36"),
        )
        .with_span(attr.span),
    );
    None
}

/// Evaluates all top-level `locals` blocks iteratively in dependency order (cycle -> `E2003`).
pub(super) fn compile_locals(
    arena: &AstArena,
    env: &mut EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) {
    let mut raw_locals: BTreeMap<String, (ExprId, SourceSpan)> = BTreeMap::new();
    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Locals)
    {
        for &attr_id in arena.child_attrs(block.attrs) {
            let Some(attr) = arena.get_attr(attr_id) else {
                continue;
            };
            let Some(key) = arena.resolve(attr.key) else {
                continue;
            };
            if let Some(&(_, prev_span)) = raw_locals.get(key) {
                diagnostics.push(
                    Diagnostic::new(DiagCode::E2001, format!("duplicate local `{key}`"))
                        .with_span(attr.key_span)
                        .with_label(DiagnosticLabel {
                            span: prev_span,
                            message: "first declared here".to_owned(),
                            is_primary: false,
                        }),
                );
                continue;
            }
            raw_locals.insert(String::from(key), (attr.value, attr.key_span));
        }
    }

    if raw_locals.is_empty() {
        return;
    }

    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, &(expr_id, _)) in &raw_locals {
        let mut refs = BTreeSet::new();
        collect_local_refs(arena, expr_id, &mut refs);
        deps.insert(String::from(name.as_str()), refs);
    }

    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    let mut order: Vec<String> = Vec::with_capacity(raw_locals.len());
    let keys: Vec<String> = raw_locals
        .keys()
        .map(|k| String::from(k.as_str()))
        .collect();

    for root in keys {
        if state.get(root.as_str()).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(String, Vec<String>, usize)> = Vec::new();
        let root_deps: Vec<String> = deps
            .get(root.as_str())
            .map_or_default(|s| s.iter().map(|d| String::from(d.as_str())).collect());
        state.insert(String::from(root.as_str()), 1);
        stack.push((root, root_deps, 0));

        while let Some((node, node_deps, idx)) = stack.last_mut() {
            if let Some(dep_name) = node_deps.get(*idx) {
                let dep_name = String::from(dep_name.as_str());
                *idx = idx.saturating_add(1);
                if !raw_locals.contains_key(dep_name.as_str()) {
                    continue;
                }
                match state.get(dep_name.as_str()).copied().unwrap_or(0) {
                    0 => {
                        let next_deps: Vec<String> =
                            deps.get(dep_name.as_str()).map_or_default(|s| {
                                s.iter().map(|d| String::from(d.as_str())).collect()
                            });
                        state.insert(String::from(dep_name.as_str()), 1);
                        stack.push((dep_name, next_deps, 0));
                    }
                    1 => {
                        let span = raw_locals
                            .get(dep_name.as_str())
                            .map_or(SourceSpan::new(hpm_domain::FileId(0), 0, 0), |&(_, sp)| sp);
                        diagnostics.push(
                            Diagnostic::new(
                                DiagCode::E2003,
                                format!("cyclic `local.{dep_name}` dependency"),
                            )
                            .with_span(span),
                        );
                    }
                    _ => {}
                }
            } else {
                let done_name = String::from(node.as_str());
                stack.pop();
                state.insert(String::from(done_name.as_str()), 2);
                order.push(done_name);
            }
        }
    }

    for name in order {
        let Some(&(expr_id, _)) = raw_locals.get(name.as_str()) else {
            continue;
        };
        if let Some(tv) = eval_expr_in_scope(arena, expr_id, EvalScope::from_env(env), diagnostics)
        {
            env.locals.insert(name, tv);
        }
    }
}

fn collect_local_refs(arena: &AstArena, start: ExprId, out: &mut BTreeSet<String>) {
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        let Some(expr) = arena.get_expr(id) else {
            continue;
        };
        match expr.kind {
            ExprKind::Traversal { root, ops } => {
                let steps = arena.traversal_ops(ops);
                if let Some(root_expr) = arena.get_expr(root)
                    && let ExprKind::Var(sym) = root_expr.kind
                    && arena.resolve(sym) == Some("local")
                    && let Some(step) = steps.first()
                    && let TraversalOpKind::GetAttr(field) = step.kind
                    && let Some(name) = arena.resolve(field)
                {
                    out.insert(String::from(name));
                } else {
                    stack.push(root);
                }
                for step in steps {
                    if let TraversalOpKind::Index(idx) = step.kind {
                        stack.push(idx);
                    }
                }
            }
            ExprKind::Array(items)
            | ExprKind::FuncCall { args: items, .. }
            | ExprKind::TemplateParts(items) => {
                for &item in arena.expr_list(items) {
                    stack.push(item);
                }
            }
            ExprKind::Object(entries) => {
                for entry in arena.object_entries(entries) {
                    if let ObjectKeyKind::Expr(k) = entry.key {
                        stack.push(k);
                    }
                    stack.push(entry.value);
                }
            }
            ExprKind::Conditional {
                cond,
                then_expr,
                else_expr,
            } => {
                stack.push(cond);
                stack.push(then_expr);
                stack.push(else_expr);
            }
            ExprKind::Unary { expr, .. } => stack.push(expr),
            ExprKind::Binary { lhs, rhs, .. } => {
                stack.push(lhs);
                stack.push(rhs);
            }
            ExprKind::ForExpr {
                collection,
                key_expr,
                value_expr,
                cond,
                ..
            } => {
                stack.push(collection);
                if let Some(k) = key_expr {
                    stack.push(k);
                }
                stack.push(value_expr);
                if let Some(c) = cond {
                    stack.push(c);
                }
            }
            ExprKind::Null
            | ExprKind::Bool(_)
            | ExprKind::Int { .. }
            | ExprKind::Float { .. }
            | ExprKind::String(_)
            | ExprKind::TemplateString(_)
            | ExprKind::Var(_) => {}
        }
    }
}

/// Compiles the `workspace` block of a schema 2.0.0 strategy (`E1202` for removed attributes).
pub(super) fn compile_workspace(
    arena: &AstArena,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<V2Workspace> {
    let mut workspaces = arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Workspace);
    let block = workspaces.next()?;
    if let Some(extra) = workspaces.next() {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E2001,
                "a strategy may declare at most one `workspace` block",
            )
            .with_span(extra.ident_span)
            .with_label(DiagnosticLabel {
                span: block.ident_span,
                message: "first `workspace` declared here".to_owned(),
                is_primary: false,
            }),
        );
    }

    let name = arena
        .labels(block.labels)
        .first()
        .and_then(|l| arena.resolve(l.value))
        .unwrap_or("default");

    for &attr_id in arena.child_attrs(block.attrs) {
        let Some(attr) = arena.get_attr(attr_id) else {
            continue;
        };
        let key = arena.resolve(attr.key).unwrap_or("");
        if REMOVED_WORKSPACE_ATTRS.contains(&key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1202,
                    format!("`workspace.{key}` was removed in schema 2.0.0"),
                )
                .with_span(attr.key_span)
                .with_help(
                    "declare an `account \"<name>\"` block and set `workspace.account = account.<name>`",
                ),
            );
        } else if !ALLOWED_WORKSPACE_ATTRS.contains(&key) {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1002,
                    format!("unknown attribute `{key}` on `workspace`"),
                )
                .with_span(attr.key_span),
            );
        }
    }

    let base_currency = if let Some(attr) = arena.find_attr(block, "base_currency") {
        match eval_const(arena, attr.value, env, diagnostics) {
            Some(ConstValue::AssetRef { asset_id, .. }) => Some(asset_id),
            Some(_) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        "`workspace.base_currency` must reference a declared `asset.<name>`",
                    )
                    .with_span(attr.span),
                );
                None
            }
            None => None,
        }
    } else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                "`workspace` requires `base_currency = asset.<name>` in schema 2.0.0",
            )
            .with_span(block.ident_span),
        );
        None
    };

    let default_account = arena.find_attr(block, "account").and_then(|attr| {
        resolve_account_ref(arena, attr.value, attr.span, diagnostics)
            .map(|(acc_name, _)| String::from(acc_name))
    });

    Some(V2Workspace {
        name: String::from(name),
        base_currency,
        default_account,
        span: block.ident_span,
    })
}

/// Compiles all top-level `account` blocks (`AccountDecl::Eoa`; `safe`/`makina` -> `E1208`).
pub(super) fn compile_accounts(
    arena: &AstArena,
    env: &EvalEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> BTreeMap<String, CompiledAccount> {
    let mut accounts: BTreeMap<String, CompiledAccount> = BTreeMap::new();

    for block in arena
        .blocks(&arena.top_blocks)
        .filter(|b| b.kind == BlockKind::Account)
    {
        let Some((name, label_span)) = single_label(arena, block) else {
            continue;
        };
        if let Some(prev) = accounts.get(name) {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2001, format!("duplicate `account` `{name}`"))
                    .with_span(label_span)
                    .with_label(DiagnosticLabel {
                        span: prev.span,
                        message: "first declared here".to_owned(),
                        is_primary: false,
                    }),
            );
            continue;
        }
        check_allowed_attributes(
            arena,
            block,
            BlockLabel::BacktickNamed {
                kind: "account",
                name,
            },
            ALLOWED_ACCOUNT_ATTRS,
            diagnostics,
        );
        if let Some(compiled) = compile_one_account(
            arena,
            block,
            name,
            label_span,
            env,
            decimals_map,
            diagnostics,
        ) {
            accounts.insert(String::from(name), compiled);
        }
    }

    accounts
}

fn compile_one_account(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    label_span: SourceSpan,
    env: &EvalEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<CompiledAccount> {
    let Some(kind_attr) = arena.find_attr(block, "kind") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`account \"{name}\"` requires `kind = \"eoa\"`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let (kind_str, kind_span) =
        expect_string_lit(arena, kind_attr.value, kind_attr.span, "kind", diagnostics)?;
    if kind_str != "eoa" {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1208,
                format!(
                    "account kind `{kind_str}` is not supported in this release; only `eoa` accounts are enabled"
                ),
            )
            .with_span(kind_span),
        );
        return None;
    }

    if let Some(sub_attr) = arena.find_attr(block, "submitter") {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1208,
                format!("`account \"{name}\"` has `kind = \"eoa\"` and cannot declare `submitter`"),
            )
            .with_span(sub_attr.key_span),
        );
        return None;
    }

    let Some(addr_attr) = arena.find_attr(block, "address") else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E1003,
                format!("`account \"{name}\"` requires `address`"),
            )
            .with_span(block.ident_span),
        );
        return None;
    };
    let (addr_raw, addr_span) = expect_string_lit(
        arena,
        addr_attr.value,
        addr_attr.span,
        "address",
        diagnostics,
    )?;
    let address = parse_v2_address(addr_raw, addr_span, diagnostics)?;

    let explicit_chains = match arena.find_attr(block, "chains") {
        Some(attr) => Some(parse_chain_list(
            arena,
            attr.value,
            attr.span,
            env,
            diagnostics,
        )?),
        None => None,
    };

    let gas_reserve_wei = match arena.find_attr(block, "gas_reserve") {
        Some(attr) => Some(parse_gas_reserve(
            arena,
            attr.value,
            attr.span,
            env,
            diagnostics,
        )?),
        None => None,
    };

    let reserves = match arena.find_attr(block, "reserves") {
        Some(attr) => parse_reserves(arena, attr.value, attr.span, env, decimals_map, diagnostics)?,
        None => Vec::new(),
    };

    let chains = explicit_chains
        .as_ref()
        .map_or_else(BTreeSet::new, |set| set.iter().copied().collect());

    Some(CompiledAccount {
        decl: AccountDecl::Eoa {
            address,
            chains,
            reserves,
            gas_reserve_wei,
        },
        explicit_chains,
        span: label_span,
    })
}

fn parse_chain_list(
    arena: &AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<BTreeSet<Chain>> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    let ConstValue::List(items) = val else {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "expected a list of chain slugs").with_span(fallback),
        );
        return None;
    };
    if items.is_empty() {
        diagnostics.push(
            Diagnostic::new(DiagCode::E3004, "`chains` must contain at least one chain")
                .with_span(fallback),
        );
        return None;
    }
    let mut out = BTreeSet::new();
    for item in items {
        let ConstValue::String(slug) = item else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    "every entry in `chains` must be a chain slug",
                )
                .with_span(fallback),
            );
            return None;
        };
        let Ok(chain) = Chain::from_slug(&slug) else {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2108, format!("unsupported chain `{slug}`"))
                    .with_span(fallback),
            );
            return None;
        };
        if !out.insert(chain) {
            diagnostics.push(
                Diagnostic::new(DiagCode::E2001, format!("duplicate chain `{slug}`"))
                    .with_span(fallback),
            );
            return None;
        }
    }
    Some(out)
}

fn parse_gas_reserve(
    arena: &AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<U256> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    match val {
        ConstValue::String(decimal_str) => match parse_decimal_to_u256(&decimal_str, 18) {
            Ok(wei) => Some(wei),
            Err(err) => {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("invalid `gas_reserve` decimal `{decimal_str}`: {err}"),
                    )
                    .with_span(fallback),
                );
                None
            }
        },
        ConstValue::Quantity(qty) => Some(qty.raw()),
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    "`gas_reserve` must be a decimal string (e.g. \"0.005\") or `units(...)`",
                )
                .with_span(fallback),
            );
            None
        }
    }
}

fn parse_reserves(
    arena: &AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    env: &EvalEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<Vec<Reserve>> {
    let expr = arena.get_expr(expr_id)?;
    let ExprKind::Array(items) = expr.kind else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3107,
                "`reserves` must be a list of `{ asset = asset.<name>, amount = \"...\" }` objects",
            )
            .with_span(expr.span),
        );
        return None;
    };
    let mut reserves = Vec::new();
    for &item_id in arena.expr_list(items) {
        let item_expr = arena.get_expr(item_id)?;
        let ExprKind::Object(entries) = item_expr.kind else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    "each reserve entry must be an object `{ asset = ..., amount = ... }`",
                )
                .with_span(item_expr.span),
            );
            return None;
        };
        let mut asset_expr: Option<ExprId> = None;
        let mut amount_expr: Option<ExprId> = None;
        for entry in arena.object_entries(entries) {
            let key = match entry.key {
                ObjectKeyKind::Ident(sym) => arena.resolve(sym),
                ObjectKeyKind::Expr(k) => arena.get_expr(k).and_then(|e| match e.kind {
                    ExprKind::String(sym) => arena.resolve(sym),
                    _ => None,
                }),
            };
            match key {
                Some("asset") => asset_expr = Some(entry.value),
                Some("amount") => amount_expr = Some(entry.value),
                Some(other) => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E1002,
                            format!("unknown field `{other}` in reserve entry"),
                        )
                        .with_span(entry.key_span),
                    );
                    return None;
                }
                None => {
                    diagnostics.push(
                        Diagnostic::new(DiagCode::E3107, "invalid key in reserve entry")
                            .with_span(entry.key_span),
                    );
                    return None;
                }
            }
        }
        let (Some(a_id), Some(amt_id)) = (asset_expr, amount_expr) else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E1003,
                    "reserve entry requires both `asset` and `amount`",
                )
                .with_span(item_expr.span),
            );
            return None;
        };
        let ConstValue::AssetRef {
            asset_id: asset, ..
        } = eval_const(arena, a_id, env, diagnostics)?
        else {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    "reserve `asset` must reference a declared `asset.<name>`",
                )
                .with_span(item_expr.span),
            );
            return None;
        };
        let amount = parse_asset_amount(
            arena,
            amt_id,
            item_expr.span,
            asset,
            env,
            decimals_map,
            diagnostics,
        )?;
        reserves.push(Reserve { asset, amount });
    }
    let _ = fallback;
    Some(reserves)
}

/// Evaluates an amount in `asset`'s smallest units (accepting either `units("...", asset.x)` /
/// `raw(..., asset.x)` or a decimal string literal scaled by `asset`'s decimals).
pub(super) fn parse_asset_amount(
    arena: &AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    expected_asset: AssetId,
    env: &EvalEnv,
    decimals_map: &AssetDecimalsMap,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<U256> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    let span = arena.get_expr(expr_id).map_or(fallback, |e| e.span);
    match val {
        ConstValue::Quantity(qty) => {
            if qty.asset() != expected_asset {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!(
                            "amount asset `{}` does not match expected asset `{expected_asset}`",
                            qty.asset()
                        ),
                    )
                    .with_span(span),
                );
                return None;
            }
            Some(qty.raw())
        }
        ConstValue::String(decimal_str) => {
            let Some(decimals) = asset_decimals(decimals_map, &expected_asset) else {
                diagnostics.push(
                    Diagnostic::new(
                        DiagCode::E3107,
                        format!("unknown decimals for asset `{expected_asset}`"),
                    )
                    .with_span(span),
                );
                return None;
            };
            match parse_decimal_to_u256(&decimal_str, decimals) {
                Ok(raw) => Some(raw),
                Err(err) => {
                    diagnostics.push(
                        Diagnostic::new(
                            DiagCode::E3107,
                            format!("invalid decimal amount `{decimal_str}`: {err}"),
                        )
                        .with_span(span),
                    );
                    None
                }
            }
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3107,
                    "expected a `units(...)` quantity or a decimal string amount",
                )
                .with_span(span),
            );
            None
        }
    }
}

/// Extracts a plain string literal from `expr_id`.
pub(super) fn expect_string_lit<'a>(
    arena: &'a AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    field: &str,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<(&'a str, SourceSpan)> {
    let Some(expr) = arena.get_expr(expr_id) else {
        diagnostics.push(
            Diagnostic::new(
                DiagCode::E3004,
                format!("`{field}` must be a string literal"),
            )
            .with_span(fallback),
        );
        return None;
    };
    if let ExprKind::String(sym) = expr.kind
        && let Some(text) = arena.resolve(sym)
    {
        return Some((text, expr.span));
    }
    diagnostics.push(
        Diagnostic::new(
            DiagCode::E3004,
            format!("`{field}` must be a string literal"),
        )
        .with_span(expr.span),
    );
    None
}

/// Evaluates a `TypedValue` or `ConstValue` to a `Bps` value (`0..=10_000`).
pub(super) fn eval_bps(
    arena: &AstArena,
    expr_id: ExprId,
    fallback: SourceSpan,
    field: &str,
    env: &EvalEnv,
    diagnostics: &mut DiagnosticEnvelope,
) -> Option<hpm_domain::Bps> {
    let val = eval_const(arena, expr_id, env, diagnostics)?;
    let span = arena.get_expr(expr_id).map_or(fallback, |e| e.span);
    match val {
        ConstValue::Bps(bps) => Some(bps),
        ConstValue::Uint256(n) => {
            if let Ok(raw) = u32::try_from(n)
                && let Ok(bps) = hpm_domain::Bps::new(raw)
            {
                return Some(bps);
            }
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`{field}` must be between 0 and 10,000 bps"),
                )
                .with_span(span),
            );
            None
        }
        ConstValue::Int256(n) => {
            if !n.is_negative()
                && let Ok(raw) = u32::try_from(n.into_raw())
                && let Ok(bps) = hpm_domain::Bps::new(raw)
            {
                return Some(bps);
            }
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`{field}` must be between 0 and 10,000 bps"),
                )
                .with_span(span),
            );
            None
        }
        _ => {
            diagnostics.push(
                Diagnostic::new(
                    DiagCode::E3004,
                    format!("`{field}` must evaluate to `bps(...)` or an integer in 0..=10000"),
                )
                .with_span(span),
            );
            None
        }
    }
}

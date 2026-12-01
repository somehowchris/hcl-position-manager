//! Type-checks `import` and `valuation` blocks of a provider resource (design §3.3).

use std::collections::BTreeSet;

use hpm_domain::{DiagCode, Diagnostic, SourceSpan};

use super::action::FlowRecipe;
use super::resource::{children, label, object_fields, validate_fields};
use super::{error, required_attr};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind};
use crate::recipe::{self, Env, RecipeType, TypedExpr};

/// Typed `import` block of a resource on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderImport {
    /// Ownership predicate (`bool`).
    pub owned: TypedExpr,
    /// Ordered refusal rules checked when `owned` holds.
    pub refuses: Vec<ImportRefuse>,
}

/// One `refuse "<name>"` rule inside `import`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRefuse {
    /// Rule name.
    pub name: String,
    /// Refusal trigger (`bool`).
    pub when: TypedExpr,
    /// Human-readable reason (`string`).
    pub reason: TypedExpr,
}

/// Typed `valuation` block of a resource on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderValuation {
    /// Holdings evaluated for mark-to-market accounting.
    pub holdings: Vec<FlowRecipe>,
}

pub(super) fn compile_import(
    arena: &AstArena,
    resource_block: &BlockNode,
    env: &Env,
) -> Result<Option<ProviderImport>, Diagnostic> {
    let mut blocks =
        children(arena, resource_block).filter(|child| child.kind == BlockKind::Import);
    let Some(import_block) = blocks.next() else {
        return Ok(None);
    };
    if let Some(extra) = blocks.next() {
        return Err(error(
            DiagCode::E2105,
            extra.ident_span,
            "resource declares more than one `import` block",
        ));
    }
    validate_fields(arena, import_block, &["owned"])?;
    let owned_id = required_attr(arena, import_block, "owned")?;
    let owned = check_bool(arena, owned_id, env)?;

    let mut refuses = Vec::new();
    let mut seen = BTreeSet::new();
    for child in children(arena, import_block) {
        if child.kind != BlockKind::Refuse {
            return Err(error(
                DiagCode::E1001,
                child.ident_span,
                "unexpected block inside `import` (expected `refuse`)",
            ));
        }
        let name = label(arena, child, 0)?;
        if !seen.insert(name) {
            return Err(error(
                DiagCode::E2105,
                child.ident_span,
                format!("duplicate `refuse` rule `{name}`"),
            ));
        }
        validate_fields(arena, child, &["when", "reason"])?;
        let when = check_bool(arena, required_attr(arena, child, "when")?, env)?;
        let reason = check_text(arena, required_attr(arena, child, "reason")?, env)?;
        refuses.push(ImportRefuse {
            name: String::from(name),
            when,
            reason,
        });
    }
    Ok(Some(ProviderImport { owned, refuses }))
}

pub(super) fn compile_valuation(
    arena: &AstArena,
    resource_block: &BlockNode,
    env: &Env,
) -> Result<Option<ProviderValuation>, Diagnostic> {
    let mut blocks =
        children(arena, resource_block).filter(|child| child.kind == BlockKind::Valuation);
    let Some(val_block) = blocks.next() else {
        return Ok(None);
    };
    if let Some(extra) = blocks.next() {
        return Err(error(
            DiagCode::E2105,
            extra.ident_span,
            "resource declares more than one `valuation` block",
        ));
    }
    validate_fields(arena, val_block, &["holdings"])?;
    let holdings_id = required_attr(arena, val_block, "holdings")?;
    let holdings = compile_flow_list(arena, holdings_id, env, val_block.ident_span)?;
    Ok(Some(ProviderValuation { holdings }))
}

pub(super) fn compile_flow_list(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
    fallback: SourceSpan,
) -> Result<Vec<FlowRecipe>, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3101, fallback, "missing flow list"))?;
    let ExprKind::Array(items) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "expected a list of `{ asset, amount }` flow objects",
        ));
    };
    let mut out = Vec::new();
    for &item_id in arena.expr_list(items) {
        let fields = object_fields(arena, item_id, expr.span)?;
        if let Some((&bad, _)) = fields
            .iter()
            .find(|(key, _)| !matches!(**key, "asset" | "amount"))
        {
            return Err(error(
                DiagCode::E1001,
                expr.span,
                format!("unexpected flow field `{bad}` (expected `asset`, `amount`)"),
            ));
        }
        let asset_id = fields.get("asset").copied().ok_or_else(|| {
            error(
                DiagCode::E1001,
                expr.span,
                "flow object missing required `asset`",
            )
        })?;
        let amount_id = fields.get("amount").copied().ok_or_else(|| {
            error(
                DiagCode::E1001,
                expr.span,
                "flow object missing required `amount`",
            )
        })?;
        let asset = check_asset(arena, asset_id, env)?;
        let amount = check_amount(arena, amount_id, env)?;
        out.push(FlowRecipe { asset, amount });
    }
    Ok(out)
}

pub(super) fn check_bool(arena: &AstArena, id: ExprId, env: &Env) -> Result<TypedExpr, Diagnostic> {
    let expr = recipe::typecheck(&recipe::lower(arena, id)?, env)?;
    if expr.ty != RecipeType::Bool {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            format!("expected `bool`, got `{}`", expr.ty),
        ));
    }
    Ok(expr)
}

pub(super) fn check_text(arena: &AstArena, id: ExprId, env: &Env) -> Result<TypedExpr, Diagnostic> {
    let expr = recipe::typecheck(&recipe::lower(arena, id)?, env)?;
    if expr.ty != RecipeType::Text {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            format!("expected `string`, got `{}`", expr.ty),
        ));
    }
    Ok(expr)
}

pub(super) fn check_asset(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let expr = recipe::typecheck(&recipe::lower(arena, id)?, env)?;
    recipe::coerce(
        expr,
        &RecipeType::Asset(recipe::Provenance::Asset),
        DiagCode::E3101,
    )
}

pub(super) fn check_amount(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let expr = recipe::typecheck(&recipe::lower(arena, id)?, env)?;
    match expr.ty {
        RecipeType::Quantity | RecipeType::Uint => Ok(expr),
        _ => Err(error(
            DiagCode::E3101,
            expr.span,
            format!("expected `quantity` or `uint` amount, got `{}`", expr.ty),
        )),
    }
}

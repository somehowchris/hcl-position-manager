//! Compiles provider `observe.discover` blocks (design §3.3, §5.1, DD-40; PR-37.1).

use std::collections::BTreeSet;

use hpm_domain::{DiagCode, Diagnostic};
use hpm_execution_ir::model::IdentityKind;

use super::action::copy_recipe_type;
use super::resource::{children, validate_fields};
use super::{error, required_attr};
use crate::ast::{AstArena, BlockKind, BlockNode};
use crate::recipe::{self, Env, Node, RecipeType, Site, Slot, TypedExpr};

/// Typed `observe.discover` block returning candidate bound token ids owned or staked by holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDiscover {
    /// Expression evaluating to `list<uint>` using only reads that do not depend on `self.id`.
    pub ids: TypedExpr,
}

/// Compiles the optional `discover { ids = Expr }` child block inside `observe`.
pub(super) fn compile_discover(
    arena: &AstArena,
    observe_block: &BlockNode,
    identity: IdentityKind,
    observe_env: &Env,
    reads_using_self_id: &BTreeSet<String>,
) -> Result<Option<ProviderDiscover>, Diagnostic> {
    let mut blocks = children(arena, observe_block).filter(|c| c.kind == BlockKind::Discover);
    let Some(discover_block) = blocks.next() else {
        return Ok(None);
    };
    if let Some(extra) = blocks.next() {
        return Err(error(
            DiagCode::E2105,
            extra.ident_span,
            "observation declares more than one `discover` block",
        ));
    }
    if identity != IdentityKind::Bound {
        return Err(error(
            DiagCode::E3107,
            discover_block.ident_span,
            "`discover` is only valid on a `bound` resource",
        ));
    }
    validate_fields(arena, discover_block, &["ids"])?;

    // Build a discovery environment that hides `self.id` and any read depending on `self.id`,
    // because discovery executes BEFORE any binding exists (DD-40).
    let mut disc_env = Env::new(Site::Observe);
    disc_env.identity = IdentityKind::Derived;
    disc_env.initial = observe_env.initial;
    disc_env.funding = observe_env.funding;
    for (k, v) in &observe_env.attrs {
        disc_env
            .attrs
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in &observe_env.reads {
        if !reads_using_self_id.contains(k.as_str()) {
            disc_env
                .reads
                .insert(String::from(k.as_str()), copy_recipe_type(v));
        }
    }
    for (k, v) in &observe_env.vars {
        disc_env
            .vars
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for k in &observe_env.contracts {
        disc_env.contracts.insert(String::from(k.as_str()));
    }
    for k in &observe_env.deployments {
        disc_env.deployments.insert(String::from(k.as_str()));
    }

    let ids_attr = required_attr(arena, discover_block, "ids")?;
    let ids = recipe::typecheck(&recipe::lower(arena, ids_attr)?, &disc_env)?;
    let want = RecipeType::List(Box::new(RecipeType::Uint));
    if !ids.ty.fits(&want) {
        return Err(error(
            DiagCode::E3107,
            ids.span,
            format!(
                "`discover.ids` must evaluate to `list<uint>`, got `{}`",
                ids.ty
            ),
        ));
    }
    Ok(Some(ProviderDiscover { ids }))
}

/// Returns true if `expr` references `self.id` or any read listed in `id_reads`.
#[must_use]
pub(super) fn expr_uses_self_id(expr: &TypedExpr, id_reads: &BTreeSet<String>) -> bool {
    match &expr.node {
        Node::Slot(Slot::Id) => true,
        Node::Slot(Slot::Read(name)) => id_reads.contains(name.as_str()),
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            expr_uses_self_id(base, id_reads)
        }
        Node::Index { base, key } => {
            expr_uses_self_id(base, id_reads) || expr_uses_self_id(key, id_reads)
        }
        Node::Binary { lhs, rhs, .. } => {
            expr_uses_self_id(lhs, id_reads) || expr_uses_self_id(rhs, id_reads)
        }
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            expr_uses_self_id(condition, id_reads)
                || expr_uses_self_id(then, id_reads)
                || expr_uses_self_id(otherwise, id_reads)
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            items.iter().any(|item| expr_uses_self_id(item, id_reads))
        }
        Node::Tuple(fields) => fields
            .iter()
            .any(|(_, val)| expr_uses_self_id(val, id_reads)),
        Node::For(comp) => {
            expr_uses_self_id(&comp.collection, id_reads)
                || comp
                    .key
                    .as_ref()
                    .is_some_and(|k| expr_uses_self_id(k, id_reads))
                || expr_uses_self_id(&comp.value, id_reads)
                || comp
                    .filter
                    .as_ref()
                    .is_some_and(|f| expr_uses_self_id(f, id_reads))
        }
        Node::Literal(_) | Node::Slot(_) | Node::Local(_) => false,
    }
}

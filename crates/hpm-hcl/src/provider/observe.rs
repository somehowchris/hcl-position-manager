//! Type-checks the observation side of a provider resource.

use std::collections::{BTreeMap, BTreeSet};

use hpm_domain::{Chain, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{AttrKind, AttrRole};

use super::action::{compile_vars, copy_recipe_type};
use super::resource::{attributes, boolean_attr, children, label, only_block, validate_fields};
use super::{ProviderCall, ProviderNamespaces, ResourceHeader, SchemaField, error, required_attr};
use crate::ast::{
    AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind,
};
use crate::recipe::{self, Env, Node, RecipeType, Site, Slot, TypedExpr};

/// Typed observation for one resource on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderObservation {
    /// Reads in dependency order.
    pub reads: Vec<ProviderRead>,
    /// Observe-scoped `vars` evaluated after `reads`.
    pub vars: Vec<(String, TypedExpr)>,
    /// Predicate that establishes the instance's presence.
    pub present: TypedExpr,
    /// Observed values of target attributes.
    pub state: BTreeMap<String, TypedExpr>,
}

/// One named observation read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRead {
    /// Recipe label referenced by read expressions.
    pub name: String,
    /// Manifest-backed call and pin.
    pub call: ProviderCall,
    /// What to do when execution of the read fails.
    pub requirement: ReadRequirement,
}

/// Whether a failed read blocks an observation.
#[expect(clippy::exhaustive_enums, reason = "closed optional read grammar")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRequirement {
    /// A revert blocks the resource observation.
    Required,
    /// A revert yields an unavailable value.
    Optional,
}

pub(super) fn compile(
    arena: &AstArena,
    block: &BlockNode,
    header: &ResourceHeader,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<(ProviderObservation, Env), Diagnostic> {
    let observe = only_block(arena, block, BlockKind::Observe)?;
    validate_fields(arena, observe, &["present"])?;
    let state = only_block(arena, observe, BlockKind::State)?;
    let mut pending = BTreeMap::new();
    for child in children(arena, observe) {
        match child.kind {
            BlockKind::State | BlockKind::Vars => continue,
            BlockKind::ReadV2 => {}
            BlockKind::Discover | BlockKind::Drift => {
                return Err(error(
                    DiagCode::E1212,
                    child.ident_span,
                    "this observation block requires a later provider pass",
                ));
            }
            _ => {
                return Err(error(
                    DiagCode::E1001,
                    child.ident_span,
                    "unexpected block inside `observe`",
                ));
            }
        }
        validate_read(arena, child)?;
        let name = label(arena, child, 0)?;
        if pending.insert(name, child).is_some() {
            return Err(error(
                DiagCode::E2105,
                child.ident_span,
                format!("read {name} is repeated"),
            ));
        }
    }
    let mut env = namespaces.recipe_env(chain, Site::Observe);
    env.identity = header.spec.identity;
    env.initial = header.spec.initial;
    env.funding = header.spec.funding;
    env.attrs.extend(
        header
            .fields
            .iter()
            .map(|(name, field)| (String::from(name.as_str()), field.recipe_type())),
    );
    let reads = compile_reads(
        arena,
        observe.ident_span,
        namespaces,
        chain,
        &mut env,
        &pending,
    )?;
    let vars = compile_vars(arena, observe, &mut env)?;
    let expr = required_attr(arena, observe, "present")?;
    let present = typed(arena, expr, &env, &RecipeType::Bool)?;
    let state = compile_state(arena, state, header, &env)?;
    Ok((
        ProviderObservation {
            reads,
            vars,
            present,
            state,
        },
        env,
    ))
}

fn validate_read(arena: &AstArena, block: &BlockNode) -> Result<(), Diagnostic> {
    for feature in ["for_each", "owned_ids"] {
        if let Some(attr) = arena.find_attr(block, feature) {
            return Err(error(
                DiagCode::E1212,
                attr.span,
                format!("read {feature} requires the provider discovery pass"),
            ));
        }
    }
    validate_fields(
        arena,
        block,
        &["call", "target", "pin", "optional", "static"],
    )
}

fn compile_reads(
    arena: &AstArena,
    span: SourceSpan,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
    definitions: &BTreeMap<&str, &BlockNode>,
) -> Result<Vec<ProviderRead>, Diagnostic> {
    let mut remaining = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut ready = BTreeSet::new();
    for (&name, &block) in definitions {
        let mut dependencies = BTreeSet::new();
        for attr in attributes(arena, block) {
            read_dependencies(arena, attr.value, &mut dependencies);
        }
        for dependency in &dependencies {
            if !definitions.contains_key(dependency) {
                return Err(error(
                    DiagCode::E2110,
                    block.ident_span,
                    format!("read {name} refers to unknown read {dependency}"),
                ));
            }
            dependents.entry(dependency).or_default().push(name);
        }
        if dependencies.is_empty() {
            ready.insert(name);
        } else {
            remaining.insert(name, dependencies);
        }
    }

    let mut compiled = Vec::with_capacity(definitions.len());
    while let Some(name) = ready.pop_first() {
        let block = definitions.get(name).ok_or_else(|| {
            error(
                DiagCode::E0001,
                span,
                "read disappeared from the parse tree",
            )
        })?;
        let call = namespaces.compile_call(arena, block, chain, env)?;
        let RecipeType::Call(result) = &call.call.ty else {
            return Err(error(
                DiagCode::E3101,
                call.call.span,
                "expected a typed ABI call",
            ));
        };
        env.reads
            .insert(String::from(name), copy_recipe_type(result));
        let requirement = if boolean_attr(arena, block, "optional")? == Some(true) {
            ReadRequirement::Optional
        } else {
            ReadRequirement::Required
        };
        compiled.push(ProviderRead {
            name: String::from(name),
            call,
            requirement,
        });

        if let Some(children) = dependents.remove(name) {
            for child in children {
                if let Some(dependencies) = remaining.get_mut(child) {
                    dependencies.remove(name);
                    if dependencies.is_empty() {
                        remaining.remove(child);
                        ready.insert(child);
                    }
                }
            }
        }
    }
    if let Some((&name, _)) = remaining.first_key_value() {
        return Err(error(
            DiagCode::E4103,
            span,
            format!("read dependency cycle involves {name}"),
        ));
    }
    Ok(compiled)
}

fn compile_state(
    arena: &AstArena,
    block: &BlockNode,
    header: &ResourceHeader,
    env: &Env,
) -> Result<BTreeMap<String, TypedExpr>, Diagnostic> {
    let mut state = BTreeMap::new();
    for attr in attributes(arena, block) {
        let Some((name, kind)) = arena
            .resolve(attr.key)
            .and_then(|name| header.fields.get(name).map(|kind| (name, kind)))
        else {
            return Err(error(
                DiagCode::E2110,
                attr.key_span,
                "state field has no declared schema type",
            ));
        };
        let expr = match kind {
            SchemaField::Quantity { .. } => {
                let checked = recipe::typecheck(&recipe::lower(arena, attr.value)?, env)?;
                match checked.ty {
                    RecipeType::Quantity => checked,
                    RecipeType::Uint
                        if !matches!(checked.node, Node::Slot(Slot::Timestamp | Slot::Number)) =>
                    {
                        checked
                    }
                    _ => {
                        return Err(error(
                            DiagCode::E3101,
                            checked.span,
                            format!(
                                "state quantity field `{name}` expects `quantity` or non-snapshot `uint`, got `{}`",
                                checked.ty
                            ),
                        ));
                    }
                }
            }
            _ => typed(arena, attr.value, env, &kind.recipe_type())?,
        };
        if state.insert(String::from(name), expr).is_some() {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                format!("state field {name} is repeated"),
            ));
        }
    }
    for (name, spec) in &header.spec.attrs {
        // Optional targets and term-computed attributes (whose observed value comes from drift)
        // are not required in `observe.state`.
        if spec.role == AttrRole::Target
            && spec.required
            && !matches!(spec.kind, AttrKind::Term)
            && !state.contains_key(name.as_str())
        {
            return Err(error(
                DiagCode::E2110,
                block.ident_span,
                format!("observation is missing target {name}"),
            ));
        }
    }
    Ok(state)
}

fn typed(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
    want: &RecipeType,
) -> Result<TypedExpr, Diagnostic> {
    let expr = recipe::typecheck(&recipe::lower(arena, id)?, env)?;
    if !expr.ty.fits(want) {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            format!("expected {want}, got {}", expr.ty),
        ));
    }
    Ok(expr)
}

fn read_dependencies<'a>(arena: &'a AstArena, id: ExprId, names: &mut BTreeSet<&'a str>) {
    let Some(expr) = arena.get_expr(id) else {
        return;
    };
    match expr.kind {
        ExprKind::Traversal { root, ops } => {
            let steps = arena.traversal_ops(ops);
            if let Some(root) = arena.get_expr(root)
                && let ExprKind::Var(symbol) = root.kind
                && arena.resolve(symbol) == Some("read")
                && let Some(step) = steps.first()
                && let TraversalOpKind::GetAttr(field) = step.kind
                && let Some(name) = arena.resolve(field)
            {
                names.insert(name);
            } else {
                read_dependencies(arena, root, names);
            }
            for step in steps {
                if let TraversalOpKind::Index(key) = step.kind {
                    read_dependencies(arena, key, names);
                }
            }
        }
        ExprKind::Array(elements)
        | ExprKind::FuncCall { args: elements, .. }
        | ExprKind::TemplateParts(elements) => {
            for &element in arena.expr_list(elements) {
                read_dependencies(arena, element, names);
            }
        }
        ExprKind::Object(fields) => {
            for field in arena.object_entries(fields) {
                if let ObjectKeyKind::Expr(key) = field.key {
                    read_dependencies(arena, key, names);
                }
                read_dependencies(arena, field.value, names);
            }
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            for subexpression in [cond, then_expr, else_expr] {
                read_dependencies(arena, subexpression, names);
            }
        }
        ExprKind::Unary { expr, .. } => read_dependencies(arena, expr, names),
        ExprKind::Binary { lhs, rhs, .. } => {
            read_dependencies(arena, lhs, names);
            read_dependencies(arena, rhs, names);
        }
        ExprKind::ForExpr {
            collection,
            key_expr,
            value_expr,
            cond,
            ..
        } => {
            for subexpression in [Some(collection), key_expr, Some(value_expr), cond]
                .into_iter()
                .flatten()
            {
                read_dependencies(arena, subexpression, names);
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

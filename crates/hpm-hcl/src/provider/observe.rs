//! Type-checks the observation side of a provider resource (`read`, `owned_ids`, `for_each`,
//! `vars`, `present`, `state`, and `discover`; design §3.3, §5.1, PR-16, PR-37.1).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::Address;
use hpm_domain::{Chain, ContractId, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{AttrKind, AttrRole};

use super::action::copy_recipe_type;
use super::discover::{ProviderDiscover, compile_discover, expr_uses_self_id};
use super::receipt::resolve_contract_or_deployment;
use super::resource::{attributes, boolean_attr, children, label, only_block, validate_fields};
use super::{
    ProviderCall, ProviderNamespaces, ProviderPin, ResourceHeader, SchemaField, error,
    required_attr,
};
use crate::ast::{
    AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind, TraversalOpKind,
};
use crate::recipe::{self, Env, Node, RecipeType, Site, Slot, TypedExpr};

/// Typed observation for one resource on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderObservation {
    /// Reads in dependency order.
    pub reads: Vec<ProviderRead>,
    /// Observe-scoped `vars` in dependency order.
    pub vars: Vec<(String, TypedExpr)>,
    /// Names of `vars` whose evaluation depends on `self.id` (skipped when unbound).
    pub vars_using_self_id: BTreeSet<String>,
    /// Predicate that establishes the instance's presence.
    pub present: TypedExpr,
    /// Observed values of target attributes.
    pub state: BTreeMap<String, TypedExpr>,
    /// Optional `discover` expression returning candidate ids for bound resources (DD-40).
    pub discover: Option<ProviderDiscover>,
}

/// What a provider `read` executes.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed provider read kinds: ABI view call or ERC-721 owned_ids scan"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderReadKind {
    /// Standard manifest-backed view/static ABI call.
    Call(Box<ProviderCall>),
    /// ERC-721 `Transfer(*, holder, id)` + `ownerOf(id)` discovery scan on a manifest collection.
    OwnedIds {
        /// Manifest contract id of the ERC-721 collection.
        contract_id: ContractId,
        /// Collection address on this chain.
        collection: Address,
        /// First block to scan from (`contract.first_block.unwrap_or(0)`).
        first_block: u64,
    },
}

/// One named observation read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderRead {
    /// Recipe label referenced by `read.<name>`.
    pub name: String,
    /// ABI call or ERC-721 `owned_ids` scan.
    pub kind: ProviderReadKind,
    /// Optional `for_each` collection expression expanding this read into `ReadEntry::Keyed`.
    pub for_each: Option<TypedExpr>,
    /// What to do when execution of the read fails.
    pub requirement: ReadRequirement,
    /// Whether this read (transitively) depends on `self.id` and must be skipped when unbound.
    pub uses_self_id: bool,
}

impl ProviderRead {
    /// Returns the underlying ABI [`ProviderCall`], if this read is a call read.
    #[must_use]
    pub const fn call(&self) -> Option<&ProviderCall> {
        match &self.kind {
            ProviderReadKind::Call(call) => Some(call),
            ProviderReadKind::OwnedIds { .. } => None,
        }
    }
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

    let mut pending_reads = BTreeMap::new();
    let mut pending_vars: Vec<(&str, ExprId, SourceSpan)> = Vec::new();
    let mut seen_vars = BTreeSet::new();

    for child in children(arena, observe) {
        match child.kind {
            BlockKind::State | BlockKind::Discover => {}
            BlockKind::Vars => {
                for attr in attributes(arena, child) {
                    let name = arena
                        .resolve(attr.key)
                        .ok_or_else(|| error(DiagCode::E3101, attr.key_span, "invalid var name"))?;
                    if !seen_vars.insert(name) {
                        return Err(error(
                            DiagCode::E2105,
                            attr.key_span,
                            format!("duplicate `vars` binding `{name}`"),
                        ));
                    }
                    pending_vars.push((name, attr.value, attr.key_span));
                }
            }
            BlockKind::ReadV2 => {
                validate_read(arena, child)?;
                let name = label(arena, child, 0)?;
                if pending_reads.insert(name, child).is_some() {
                    return Err(error(
                        DiagCode::E2105,
                        child.ident_span,
                        format!("read {name} is repeated"),
                    ));
                }
            }
            BlockKind::Drift => {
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

    let (reads, vars, reads_using_self_id, vars_using_self_id) = compile_reads_and_vars(
        arena,
        observe.ident_span,
        namespaces,
        chain,
        &mut env,
        &pending_reads,
        &pending_vars,
    )?;

    let discover = compile_discover(
        arena,
        observe,
        header.spec.identity,
        &env,
        &reads_using_self_id,
    )?;
    let expr = required_attr(arena, observe, "present")?;
    let present = typed(arena, expr, &env, &RecipeType::Bool)?;
    let state = compile_state(arena, state, header, &env)?;

    Ok((
        ProviderObservation {
            reads,
            vars,
            vars_using_self_id,
            present,
            state,
            discover,
        },
        env,
    ))
}

fn validate_read(arena: &AstArena, block: &BlockNode) -> Result<(), Diagnostic> {
    validate_fields(
        arena,
        block,
        &[
            "call",
            "owned_ids",
            "target",
            "pin",
            "for_each",
            "optional",
            "static",
        ],
    )?;
    let has_call = arena.find_attr(block, "call").is_some();
    let has_owned = arena.find_attr(block, "owned_ids").is_some();
    if has_call == has_owned {
        return Err(error(
            DiagCode::E1001,
            block.ident_span,
            "provider `read` requires exactly one of `call` or `owned_ids`",
        ));
    }
    if has_owned {
        for forbidden in ["target", "pin", "for_each", "static"] {
            if let Some(attr) = arena.find_attr(block, forbidden) {
                return Err(error(
                    DiagCode::E3107,
                    attr.span,
                    format!("`owned_ids` read cannot declare `{forbidden}`"),
                ));
            }
        }
    }
    Ok(())
}

type ReadsAndVars = (
    Vec<ProviderRead>,
    Vec<(String, TypedExpr)>,
    BTreeSet<String>,
    BTreeSet<String>,
);

type VarDepEntry<'a> = (ExprId, SourceSpan, BTreeSet<&'a str>, BTreeSet<&'a str>);

#[expect(
    clippy::too_many_lines,
    reason = "topological dependency scheduler across interleaved observe reads and vars"
)]
fn compile_reads_and_vars(
    arena: &AstArena,
    span: SourceSpan,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
    read_defs: &BTreeMap<&str, &BlockNode>,
    var_defs: &[(&str, ExprId, SourceSpan)],
) -> Result<ReadsAndVars, Diagnostic> {
    let var_names: BTreeSet<&str> = var_defs.iter().map(|(n, _, _)| *n).collect();

    // Collect read & var dependencies for every read and var, validating unknown references.
    let mut pending_read_deps: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
    for (&name, &block) in read_defs {
        let mut r_deps = BTreeSet::new();
        let mut v_deps = BTreeSet::new();
        for attr in attributes(arena, block) {
            collect_deps(arena, attr.value, &mut r_deps, &mut v_deps);
        }
        for dep in &r_deps {
            if !read_defs.contains_key(dep) {
                return Err(error(
                    DiagCode::E2110,
                    block.ident_span,
                    format!("read {name} refers to unknown read {dep}"),
                ));
            }
        }
        for dep in &v_deps {
            if !var_names.contains(dep) {
                return Err(error(
                    DiagCode::E2110,
                    block.ident_span,
                    format!("read {name} refers to unknown var {dep}"),
                ));
            }
        }
        pending_read_deps.insert(name, (r_deps, v_deps));
    }

    let mut pending_var_deps: BTreeMap<&str, VarDepEntry<'_>> = BTreeMap::new();
    for &(name, expr_id, var_span) in var_defs {
        let mut r_deps = BTreeSet::new();
        let mut v_deps = BTreeSet::new();
        collect_deps(arena, expr_id, &mut r_deps, &mut v_deps);
        for dep in &r_deps {
            if !read_defs.contains_key(dep) {
                return Err(error(
                    DiagCode::E2110,
                    var_span,
                    format!("var {name} refers to unknown read {dep}"),
                ));
            }
        }
        for dep in &v_deps {
            if !var_names.contains(dep) {
                return Err(error(
                    DiagCode::E2110,
                    var_span,
                    format!("var {name} refers to unknown var {dep}"),
                ));
            }
        }
        pending_var_deps.insert(name, (expr_id, var_span, r_deps, v_deps));
    }

    let mut compiled_reads = Vec::with_capacity(read_defs.len());
    let mut compiled_vars = Vec::with_capacity(var_defs.len());
    let mut reads_using_self_id: BTreeSet<String> = BTreeSet::new();
    let mut vars_using_self_id: BTreeSet<String> = BTreeSet::new();

    while !pending_read_deps.is_empty() || !pending_var_deps.is_empty() {
        let mut progressed = false;

        // Compile all ready reads in canonical name order.
        let ready_reads: Vec<&str> = pending_read_deps
            .iter()
            .filter(|(_, (r, v))| {
                r.iter().all(|d| env.reads.contains_key(*d))
                    && v.iter().all(|d| env.vars.contains_key(*d))
            })
            .map(|(&name, _)| name)
            .collect();

        for name in ready_reads {
            pending_read_deps.remove(name);
            let block = read_defs.get(name).ok_or_else(|| {
                error(
                    DiagCode::E0001,
                    span,
                    "read disappeared from the parse tree",
                )
            })?;
            let read = compile_one_read(
                arena,
                block,
                name,
                namespaces,
                chain,
                env,
                &reads_using_self_id,
                &vars_using_self_id,
            )?;
            if read.uses_self_id {
                reads_using_self_id.insert(String::from(name));
            }
            compiled_reads.push(read);
            progressed = true;
        }

        // Compile all ready vars in declaration order.
        let ready_vars: Vec<&str> = var_defs
            .iter()
            .map(|(n, _, _)| *n)
            .filter(|name| {
                pending_var_deps.get(name).is_some_and(|(_, _, r, v)| {
                    r.iter().all(|d| env.reads.contains_key(*d))
                        && v.iter().all(|d| env.vars.contains_key(*d))
                })
            })
            .collect();

        for name in ready_vars {
            let Some((expr_id, _, _, _)) = pending_var_deps.remove(name) else {
                continue;
            };
            let expr = recipe::typecheck(&recipe::lower(arena, expr_id)?, env)?;
            let uses_id =
                expr_uses_self_id_or_var(&expr, &reads_using_self_id, &vars_using_self_id);
            if uses_id {
                vars_using_self_id.insert(String::from(name));
            }
            env.vars
                .insert(String::from(name), copy_recipe_type(&expr.ty));
            compiled_vars.push((String::from(name), expr));
            progressed = true;
        }

        if !progressed {
            let cycle_name = pending_read_deps
                .keys()
                .next()
                .or_else(|| pending_var_deps.keys().next())
                .copied()
                .unwrap_or("unknown");
            return Err(error(
                DiagCode::E4103,
                span,
                format!("read/vars dependency cycle involves `{cycle_name}`"),
            ));
        }
    }

    Ok((
        compiled_reads,
        compiled_vars,
        reads_using_self_id,
        vars_using_self_id,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "compiles one observe read (call, for_each, or owned_ids) updating env"
)]
fn compile_one_read(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
    reads_using_self_id: &BTreeSet<String>,
    vars_using_self_id: &BTreeSet<String>,
) -> Result<ProviderRead, Diagnostic> {
    let requirement = if boolean_attr(arena, block, "optional")? == Some(true) {
        ReadRequirement::Optional
    } else {
        ReadRequirement::Required
    };

    if let Some(owned_attr) = arena.find_attr(block, "owned_ids") {
        return compile_owned_ids_read(
            arena,
            owned_attr.value,
            owned_attr.span,
            name,
            requirement,
            namespaces,
            chain,
            env,
        );
    }

    if let Some(fe_attr) = arena.find_attr(block, "for_each") {
        let fe_expr = recipe::typecheck(&recipe::lower(arena, fe_attr.value)?, env)?;
        let elem_ty = match &fe_expr.ty {
            RecipeType::List(item) | RecipeType::Map(_, item) => copy_recipe_type(item),
            other => {
                return Err(error(
                    DiagCode::E3107,
                    fe_expr.span,
                    format!("`read.for_each` expects a list or map, got `{other}`"),
                ));
            }
        };
        let mut loop_env = copy_env_with_each(env, elem_ty);
        let call = namespaces.compile_call(arena, block, chain, &loop_env)?;
        loop_env.each = None;
        let RecipeType::Call(result) = &call.call.ty else {
            return Err(error(
                DiagCode::E3101,
                call.call.span,
                "expected a typed ABI call",
            ));
        };
        let uses_self_id =
            expr_uses_self_id_or_var(&fe_expr, reads_using_self_id, vars_using_self_id)
                || expr_uses_self_id_or_var(&call.call, reads_using_self_id, vars_using_self_id)
                || call.target.as_ref().is_some_and(|t| {
                    expr_uses_self_id_or_var(t, reads_using_self_id, vars_using_self_id)
                })
                || pin_uses_self_id(&call.pin, reads_using_self_id, vars_using_self_id);
        env.reads.insert(
            String::from(name),
            RecipeType::Map(
                Box::new(RecipeType::Text),
                Box::new(copy_recipe_type(result)),
            ),
        );
        return Ok(ProviderRead {
            name: String::from(name),
            kind: ProviderReadKind::Call(Box::new(call)),
            for_each: Some(fe_expr),
            requirement,
            uses_self_id,
        });
    }

    let call = namespaces.compile_call(arena, block, chain, env)?;
    let RecipeType::Call(result) = &call.call.ty else {
        return Err(error(
            DiagCode::E3101,
            call.call.span,
            "expected a typed ABI call",
        ));
    };
    let uses_self_id =
        expr_uses_self_id_or_var(&call.call, reads_using_self_id, vars_using_self_id)
            || call.target.as_ref().is_some_and(|t| {
                expr_uses_self_id_or_var(t, reads_using_self_id, vars_using_self_id)
            })
            || pin_uses_self_id(&call.pin, reads_using_self_id, vars_using_self_id);
    env.reads
        .insert(String::from(name), copy_recipe_type(result));
    Ok(ProviderRead {
        name: String::from(name),
        kind: ProviderReadKind::Call(Box::new(call)),
        for_each: None,
        requirement,
        uses_self_id,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "compiles an ERC-721 owned_ids discovery read against manifest collection"
)]
fn compile_owned_ids_read(
    arena: &AstArena,
    value: ExprId,
    span: SourceSpan,
    name: &str,
    requirement: ReadRequirement,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
) -> Result<ProviderRead, Diagnostic> {
    let (contract_id, collection) =
        resolve_contract_or_deployment(arena, value, namespaces, chain, span)?;
    let contract = namespaces
        .contract_by_id(&contract_id, chain)
        .ok_or_else(|| {
            error(
                DiagCode::E3106,
                span,
                "owned_ids contract missing from namespaces",
            )
        })?;
    let has_owner_of = contract.abi_ref().functions().any(|f| {
        f.name == "ownerOf"
            && f.inputs.len() == 1
            && f.inputs.first().is_some_and(|i| i.ty == "uint256")
    });
    if !has_owner_of {
        return Err(error(
            DiagCode::E3102,
            span,
            "`owned_ids` contract ABI must expose `ownerOf(uint256)`",
        ));
    }
    let first_block = contract.first_block.unwrap_or(0);
    env.reads.insert(
        String::from(name),
        RecipeType::List(Box::new(RecipeType::Uint)),
    );
    Ok(ProviderRead {
        name: String::from(name),
        kind: ProviderReadKind::OwnedIds {
            contract_id,
            collection,
            first_block,
        },
        for_each: None,
        requirement,
        uses_self_id: false,
    })
}

fn pin_uses_self_id(
    pin: &ProviderPin,
    id_reads: &BTreeSet<String>,
    id_vars: &BTreeSet<String>,
) -> bool {
    match pin {
        ProviderPin::AttestedBy(expr) => expr_uses_self_id_or_var(expr, id_reads, id_vars),
        ProviderPin::ManifestExpr(expr) | ProviderPin::CloneOfExpr(expr) => {
            expr_uses_self_id_or_var(expr, id_reads, id_vars)
        }
        ProviderPin::Manifest { .. }
        | ProviderPin::CloneOf { .. }
        | ProviderPin::Observed
        | ProviderPin::B20 => false,
    }
}

fn copy_env_with_each(env: &Env, each_ty: RecipeType) -> Env {
    let mut out = Env::new(Site::Observe);
    out.identity = env.identity;
    out.initial = env.initial;
    out.funding = env.funding;
    for (k, v) in &env.attrs {
        out.attrs
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in &env.reads {
        out.reads
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in &env.vars {
        out.vars
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for k in &env.contracts {
        out.contracts.insert(String::from(k.as_str()));
    }
    for k in &env.deployments {
        out.deployments.insert(String::from(k.as_str()));
    }
    out.each = Some(each_ty);
    out
}

fn expr_uses_self_id_or_var(
    expr: &TypedExpr,
    id_reads: &BTreeSet<String>,
    id_vars: &BTreeSet<String>,
) -> bool {
    if expr_uses_self_id(expr, id_reads) {
        return true;
    }
    match &expr.node {
        Node::Slot(Slot::Var(name)) => id_vars.contains(name.as_str()),
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            expr_uses_self_id_or_var(base, id_reads, id_vars)
        }
        Node::Index { base, key } => {
            expr_uses_self_id_or_var(base, id_reads, id_vars)
                || expr_uses_self_id_or_var(key, id_reads, id_vars)
        }
        Node::Binary { lhs, rhs, .. } => {
            expr_uses_self_id_or_var(lhs, id_reads, id_vars)
                || expr_uses_self_id_or_var(rhs, id_reads, id_vars)
        }
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            expr_uses_self_id_or_var(condition, id_reads, id_vars)
                || expr_uses_self_id_or_var(then, id_reads, id_vars)
                || expr_uses_self_id_or_var(otherwise, id_reads, id_vars)
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            items
                .iter()
                .any(|item| expr_uses_self_id_or_var(item, id_reads, id_vars))
        }
        Node::Tuple(fields) => fields
            .iter()
            .any(|(_, val)| expr_uses_self_id_or_var(val, id_reads, id_vars)),
        Node::For(comp) => {
            expr_uses_self_id_or_var(&comp.collection, id_reads, id_vars)
                || comp
                    .key
                    .as_ref()
                    .is_some_and(|k| expr_uses_self_id_or_var(k, id_reads, id_vars))
                || expr_uses_self_id_or_var(&comp.value, id_reads, id_vars)
                || comp
                    .filter
                    .as_ref()
                    .is_some_and(|f| expr_uses_self_id_or_var(f, id_reads, id_vars))
        }
        Node::Literal(_) | Node::Slot(_) | Node::Local(_) => false,
    }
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

fn collect_deps<'a>(
    arena: &'a AstArena,
    id: ExprId,
    reads: &mut BTreeSet<&'a str>,
    vars: &mut BTreeSet<&'a str>,
) {
    let Some(expr) = arena.get_expr(id) else {
        return;
    };
    match expr.kind {
        ExprKind::Traversal { root, ops } => {
            let steps = arena.traversal_ops(ops);
            if let Some(root) = arena.get_expr(root)
                && let ExprKind::Var(symbol) = root.kind
                && let Some(root_name) = arena.resolve(symbol)
                && let Some(step) = steps.first()
                && let TraversalOpKind::GetAttr(field) = step.kind
                && let Some(name) = arena.resolve(field)
            {
                if root_name == "read" {
                    reads.insert(name);
                } else if root_name == "vars" {
                    vars.insert(name);
                }
            } else {
                collect_deps(arena, root, reads, vars);
            }
            for step in steps {
                if let TraversalOpKind::Index(key) = step.kind {
                    collect_deps(arena, key, reads, vars);
                }
            }
        }
        ExprKind::Array(elements)
        | ExprKind::FuncCall { args: elements, .. }
        | ExprKind::TemplateParts(elements) => {
            for &element in arena.expr_list(elements) {
                collect_deps(arena, element, reads, vars);
            }
        }
        ExprKind::Object(fields) => {
            for field in arena.object_entries(fields) {
                if let ObjectKeyKind::Expr(key) = field.key {
                    collect_deps(arena, key, reads, vars);
                }
                collect_deps(arena, field.value, reads, vars);
            }
        }
        ExprKind::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            for subexpression in [cond, then_expr, else_expr] {
                collect_deps(arena, subexpression, reads, vars);
            }
        }
        ExprKind::Unary { expr, .. } => collect_deps(arena, expr, reads, vars),
        ExprKind::Binary { lhs, rhs, .. } => {
            collect_deps(arena, lhs, reads, vars);
            collect_deps(arena, rhs, reads, vars);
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
                collect_deps(arena, subexpression, reads, vars);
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

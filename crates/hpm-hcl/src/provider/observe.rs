//! Type-checks the observation side of a provider resource (`read`, `owned_ids`, `for_each`,
//! `vars`, `present`, `state`, and `discover`; design §3.3, §5.1, PR-16, PR-37.1).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use alloy_primitives::Address;
use hpm_domain::{Chain, ContractId, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{AttrKind, AttrRole, IdentityKind};

use super::action::copy_recipe_type;
use super::discover::{ProviderDiscover, compile_discover, expr_uses_self_id};
use super::namespaces::RecipeEnvs;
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

pub(super) fn compile<'a>(
    arena: &AstArena,
    block: &BlockNode,
    header: &ResourceHeader,
    envs: &'a mut RecipeEnvs<'_>,
    chain: Chain,
) -> Result<(ProviderObservation, &'a Env), Diagnostic> {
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

    let namespaces = envs.namespaces;
    let env = envs.start(chain, Site::Observe);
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
        env,
        &pending_reads,
        &pending_vars,
    )?;

    let discover = compile_discover(
        arena,
        observe,
        header.spec.identity,
        env,
        &reads_using_self_id,
    )?;
    let expr = required_attr(arena, observe, "present")?;
    let present = typed(arena, expr, env, &RecipeType::Bool)?;
    let state = compile_state(arena, state, header, env)?;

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

/// Compact reverse-dependency adjacency graph for Kahn's wave scheduling over `0..read_count`
/// (canonical `BTreeMap` read-name order) and `read_count..(read_count + var_count)` (`var_defs`
/// declaration order).
struct ObserveDepGraph {
    read_count: usize,
    in_degree: Vec<usize>,
    dep_head: Vec<usize>,
    dep_edges: Vec<(usize, usize)>,
}

impl ObserveDepGraph {
    fn new(read_count: usize, var_count: usize) -> Self {
        let total = read_count.saturating_add(var_count);
        Self {
            read_count,
            in_degree: vec![0usize; total],
            dep_head: vec![usize::MAX; total],
            dep_edges: Vec::new(),
        }
    }

    fn add_edge(&mut self, dependency: usize, dependent: usize) {
        let edge_idx = self.dep_edges.len();
        if let Some(head) = self.dep_head.get_mut(dependency) {
            self.dep_edges.push((dependent, *head));
            *head = edge_idx;
        }
        if let Some(deg) = self.in_degree.get_mut(dependent) {
            *deg = deg.saturating_add(1);
        }
    }

    fn unlock_dependents(
        &mut self,
        completed: usize,
        ready_reads: &mut Vec<usize>,
        ready_vars: &mut Vec<usize>,
    ) {
        let mut edge_idx = self.dep_head.get(completed).copied().unwrap_or(usize::MAX);
        while let Some(&(dependent, next_edge)) = self.dep_edges.get(edge_idx) {
            if let Some(deg) = self.in_degree.get_mut(dependent) {
                *deg = deg.saturating_sub(1);
                if *deg == 0 {
                    if dependent < self.read_count {
                        ready_reads.push(dependent);
                    } else {
                        ready_vars.push(dependent.saturating_sub(self.read_count));
                    }
                }
            }
            edge_idx = next_edge;
        }
    }

    fn first_cycle_name<'a>(
        &self,
        read_entries: &[(&'a str, &BlockNode)],
        var_defs: &[(&'a str, ExprId, SourceSpan)],
    ) -> &'a str {
        if let Some(name) = read_entries
            .iter()
            .enumerate()
            .find_map(|(r_id, &(name, _))| {
                self.in_degree
                    .get(r_id)
                    .is_some_and(|&deg| deg > 0)
                    .then_some(name)
            })
        {
            return name;
        }
        var_defs
            .iter()
            .enumerate()
            .filter_map(|(v_id, &(name, _, _))| {
                self.in_degree
                    .get(self.read_count.saturating_add(v_id))
                    .is_some_and(|&deg| deg > 0)
                    .then_some(name)
            })
            .min()
            .unwrap_or("unknown")
    }
}

fn dedup_sorted(deps: &mut Vec<&str>) {
    if deps.len() > 1 {
        deps.sort_unstable();
        deps.dedup();
    }
}

fn build_observe_dep_graph<'a>(
    arena: &'a AstArena,
    env: &Env,
    read_entries: &[(&'a str, &BlockNode)],
    var_defs: &[(&'a str, ExprId, SourceSpan)],
) -> Result<(ObserveDepGraph, Vec<usize>, Vec<usize>), Diagnostic> {
    let read_count = read_entries.len();
    let var_count = var_defs.len();
    let mut read_lookup: HashMap<&'a str, usize> = HashMap::with_capacity(read_count);
    for (r_id, &(name, _)) in read_entries.iter().enumerate() {
        read_lookup.insert(name, r_id);
    }
    let mut var_lookup: HashMap<&'a str, usize> = HashMap::with_capacity(var_count);
    for (v_id, &(name, _, _)) in var_defs.iter().enumerate() {
        var_lookup.insert(name, v_id);
    }

    let mut graph = ObserveDepGraph::new(read_count, var_count);
    let mut r_deps: Vec<&'a str> = Vec::new();
    let mut v_deps: Vec<&'a str> = Vec::new();

    for (r_id, &(name, block)) in read_entries.iter().enumerate() {
        r_deps.clear();
        v_deps.clear();
        for attr in attributes(arena, block) {
            collect_deps(arena, attr.value, &mut r_deps, &mut v_deps);
        }
        dedup_sorted(&mut r_deps);
        dedup_sorted(&mut v_deps);
        for &dep in &r_deps {
            let Some(&dep_r_id) = read_lookup.get(dep) else {
                return Err(error(
                    DiagCode::E2110,
                    block.ident_span,
                    format!("read {name} refers to unknown read {dep}"),
                ));
            };
            if !env.reads.contains_key(dep) {
                graph.add_edge(dep_r_id, r_id);
            }
        }
        for &dep in &v_deps {
            let Some(&dep_v_id) = var_lookup.get(dep) else {
                return Err(error(
                    DiagCode::E2110,
                    block.ident_span,
                    format!("read {name} refers to unknown var {dep}"),
                ));
            };
            if !env.vars.contains_key(dep) {
                graph.add_edge(read_count.saturating_add(dep_v_id), r_id);
            }
        }
    }

    for (v_id, &(name, expr_id, var_span)) in var_defs.iter().enumerate() {
        r_deps.clear();
        v_deps.clear();
        collect_deps(arena, expr_id, &mut r_deps, &mut v_deps);
        dedup_sorted(&mut r_deps);
        dedup_sorted(&mut v_deps);
        let var_node = read_count.saturating_add(v_id);
        for &dep in &r_deps {
            let Some(&dep_r_id) = read_lookup.get(dep) else {
                return Err(error(
                    DiagCode::E2110,
                    var_span,
                    format!("var {name} refers to unknown read {dep}"),
                ));
            };
            if !env.reads.contains_key(dep) {
                graph.add_edge(dep_r_id, var_node);
            }
        }
        for &dep in &v_deps {
            let Some(&dep_v_id) = var_lookup.get(dep) else {
                return Err(error(
                    DiagCode::E2110,
                    var_span,
                    format!("var {name} refers to unknown var {dep}"),
                ));
            };
            if !env.vars.contains_key(dep) {
                graph.add_edge(read_count.saturating_add(dep_v_id), var_node);
            }
        }
    }

    let mut ready_reads = Vec::new();
    for r_id in 0..read_count {
        if graph.in_degree.get(r_id).copied() == Some(0) {
            ready_reads.push(r_id);
        }
    }
    let mut ready_vars = Vec::new();
    for v_id in 0..var_count {
        if graph
            .in_degree
            .get(read_count.saturating_add(v_id))
            .copied()
            == Some(0)
        {
            ready_vars.push(v_id);
        }
    }

    Ok((graph, ready_reads, ready_vars))
}

fn compile_reads_and_vars(
    arena: &AstArena,
    span: SourceSpan,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
    read_defs: &BTreeMap<&str, &BlockNode>,
    var_defs: &[(&str, ExprId, SourceSpan)],
) -> Result<ReadsAndVars, Diagnostic> {
    if read_defs.is_empty() && var_defs.is_empty() {
        return Ok((Vec::new(), Vec::new(), BTreeSet::new(), BTreeSet::new()));
    }

    let read_entries: Vec<(&str, &BlockNode)> = read_defs
        .iter()
        .map(|(&name, &block)| (name, block))
        .collect();
    let read_count = read_entries.len();
    let var_count = var_defs.len();
    let (mut graph, mut ready_reads, mut ready_vars) =
        build_observe_dep_graph(arena, env, &read_entries, var_defs)?;

    let mut compiled_reads = Vec::with_capacity(read_count);
    let mut compiled_vars = Vec::with_capacity(var_count);
    let mut reads_using_self_id: BTreeSet<String> = BTreeSet::new();
    let mut vars_using_self_id: BTreeSet<String> = BTreeSet::new();
    let mut wave_reads: Vec<usize> = Vec::new();
    let mut wave_vars: Vec<usize> = Vec::new();

    while !ready_reads.is_empty() || !ready_vars.is_empty() {
        // Compile all currently ready reads in canonical name order; newly unlocked reads defer
        // to the next wave while newly unlocked vars join step 2 of this wave.
        wave_reads.clear();
        std::mem::swap(&mut wave_reads, &mut ready_reads);
        if wave_reads.len() > 1 {
            wave_reads.sort_unstable();
        }
        for &r_id in &wave_reads {
            let &(name, block) = read_entries.get(r_id).ok_or_else(|| {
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
            graph.unlock_dependents(r_id, &mut ready_reads, &mut ready_vars);
        }

        // Compile all ready vars in declaration order (including vars unlocked by reads above);
        // newly unlocked reads and vars defer to the next wave.
        wave_vars.clear();
        std::mem::swap(&mut wave_vars, &mut ready_vars);
        if wave_vars.len() > 1 {
            wave_vars.sort_unstable();
        }
        for &v_id in &wave_vars {
            let Some(&(name, expr_id, _)) = var_defs.get(v_id) else {
                continue;
            };
            let expr = recipe::typecheck(&recipe::lower(arena, expr_id)?, env)?;
            let uses_id = env.identity == IdentityKind::Bound
                && expr_uses_self_id_or_var(&expr, &reads_using_self_id, &vars_using_self_id);
            if uses_id {
                vars_using_self_id.insert(String::from(name));
            }
            env.vars
                .insert(String::from(name), copy_recipe_type(&expr.ty));
            compiled_vars.push((String::from(name), expr));
            graph.unlock_dependents(
                read_count.saturating_add(v_id),
                &mut ready_reads,
                &mut ready_vars,
            );
        }
    }

    if compiled_reads.len() < read_count || compiled_vars.len() < var_count {
        let cycle_name = graph.first_cycle_name(&read_entries, var_defs);
        return Err(error(
            DiagCode::E4103,
            span,
            format!("read/vars dependency cycle involves `{cycle_name}`"),
        ));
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
        let prev_each = env.each.replace(elem_ty);
        let call_res = namespaces.compile_call(arena, block, chain, env);
        env.each = prev_each;
        let call = call_res?;
        let RecipeType::Call(result) = &call.call.ty else {
            return Err(error(
                DiagCode::E3101,
                call.call.span,
                "expected a typed ABI call",
            ));
        };
        let uses_self_id = env.identity == IdentityKind::Bound
            && (expr_uses_self_id_or_var(&fe_expr, reads_using_self_id, vars_using_self_id)
                || expr_uses_self_id_or_var(&call.call, reads_using_self_id, vars_using_self_id)
                || call.target.as_ref().is_some_and(|t| {
                    expr_uses_self_id_or_var(t, reads_using_self_id, vars_using_self_id)
                })
                || pin_uses_self_id(&call.pin, reads_using_self_id, vars_using_self_id));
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
    let uses_self_id = env.identity == IdentityKind::Bound
        && (expr_uses_self_id_or_var(&call.call, reads_using_self_id, vars_using_self_id)
            || call.target.as_ref().is_some_and(|t| {
                expr_uses_self_id_or_var(t, reads_using_self_id, vars_using_self_id)
            })
            || pin_uses_self_id(&call.pin, reads_using_self_id, vars_using_self_id));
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

fn expr_uses_self_id_or_var(
    expr: &TypedExpr,
    id_reads: &BTreeSet<String>,
    id_vars: &BTreeSet<String>,
) -> bool {
    if id_vars.is_empty() {
        return expr_uses_self_id(expr, id_reads);
    }
    expr_uses_self_id_or_var_single_pass(expr, id_reads, id_vars)
}

fn expr_uses_self_id_or_var_single_pass(
    expr: &TypedExpr,
    id_reads: &BTreeSet<String>,
    id_vars: &BTreeSet<String>,
) -> bool {
    match &expr.node {
        Node::Slot(Slot::Id) => true,
        Node::Slot(Slot::Read(name)) => !id_reads.is_empty() && id_reads.contains(name.as_str()),
        Node::Slot(Slot::Var(name)) => id_vars.contains(name.as_str()),
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            expr_uses_self_id_or_var_single_pass(base, id_reads, id_vars)
        }
        Node::Index { base, key } => {
            expr_uses_self_id_or_var_single_pass(base, id_reads, id_vars)
                || expr_uses_self_id_or_var_single_pass(key, id_reads, id_vars)
        }
        Node::Binary { lhs, rhs, .. } => {
            expr_uses_self_id_or_var_single_pass(lhs, id_reads, id_vars)
                || expr_uses_self_id_or_var_single_pass(rhs, id_reads, id_vars)
        }
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            expr_uses_self_id_or_var_single_pass(condition, id_reads, id_vars)
                || expr_uses_self_id_or_var_single_pass(then, id_reads, id_vars)
                || expr_uses_self_id_or_var_single_pass(otherwise, id_reads, id_vars)
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            items
                .iter()
                .any(|item| expr_uses_self_id_or_var_single_pass(item, id_reads, id_vars))
        }
        Node::Tuple(fields) => fields
            .iter()
            .any(|(_, val)| expr_uses_self_id_or_var_single_pass(val, id_reads, id_vars)),
        Node::For(comp) => {
            expr_uses_self_id_or_var_single_pass(&comp.collection, id_reads, id_vars)
                || comp
                    .key
                    .as_ref()
                    .is_some_and(|k| expr_uses_self_id_or_var_single_pass(k, id_reads, id_vars))
                || expr_uses_self_id_or_var_single_pass(&comp.value, id_reads, id_vars)
                || comp
                    .filter
                    .as_ref()
                    .is_some_and(|f| expr_uses_self_id_or_var_single_pass(f, id_reads, id_vars))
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
    reads: &mut Vec<&'a str>,
    vars: &mut Vec<&'a str>,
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
                    reads.push(name);
                } else if root_name == "vars" {
                    vars.push(name);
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use hpm_domain::{Chain, ContractId, DiagCode, FileId, SourceFile};
    use hpm_registry::ContractRegistry;

    use super::{
        ObserveDepGraph, attributes, build_observe_dep_graph, children, collect_deps,
        expr_uses_self_id, expr_uses_self_id_or_var, label,
    };
    use crate::ast::{AstArena, BlockKind, BlockNode, ExprId};
    use crate::parse_source;
    use crate::provider::compile_provider;
    use crate::recipe::{Env, Node, Site, Slot, TypedExpr};

    fn registry() -> &'static ContractRegistry {
        static REGISTRY: OnceLock<ContractRegistry> = OnceLock::new();
        REGISTRY.get_or_init(|| {
            let contracts = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
            ContractRegistry::load_from_dir(&contracts).expect("canonical repository contracts")
        })
    }

    fn pinned_weth_base() -> String {
        let contract = registry()
            .get_by_id(&ContractId::new("weth_base").expect("valid id"))
            .expect("weth_base in manifest");
        format!(
            "contract \"wrapped\" {{\n  chain = \"base\"\n  address = \"{}\"\n  registry_ref = \"weth_base\"\n  verified_hash = \"{}\"\n}}",
            contract.address.to_checksum(None),
            contract.codehash,
        )
    }

    type ParsedObserveDefs<'a> = (
        BTreeMap<&'a str, &'a BlockNode>,
        Vec<(&'a str, ExprId, hpm_domain::SourceSpan)>,
    );

    fn parse_observe_defs(arena: &AstArena) -> ParsedObserveDefs<'_> {
        let resource = arena
            .top_blocks
            .iter()
            .filter_map(|&id| arena.get_block(id))
            .find(|b| b.kind == BlockKind::Resource)
            .expect("resource block");
        let observe = children(arena, resource)
            .find(|b| b.kind == BlockKind::Observe)
            .expect("observe block");
        let mut read_defs = BTreeMap::new();
        let mut var_defs = Vec::new();
        for child in children(arena, observe) {
            match child.kind {
                BlockKind::ReadV2 => {
                    let name = label(arena, child, 0).expect("read name");
                    read_defs.insert(name, child);
                }
                BlockKind::Vars => {
                    for attr in attributes(arena, child) {
                        let name = arena.resolve(attr.key).expect("var name");
                        var_defs.push((name, attr.value, attr.key_span));
                    }
                }
                _ => {}
            }
        }
        (read_defs, var_defs)
    }

    #[derive(Debug, PartialEq, Eq)]
    enum WaveOutcome {
        Order {
            reads: Vec<String>,
            vars: Vec<String>,
        },
        Cycle(String),
        Unknown(String),
    }

    /// Exact quadratic reference implementation of `e892d2de` wave scheduling.
    fn reference_wave_schedule(
        arena: &AstArena,
        read_defs: &BTreeMap<&str, &BlockNode>,
        var_defs: &[(&str, ExprId, hpm_domain::SourceSpan)],
    ) -> WaveOutcome {
        let var_names: BTreeSet<&str> = var_defs.iter().map(|(n, _, _)| *n).collect();
        let mut pending_reads: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for (&name, &block) in read_defs {
            let mut r_raw = Vec::new();
            let mut v_raw = Vec::new();
            for attr in attributes(arena, block) {
                collect_deps(arena, attr.value, &mut r_raw, &mut v_raw);
            }
            let r_deps: BTreeSet<&str> = r_raw.into_iter().collect();
            let v_deps: BTreeSet<&str> = v_raw.into_iter().collect();
            for dep in &r_deps {
                if !read_defs.contains_key(dep) {
                    return WaveOutcome::Unknown(format!(
                        "read {name} refers to unknown read {dep}"
                    ));
                }
            }
            for dep in &v_deps {
                if !var_names.contains(dep) {
                    return WaveOutcome::Unknown(format!(
                        "read {name} refers to unknown var {dep}"
                    ));
                }
            }
            pending_reads.insert(name, (r_deps, v_deps));
        }
        let mut pending_vars: BTreeMap<&str, (BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
        for &(name, expr_id, _) in var_defs {
            let mut r_raw = Vec::new();
            let mut v_raw = Vec::new();
            collect_deps(arena, expr_id, &mut r_raw, &mut v_raw);
            let r_deps: BTreeSet<&str> = r_raw.into_iter().collect();
            let v_deps: BTreeSet<&str> = v_raw.into_iter().collect();
            for dep in &r_deps {
                if !read_defs.contains_key(dep) {
                    return WaveOutcome::Unknown(format!(
                        "var {name} refers to unknown read {dep}"
                    ));
                }
            }
            for dep in &v_deps {
                if !var_names.contains(dep) {
                    return WaveOutcome::Unknown(format!("var {name} refers to unknown var {dep}"));
                }
            }
            pending_vars.insert(name, (r_deps, v_deps));
        }

        let mut env_reads: BTreeSet<&str> = BTreeSet::new();
        let mut env_vars: BTreeSet<&str> = BTreeSet::new();
        let mut out_reads = Vec::new();
        let mut out_vars = Vec::new();

        while !pending_reads.is_empty() || !pending_vars.is_empty() {
            let mut progressed = false;
            let ready_reads: Vec<&str> = pending_reads
                .iter()
                .filter(|(_, (r, v))| {
                    r.iter().all(|d| env_reads.contains(d))
                        && v.iter().all(|d| env_vars.contains(d))
                })
                .map(|(&name, _)| name)
                .collect();
            for name in ready_reads {
                pending_reads.remove(name);
                env_reads.insert(name);
                out_reads.push(String::from(name));
                progressed = true;
            }
            let ready_vars: Vec<&str> = var_defs
                .iter()
                .map(|(n, _, _)| *n)
                .filter(|name| {
                    pending_vars.get(name).is_some_and(|(r, v)| {
                        r.iter().all(|d| env_reads.contains(d))
                            && v.iter().all(|d| env_vars.contains(d))
                    })
                })
                .collect();
            for name in ready_vars {
                pending_vars.remove(name);
                env_vars.insert(name);
                out_vars.push(String::from(name));
                progressed = true;
            }
            if !progressed {
                let cycle_name = pending_reads
                    .keys()
                    .next()
                    .or_else(|| pending_vars.keys().next())
                    .copied()
                    .unwrap_or("unknown");
                return WaveOutcome::Cycle(String::from(cycle_name));
            }
        }
        WaveOutcome::Order {
            reads: out_reads,
            vars: out_vars,
        }
    }

    fn kahn_wave_schedule(
        arena: &AstArena,
        read_defs: &BTreeMap<&str, &BlockNode>,
        var_defs: &[(&str, ExprId, hpm_domain::SourceSpan)],
    ) -> WaveOutcome {
        let read_entries: Vec<(&str, &BlockNode)> =
            read_defs.iter().map(|(&n, &b)| (n, b)).collect();
        let read_count = read_entries.len();
        let var_count = var_defs.len();
        let env = Env::new(Site::Observe);
        let (mut graph, mut ready_reads, mut ready_vars): (
            ObserveDepGraph,
            Vec<usize>,
            Vec<usize>,
        ) = match build_observe_dep_graph(arena, &env, &read_entries, var_defs) {
            Ok(built) => built,
            Err(diag) => return WaveOutcome::Unknown(diag.message),
        };
        let mut out_reads = Vec::with_capacity(read_count);
        let mut out_vars = Vec::with_capacity(var_count);
        let mut wave_reads = Vec::new();
        let mut wave_vars = Vec::new();
        while !ready_reads.is_empty() || !ready_vars.is_empty() {
            wave_reads.clear();
            std::mem::swap(&mut wave_reads, &mut ready_reads);
            if wave_reads.len() > 1 {
                wave_reads.sort_unstable();
            }
            for &r_id in &wave_reads {
                let name = read_entries.get(r_id).expect("read entry").0;
                out_reads.push(String::from(name));
                graph.unlock_dependents(r_id, &mut ready_reads, &mut ready_vars);
            }
            wave_vars.clear();
            std::mem::swap(&mut wave_vars, &mut ready_vars);
            if wave_vars.len() > 1 {
                wave_vars.sort_unstable();
            }
            for &v_id in &wave_vars {
                let name = var_defs.get(v_id).expect("var entry").0;
                out_vars.push(String::from(name));
                graph.unlock_dependents(
                    read_count.saturating_add(v_id),
                    &mut ready_reads,
                    &mut ready_vars,
                );
            }
        }
        if out_reads.len() < read_count || out_vars.len() < var_count {
            return WaveOutcome::Cycle(String::from(
                graph.first_cycle_name(&read_entries, var_defs),
            ));
        }
        WaveOutcome::Order {
            reads: out_reads,
            vars: out_vars,
        }
    }

    fn build_provider_hcl(reads_hcl: &str, vars_hcl: &str, state_expr: &str) -> String {
        let base = pinned_weth_base();
        format!(
            r#"
{base}
interface "token" {{ abi = "standards/ERC20" }}
resource "vault" {{
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {{
    token = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token" }}
  }}
  observe {{
{reads_hcl}
{vars_hcl}
    present = true
    state {{
      amount = {state_expr}
    }}
  }}
}}
"#
        )
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across interleaved DAGs, cycles, unknown deps, and 120x120 stress inputs"
    )]
    fn kahn_wave_scheduler_matches_reference_across_interleaved_cycles_and_stress() {
        // 1. Interleaved read <-> var chain + diamonds with non-sorted var declaration order.
        let mut stress_reads = String::new();
        let mut stress_vars = String::from("    vars {\n");
        let n = 120usize;
        // Declare vars in reverse order to stress declaration-order preservation vs name order.
        for i in (0..n).rev() {
            if i == 0 {
                let _ = writeln!(stress_vars, "      v_{i:03} = read.r_{i:03} + 1");
            } else {
                let prev = i.saturating_sub(1);
                let _ = writeln!(
                    stress_vars,
                    "      v_{i:03} = read.r_{i:03} + vars.v_{prev:03}"
                );
            }
        }
        stress_vars.push_str("    }\n");
        for i in 0..n {
            if i == 0 {
                let _ = writeln!(
                    stress_reads,
                    "    read \"r_{i:03}\" {{\n      call = token::balanceOf(self.account)\n      target = self.token\n      pin = manifest(contract.wrapped)\n    }}"
                );
            } else {
                let prev = i.saturating_sub(1);
                // Reference both prior var and prior read (and duplicate ref to test dedup).
                let _ = writeln!(
                    stress_reads,
                    "    read \"r_{i:03}\" {{\n      call = token::balanceOf(self.account)\n      target = (vars.v_{prev:03} == vars.v_{prev:03} && read.r_{prev:03} >= 0) ? self.token : self.token\n      pin = manifest(contract.wrapped)\n    }}"
                );
            }
        }

        let cases: Vec<(&str, String)> = vec![
            (
                "interleaved-dag",
                build_provider_hcl(
                    r#"
    read "r_z" {
      call = token::balanceOf(self.account)
      target = self.token
      pin = manifest(contract.wrapped)
    }
    read "r_a" {
      call = token::balanceOf(self.account)
      target = (vars.v_z > 0) ? self.token : self.token
      pin = manifest(contract.wrapped)
    }
    read "r_m" {
      call = token::balanceOf(self.account)
      target = (read.r_z >= 0) ? self.token : self.token
      pin = manifest(contract.wrapped)
    }
"#,
                    r"
    vars {
      v_z = read.r_z + 1
      v_a = vars.v_z + read.r_m
      v_0 = 42
    }
",
                    "vars.v_a + read.r_a",
                ),
            ),
            (
                "var-only-cycle-lex-min",
                build_provider_hcl(
                    "",
                    r"
    vars {
      z_var = vars.a_var + 1
      a_var = vars.z_var + 1
    }
",
                    "0",
                ),
            ),
            (
                "read-var-mutual-cycle",
                build_provider_hcl(
                    r#"
    read "r_beta" {
      call = token::balanceOf(self.account)
      target = (vars.a_var > 0) ? self.token : self.token
      pin = manifest(contract.wrapped)
    }
"#,
                    r"
    vars {
      a_var = read.r_beta + 1
    }
",
                    "0",
                ),
            ),
            (
                "self-loop-var",
                build_provider_hcl("", "    vars {\n      x = vars.x + 1\n    }\n", "0"),
            ),
            (
                "unknown-var",
                build_provider_hcl("", "    vars {\n      x = vars.missing + 1\n    }\n", "0"),
            ),
            (
                "stress-120x120",
                build_provider_hcl(&stress_reads, &stress_vars, "vars.v_119"),
            ),
        ];

        for (label, text) in cases {
            let src =
                SourceFile::new(FileId(0), "protocols/test/provider.hcl", text).expect("source");
            let parsed = parse_source(&src);
            assert!(
                !parsed.diagnostics.has_errors(),
                "fixture `{label}` should parse cleanly"
            );
            let (read_defs, var_defs) = parse_observe_defs(&parsed.arena);
            let expected = reference_wave_schedule(&parsed.arena, &read_defs, &var_defs);
            let actual = kahn_wave_schedule(&parsed.arena, &read_defs, &var_defs);
            assert_eq!(actual, expected, "wave schedule mismatch for `{label}`");

            // Also verify end-to-end `compile_provider` produces the exact compiled order or E4103/E2110.
            let compiled = compile_provider(&src, registry());
            match expected {
                WaveOutcome::Order { reads, vars } => {
                    let provider = compiled.expect("valid provider compiles");
                    let obs = provider
                        .resources
                        .get("vault")
                        .expect("vault")
                        .header
                        .observations
                        .get(&Chain::Base)
                        .expect("base observation");
                    let got_reads: Vec<String> = obs.reads.iter().map(|r| r.name.clone()).collect();
                    let got_vars: Vec<String> = obs.vars.iter().map(|(n, _)| n.clone()).collect();
                    assert_eq!(got_reads, reads, "compiled reads order for `{label}`");
                    assert_eq!(got_vars, vars, "compiled vars order for `{label}`");
                }
                WaveOutcome::Cycle(cycle_name) => {
                    let err = compiled.expect_err("cycle must fail with E4103");
                    let diag = err.diagnostics.first().expect("diagnostic");
                    assert_eq!(
                        diag.code,
                        DiagCode::E4103,
                        "expected E4103 for `{label}`, got {diag:?}"
                    );
                    assert!(
                        diag.message.contains(&format!("`{cycle_name}`")),
                        "expected cycle name `{cycle_name}` in `{}` for `{label}`",
                        diag.message
                    );
                }
                WaveOutcome::Unknown(msg) => {
                    let err = compiled.expect_err("unknown dep must fail with E2110");
                    let diag = err.diagnostics.first().expect("diagnostic");
                    assert_eq!(
                        diag.code,
                        DiagCode::E2110,
                        "expected E2110 for `{label}`, got {diag:?}"
                    );
                    assert_eq!(
                        diag.message, msg,
                        "unknown dep message mismatch for `{label}`"
                    );
                }
            }
        }
    }

    fn pinned_aero_nfpm_base() -> String {
        let contract = registry()
            .get_by_id(&ContractId::new("aero_cl_nfpm_base").expect("valid id"))
            .expect("aero_cl_nfpm_base in manifest");
        format!(
            "contract \"nfpm\" {{\n  chain = \"base\"\n  address = \"{}\"\n  registry_ref = \"aero_cl_nfpm_base\"\n  verified_hash = \"{}\"\n}}",
            contract.address.to_checksum(None),
            contract.codehash,
        )
    }

    /// Exact pre-optimization naive double-walk reference for `expr_uses_self_id_or_var`.
    fn reference_expr_uses_self_id_or_var(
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
                reference_expr_uses_self_id_or_var(base, id_reads, id_vars)
            }
            Node::Index { base, key } => {
                reference_expr_uses_self_id_or_var(base, id_reads, id_vars)
                    || reference_expr_uses_self_id_or_var(key, id_reads, id_vars)
            }
            Node::Binary { lhs, rhs, .. } => {
                reference_expr_uses_self_id_or_var(lhs, id_reads, id_vars)
                    || reference_expr_uses_self_id_or_var(rhs, id_reads, id_vars)
            }
            Node::Conditional {
                condition,
                then,
                otherwise,
            } => {
                reference_expr_uses_self_id_or_var(condition, id_reads, id_vars)
                    || reference_expr_uses_self_id_or_var(then, id_reads, id_vars)
                    || reference_expr_uses_self_id_or_var(otherwise, id_reads, id_vars)
            }
            Node::List(items)
            | Node::Builtin { args: items, .. }
            | Node::Call { args: items, .. } => items
                .iter()
                .any(|item| reference_expr_uses_self_id_or_var(item, id_reads, id_vars)),
            Node::Tuple(fields) => fields
                .iter()
                .any(|(_, val)| reference_expr_uses_self_id_or_var(val, id_reads, id_vars)),
            Node::For(comp) => {
                reference_expr_uses_self_id_or_var(&comp.collection, id_reads, id_vars)
                    || comp
                        .key
                        .as_ref()
                        .is_some_and(|k| reference_expr_uses_self_id_or_var(k, id_reads, id_vars))
                    || reference_expr_uses_self_id_or_var(&comp.value, id_reads, id_vars)
                    || comp
                        .filter
                        .as_ref()
                        .is_some_and(|f| reference_expr_uses_self_id_or_var(f, id_reads, id_vars))
            }
            Node::Literal(_) | Node::Slot(_) | Node::Local(_) => false,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers multi-for_each compilation, leak rejection, and error-path restoration"
    )]
    fn for_each_in_place_env_does_not_leak_each_and_preserves_multi_read_types() {
        let nfpm = pinned_aero_nfpm_base();
        let mut reads_hcl =
            String::from("    read \"owned\" {\n      owned_ids = contract.nfpm\n    }\n");
        for i in 0..24usize {
            let _ = writeln!(
                reads_hcl,
                "    read \"pos_{i:02}\" {{\n      for_each = read.owned\n      call = nfpm::positions(each.value)\n    }}"
            );
        }
        let ok_text = format!(
            r#"
{nfpm}
resource "vault" {{
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {{
    token = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token" }}
  }}
  observe {{
{reads_hcl}
    read "after_fe" {{
      call = nfpm::balanceOf(self.account)
    }}
    vars {{
      total_liq = sum([for _, p in read.pos_23 : p.liquidity])
    }}
    present = read.after_fe > 0
    state {{
      amount = vars.total_liq
    }}
  }}
}}
"#
        );
        let src =
            SourceFile::new(FileId(0), "protocols/test/provider.hcl", ok_text).expect("source");
        let compiled = compile_provider(&src, registry()).expect("valid multi for_each provider");
        let obs = compiled
            .resources
            .get("vault")
            .expect("vault")
            .header
            .observations
            .get(&Chain::Base)
            .expect("base observation");
        assert_eq!(obs.reads.len(), 26);
        assert!(obs.reads.iter().all(|r| !r.uses_self_id));
        assert!(obs.vars_using_self_id.is_empty());

        // `each` must not leak into subsequent non-for_each reads or vars.
        let leak_text = format!(
            r#"
{nfpm}
resource "vault" {{
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {{
    token = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token" }}
  }}
  observe {{
    read "owned" {{
      owned_ids = contract.nfpm
    }}
    read "pos_00" {{
      for_each = read.owned
      call = nfpm::positions(each.value)
    }}
    read "leaked" {{
      call = nfpm::positions(each.value)
    }}
    present = true
    state {{
      amount = 0
    }}
  }}
}}
"#
        );
        let leak_src =
            SourceFile::new(FileId(1), "protocols/test/leak.hcl", leak_text).expect("leak source");
        let err = compile_provider(&leak_src, registry())
            .expect_err("each outside for_each must be rejected");
        let _ = err
            .diagnostics
            .first()
            .expect("each outside for_each must emit diagnostic");

        // An error inside a for_each call must still fail cleanly with E3101/E3102.
        let bad_fe_text = format!(
            r#"
{nfpm}
resource "vault" {{
  identity = "derived"
  fungible = true
  chains = ["base"]
  schema {{
    token = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token" }}
  }}
  observe {{
    read "owned" {{
      owned_ids = contract.nfpm
    }}
    read "bad_pos" {{
      for_each = read.owned
      call = nfpm::balanceOf(each.value)
    }}
    present = true
    state {{
      amount = 0
    }}
  }}
}}
"#
        );
        let bad_src = SourceFile::new(FileId(2), "protocols/test/bad_fe.hcl", bad_fe_text)
            .expect("bad source");
        let bad_err = compile_provider(&bad_src, registry())
            .expect_err("wrong argument type inside for_each must fail");
        let _ = bad_err
            .diagnostics
            .first()
            .expect("wrong arg inside for_each must emit diagnostic");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies single-pass self.id tracking against naive reference across bound and deep expressions"
    )]
    fn single_pass_self_id_matches_naive_reference_across_bound_transitive_and_deep_exprs() {
        let nfpm = pinned_aero_nfpm_base();
        // Build two 80-deep left-associative binary spines: one clean, one referencing `vars.v_id_leaf` at depth 80.
        let mut deep_clean = String::from("read.r_clean");
        let mut deep_tainted = String::from("vars.v_id_leaf");
        for _ in 0..80 {
            deep_clean.push_str(" + 1");
            deep_tainted.push_str(" + 1");
        }
        let text = format!(
            r#"
{nfpm}
resource "nft_pos" {{
  identity = "bound"
  id_type  = "uint256"
  chains   = ["base"]
  schema {{
    token = {{ type = "asset", role = "identity" }}
    amount = {{ type = "quantity", role = "target", of = "token" }}
  }}
  observe {{
    read "r_clean" {{
      call = nfpm::balanceOf(self.account)
    }}
    read "r_direct_id" {{
      optional = true
      call = nfpm::positions(self.id)
    }}
    vars {{
      v_clean_base = read.r_clean + 1
      v_id_leaf = read.r_direct_id.liquidity + 1
      v_deep_clean = {deep_clean}
      v_deep_tainted = {deep_tainted}
      v_for_clean = sum([for x in [read.r_clean, vars.v_clean_base] : x if x > 0])
      v_for_tainted = sum([for x in [read.r_clean, vars.v_deep_tainted] : x if x > 0])
      v_cond_tainted = (read.r_clean > 0) ? 1 : vars.v_id_leaf
    }}
    read "r_via_var" {{
      optional = true
      call = nfpm::positions(vars.v_deep_tainted)
    }}
    read "r_fe_clean" {{
      for_each = [read.r_clean]
      call = nfpm::positions(each.value)
    }}
    read "r_fe_tainted" {{
      for_each = [vars.v_id_leaf]
      call = nfpm::positions(each.value)
    }}
    present = read.r_clean >= 0
    state {{
      amount = vars.v_clean_base
    }}
  }}
}}
"#
        );
        let src =
            SourceFile::new(FileId(0), "protocols/test/bound.hcl", text).expect("bound source");
        let compiled = compile_provider(&src, registry()).expect("bound provider compiles");
        let obs = compiled
            .resources
            .get("nft_pos")
            .expect("nft_pos")
            .header
            .observations
            .get(&Chain::Base)
            .expect("base observation");

        let read_flags: BTreeMap<&str, bool> = obs
            .reads
            .iter()
            .map(|r| (r.name.as_str(), r.uses_self_id))
            .collect();
        assert_eq!(read_flags.get("r_clean"), Some(&false));
        assert_eq!(read_flags.get("r_fe_clean"), Some(&false));
        assert_eq!(read_flags.get("r_direct_id"), Some(&true));
        assert_eq!(read_flags.get("r_via_var"), Some(&true));
        assert_eq!(read_flags.get("r_fe_tainted"), Some(&true));

        let expected_id_vars: BTreeSet<String> = [
            "v_id_leaf",
            "v_deep_tainted",
            "v_for_tainted",
            "v_cond_tainted",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(obs.vars_using_self_id, expected_id_vars);

        // Differential check of `expr_uses_self_id_or_var` vs naive reference on every compiled expr.
        let id_reads: BTreeSet<String> = obs
            .reads
            .iter()
            .filter(|r| r.uses_self_id)
            .map(|r| r.name.clone())
            .collect();
        for (_, var_expr) in &obs.vars {
            assert_eq!(
                expr_uses_self_id_or_var(var_expr, &id_reads, &obs.vars_using_self_id),
                reference_expr_uses_self_id_or_var(var_expr, &id_reads, &obs.vars_using_self_id),
            );
            assert_eq!(
                expr_uses_self_id_or_var(var_expr, &id_reads, &BTreeSet::new()),
                reference_expr_uses_self_id_or_var(var_expr, &id_reads, &BTreeSet::new()),
            );
        }
        for read in &obs.reads {
            if let Some(fe) = &read.for_each {
                assert_eq!(
                    expr_uses_self_id_or_var(fe, &id_reads, &obs.vars_using_self_id),
                    reference_expr_uses_self_id_or_var(fe, &id_reads, &obs.vars_using_self_id),
                );
            }
            if let Some(call) = read.call() {
                assert_eq!(
                    expr_uses_self_id_or_var(&call.call, &id_reads, &obs.vars_using_self_id),
                    reference_expr_uses_self_id_or_var(
                        &call.call,
                        &id_reads,
                        &obs.vars_using_self_id
                    ),
                );
            }
        }
    }
}

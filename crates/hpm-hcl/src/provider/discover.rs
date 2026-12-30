//! Compiles provider `observe.discover` blocks (design §3.3, §5.1, DD-40; PR-37.1).

use std::collections::BTreeSet;

use hpm_domain::{DiagCode, Diagnostic};
use hpm_execution_ir::model::IdentityKind;

use super::action::copy_recipe_type;
use super::error;
use super::resource::{attributes, children};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId};
use crate::recipe::{self, Env, Node, RecipeExpr, RecipeType, Root, Site, Slot, TypedExpr};

/// Typed `observe.discover` block returning candidate bound token ids owned or staked by holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDiscover {
    /// Expression evaluating to `list<uint>` using only reads that do not depend on `self.id`.
    pub ids: TypedExpr,
}

/// Validates that `discover_block` declares only the required `ids` attribute (preserving exact
/// `E1001`/`E2105` diagnostics) and returns its expression in a single zero-allocation pass.
fn parse_discover_ids_attr(
    arena: &AstArena,
    discover_block: &BlockNode,
) -> Result<ExprId, Diagnostic> {
    let mut ids_attr: Option<ExprId> = None;
    for attr in attributes(arena, discover_block) {
        let name = arena
            .resolve(attr.key)
            .ok_or_else(|| error(DiagCode::E1001, attr.key_span, "invalid provider attribute"))?;
        if name != "ids" {
            return Err(error(
                DiagCode::E1001,
                attr.key_span,
                format!("unknown provider attribute {name}"),
            ));
        }
        if ids_attr.is_some() {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                "provider attribute ids is repeated",
            ));
        }
        ids_attr = Some(attr.value);
    }
    ids_attr.ok_or_else(|| {
        error(
            DiagCode::E1001,
            discover_block.ident_span,
            "missing provider attribute `ids`",
        )
    })
}

/// Returns `true` iff `ty.fits(&RecipeType::List(Box::new(RecipeType::Uint)))` without heap
/// allocation.
#[inline]
fn is_uint_list_type(ty: &RecipeType) -> bool {
    match ty {
        RecipeType::Nothing => true,
        RecipeType::List(item) => matches!(item.as_ref(), RecipeType::Nothing | RecipeType::Uint),
        _ => false,
    }
}

/// Returns `true` if `expr` touches any `Env` entry that differs between `observe_env` (when
/// `site == Site::Observe && each.is_none()`) and the discovery environment: `self.id`, a read in
/// `reads_using_self_id`, or an ABI namespace call when `observe_env.namespaces` is non-empty.
fn recipe_expr_needs_filtered_env(
    expr: &RecipeExpr,
    observe_env: &Env,
    reads_using_self_id: &BTreeSet<String>,
) -> bool {
    match expr {
        RecipeExpr::Literal { .. } | RecipeExpr::Local { .. } => false,
        RecipeExpr::Root { root, field, .. } => match root {
            Root::SelfRef => field == "id",
            Root::Read => {
                !reads_using_self_id.is_empty() && reads_using_self_id.contains(field.as_str())
            }
            _ => false,
        },
        RecipeExpr::Field { base, .. }
        | RecipeExpr::Position { base, .. }
        | RecipeExpr::Unary { operand: base, .. } => {
            recipe_expr_needs_filtered_env(base, observe_env, reads_using_self_id)
        }
        RecipeExpr::Index { base, key, .. } => {
            recipe_expr_needs_filtered_env(base, observe_env, reads_using_self_id)
                || recipe_expr_needs_filtered_env(key, observe_env, reads_using_self_id)
        }
        RecipeExpr::Binary { lhs, rhs, .. } => {
            recipe_expr_needs_filtered_env(lhs, observe_env, reads_using_self_id)
                || recipe_expr_needs_filtered_env(rhs, observe_env, reads_using_self_id)
        }
        RecipeExpr::Conditional {
            condition,
            then,
            otherwise,
            ..
        } => {
            recipe_expr_needs_filtered_env(condition, observe_env, reads_using_self_id)
                || recipe_expr_needs_filtered_env(then, observe_env, reads_using_self_id)
                || recipe_expr_needs_filtered_env(otherwise, observe_env, reads_using_self_id)
        }
        RecipeExpr::List { items, .. } | RecipeExpr::Builtin { args: items, .. } => items
            .iter()
            .any(|item| recipe_expr_needs_filtered_env(item, observe_env, reads_using_self_id)),
        RecipeExpr::Object { fields, .. } => fields
            .iter()
            .any(|(_, val)| recipe_expr_needs_filtered_env(val, observe_env, reads_using_self_id)),
        RecipeExpr::For(comp) => {
            recipe_expr_needs_filtered_env(&comp.collection, observe_env, reads_using_self_id)
                || comp.key.as_ref().is_some_and(|k| {
                    recipe_expr_needs_filtered_env(k, observe_env, reads_using_self_id)
                })
                || recipe_expr_needs_filtered_env(&comp.value, observe_env, reads_using_self_id)
                || comp.filter.as_ref().is_some_and(|f| {
                    recipe_expr_needs_filtered_env(f, observe_env, reads_using_self_id)
                })
        }
        RecipeExpr::Call { args, .. } => {
            !observe_env.namespaces.is_empty()
                || args.iter().any(|arg| {
                    recipe_expr_needs_filtered_env(arg, observe_env, reads_using_self_id)
                })
        }
    }
}

fn populate_referenced_root(
    root: Root,
    field: &str,
    observe_env: &Env,
    reads_using_self_id: &BTreeSet<String>,
    disc_env: &mut Env,
) {
    match root {
        Root::SelfRef => {
            if !matches!(field, "account" | "chain" | "id" | "initial")
                && !disc_env.attrs.contains_key(field)
                && let Some(ty) = observe_env.attrs.get(field)
            {
                disc_env
                    .attrs
                    .insert(String::from(field), copy_recipe_type(ty));
            }
        }
        Root::Read => {
            if !reads_using_self_id.contains(field)
                && !disc_env.reads.contains_key(field)
                && let Some(ty) = observe_env.reads.get(field)
            {
                disc_env
                    .reads
                    .insert(String::from(field), copy_recipe_type(ty));
            }
        }
        Root::Vars => {
            if !disc_env.vars.contains_key(field)
                && let Some(ty) = observe_env.vars.get(field)
            {
                disc_env
                    .vars
                    .insert(String::from(field), copy_recipe_type(ty));
            }
        }
        Root::Contract
            if observe_env.contracts.contains(field) && !disc_env.contracts.contains(field) =>
        {
            disc_env.contracts.insert(String::from(field));
        }
        Root::Deployment
            if observe_env.deployments.contains(field) && !disc_env.deployments.contains(field) =>
        {
            disc_env.deployments.insert(String::from(field));
        }
        _ => {}
    }
}

/// Demand-populates only the `Env` entries referenced by `expr` while hiding `self.id`,
/// `reads_using_self_id`, `each`, and `namespaces` (DD-40).
fn populate_referenced_env_entries(
    expr: &RecipeExpr,
    observe_env: &Env,
    reads_using_self_id: &BTreeSet<String>,
    disc_env: &mut Env,
) {
    match expr {
        RecipeExpr::Literal { .. } | RecipeExpr::Local { .. } => {}
        RecipeExpr::Root { root, field, .. } => {
            populate_referenced_root(
                *root,
                field.as_str(),
                observe_env,
                reads_using_self_id,
                disc_env,
            );
        }
        RecipeExpr::Field { base, .. }
        | RecipeExpr::Position { base, .. }
        | RecipeExpr::Unary { operand: base, .. } => {
            populate_referenced_env_entries(base, observe_env, reads_using_self_id, disc_env);
        }
        RecipeExpr::Index { base, key, .. } => {
            populate_referenced_env_entries(base, observe_env, reads_using_self_id, disc_env);
            populate_referenced_env_entries(key, observe_env, reads_using_self_id, disc_env);
        }
        RecipeExpr::Binary { lhs, rhs, .. } => {
            populate_referenced_env_entries(lhs, observe_env, reads_using_self_id, disc_env);
            populate_referenced_env_entries(rhs, observe_env, reads_using_self_id, disc_env);
        }
        RecipeExpr::Conditional {
            condition,
            then,
            otherwise,
            ..
        } => {
            populate_referenced_env_entries(condition, observe_env, reads_using_self_id, disc_env);
            populate_referenced_env_entries(then, observe_env, reads_using_self_id, disc_env);
            populate_referenced_env_entries(otherwise, observe_env, reads_using_self_id, disc_env);
        }
        RecipeExpr::List { items, .. }
        | RecipeExpr::Builtin { args: items, .. }
        | RecipeExpr::Call { args: items, .. } => {
            for item in items {
                populate_referenced_env_entries(item, observe_env, reads_using_self_id, disc_env);
            }
        }
        RecipeExpr::Object { fields, .. } => {
            for (_, val) in fields {
                populate_referenced_env_entries(val, observe_env, reads_using_self_id, disc_env);
            }
        }
        RecipeExpr::For(comp) => {
            populate_referenced_env_entries(
                &comp.collection,
                observe_env,
                reads_using_self_id,
                disc_env,
            );
            if let Some(k) = &comp.key {
                populate_referenced_env_entries(k, observe_env, reads_using_self_id, disc_env);
            }
            populate_referenced_env_entries(
                &comp.value,
                observe_env,
                reads_using_self_id,
                disc_env,
            );
            if let Some(f) = &comp.filter {
                populate_referenced_env_entries(f, observe_env, reads_using_self_id, disc_env);
            }
        }
    }
}

#[cold]
fn build_filtered_disc_env_for_expr(
    observe_env: &Env,
    reads_using_self_id: &BTreeSet<String>,
    expr: &RecipeExpr,
) -> Env {
    let mut disc_env = Env::new(Site::Observe);
    disc_env.identity = IdentityKind::Derived;
    disc_env.initial = observe_env.initial;
    disc_env.funding = observe_env.funding;
    populate_referenced_env_entries(expr, observe_env, reads_using_self_id, &mut disc_env);
    disc_env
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
    let ids_attr = parse_discover_ids_attr(arena, discover_block)?;
    let lowered = recipe::lower(arena, ids_attr)?;

    // Fast path: discovery executes BEFORE any binding exists (DD-40), so its environment hides
    // `self.id`, `reads_using_self_id`, `each`, and `namespaces`. When `lowered` references none
    // of those hidden items and `observe_env` is an ordinary `Site::Observe` env without `each`,
    // borrowing `observe_env` directly yields bit-exact typechecking with zero `Env` cloning.
    let ids = if observe_env.site == Site::Observe
        && observe_env.each.is_none()
        && !recipe_expr_needs_filtered_env(&lowered, observe_env, reads_using_self_id)
    {
        recipe::typecheck(&lowered, observe_env)?
    } else {
        let disc_env = build_filtered_disc_env_for_expr(observe_env, reads_using_self_id, &lowered);
        recipe::typecheck(&lowered, &disc_env)?
    };
    if !is_uint_list_type(&ids.ty) {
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
        Node::Slot(Slot::Read(name)) => !id_reads.is_empty() && id_reads.contains(name.as_str()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source;
    use crate::provider::required_attr;
    use crate::provider::resource::validate_fields;
    use crate::recipe::Provenance;
    use hpm_domain::{FileId, SourceFile};
    use hpm_execution_ir::model::{FundingMode, InitialPolicy};

    /// Exact pre-optimization reference implementation of `compile_discover`.
    fn reference_compile_discover(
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

    fn parse_observe_block(observe_body: &str) -> AstArena {
        let src = format!("resource \"vault\" {{\n  observe {{\n{observe_body}\n  }}\n}}\n");
        let file = SourceFile::new(FileId(0), "test_discover.hcl", &src).expect("source");
        let parsed = parse_source(&file);
        assert!(
            !parsed.diagnostics.has_errors(),
            "parse errors: {:?}",
            parsed.diagnostics
        );
        parsed.arena
    }

    fn observe_block(arena: &AstArena) -> &BlockNode {
        let resource = arena
            .top_blocks
            .iter()
            .find_map(|&id| arena.get_block(id))
            .expect("resource block");
        assert_eq!(resource.kind, BlockKind::Resource);
        children(arena, resource)
            .find(|b| b.kind == BlockKind::Observe)
            .expect("observe block")
    }

    fn rich_observe_env() -> (Env, BTreeSet<String>) {
        let mut env = Env::new(Site::Observe);
        env.identity = IdentityKind::Bound;
        env.initial = InitialPolicy::Accepted;
        env.funding = FundingMode::ClmmPair;
        for i in 0..16 {
            env.attrs.insert(
                format!("attr_{i}"),
                if i % 2 == 0 {
                    RecipeType::Uint
                } else {
                    RecipeType::Address(Provenance::Declared)
                },
            );
            env.vars.insert(format!("var_{i}"), RecipeType::Uint);
            env.contracts.insert(format!("contract_{i}"));
            env.deployments.insert(format!("deploy_{i}"));
        }
        env.reads.insert(
            String::from("owned_ids"),
            RecipeType::List(Box::new(RecipeType::Uint)),
        );
        env.reads.insert(
            String::from("staked"),
            RecipeType::List(Box::new(RecipeType::Tuple(vec![
                (Some(String::from("token_id")), RecipeType::Uint),
                (Some(String::from("liquidity")), RecipeType::Uint),
            ]))),
        );
        env.reads.insert(String::from("pos_info"), RecipeType::Uint);
        env.reads.insert(String::from("bad_type"), RecipeType::Text);
        let id_reads = BTreeSet::from([String::from("pos_info")]);
        (env, id_reads)
    }

    #[derive(Clone, Copy)]
    enum ExpectedOutcome {
        Absent,
        Compiled,
        Error(DiagCode),
    }

    #[test]
    fn compile_discover_matches_reference_across_fast_cold_and_error_cases() {
        let (base_env, id_reads) = rich_observe_env();
        let cases: &[(&str, IdentityKind, ExpectedOutcome)] = &[
            ("", IdentityKind::Bound, ExpectedOutcome::Absent),
            (
                "    discover {\n      ids = read.owned_ids\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Compiled,
            ),
            (
                "    discover {\n      ids = [for _, p in read.staked : p.token_id if p.liquidity > vars.var_0]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Compiled,
            ),
            (
                "    discover {\n      ids = []\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Compiled,
            ),
            (
                "    discover {\n      ids = [self.attr_0, vars.var_1, snapshot.number]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Compiled,
            ),
            (
                "    discover {\n      ids = [self.id]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E2110),
            ),
            (
                "    discover {\n      ids = [read.pos_info]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E2110),
            ),
            (
                "    discover {\n      ids = [self.attr_0, read.pos_info, self.id]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E2110),
            ),
            (
                "    discover {\n      ids = read.bad_type\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E3107),
            ),
            (
                "    discover {\n      ids = read.owned_ids\n    }",
                IdentityKind::Derived,
                ExpectedOutcome::Error(DiagCode::E3107),
            ),
            (
                "    discover {\n      ids = []\n    }\n    discover {\n      ids = []\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E2105),
            ),
            (
                "    discover {\n      extra = 1\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E1001),
            ),
            (
                "    discover {}",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E1001),
            ),
            (
                "    discover {\n      ids = [each.key]\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Error(DiagCode::E2110),
            ),
            (
                "    discover {\n      ids = contract.contract_0 == deployment.deploy_0 ? read.owned_ids : []\n    }",
                IdentityKind::Bound,
                ExpectedOutcome::Compiled,
            ),
        ];

        for &(body, identity, expected_shape) in cases {
            let arena = parse_observe_block(body);
            let block = observe_block(&arena);
            let got = compile_discover(&arena, block, identity, &base_env, &id_reads);
            let want = reference_compile_discover(&arena, block, identity, &base_env, &id_reads);
            assert_eq!(got, want, "mismatch on case: {body}");
            match expected_shape {
                ExpectedOutcome::Absent => {
                    assert!(matches!(got, Ok(None)), "expected Ok(None) for {body}");
                }
                ExpectedOutcome::Compiled => {
                    assert!(
                        matches!(got, Ok(Some(_))),
                        "expected Ok(Some) for {body}: {got:?}"
                    );
                }
                ExpectedOutcome::Error(code) => {
                    assert!(
                        matches!(got, Err(ref diag) if diag.code == code),
                        "expected Err({code:?}) for {body}, got {got:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn compile_discover_routes_each_and_namespaces_to_cold_fallback() {
        let (base_env, id_reads) = rich_observe_env();

        let mut each_env = base_env.clone();
        each_env.each = Some(RecipeType::Uint);
        let arena = parse_observe_block("    discover {\n      ids = [each.value]\n    }");
        let block = observe_block(&arena);
        let got_each = compile_discover(&arena, block, IdentityKind::Bound, &each_env, &id_reads);
        assert!(matches!(got_each, Err(ref d) if d.code == DiagCode::E2110));
        assert_eq!(
            got_each,
            reference_compile_discover(&arena, block, IdentityKind::Bound, &each_env, &id_reads),
        );

        let mut ns_env = base_env;
        ns_env.namespaces.insert(
            String::from("pool"),
            recipe::Namespace::from_abi(&alloy_json_abi::JsonAbi::new()),
        );
        let arena =
            parse_observe_block("    discover {\n      ids = [pool::foo(self.attr_0)]\n    }");
        let block = observe_block(&arena);
        let got_ns = compile_discover(&arena, block, IdentityKind::Bound, &ns_env, &id_reads);
        assert!(got_ns.is_err());
        assert_eq!(
            got_ns,
            reference_compile_discover(&arena, block, IdentityKind::Bound, &ns_env, &id_reads),
        );
    }

    #[test]
    fn is_uint_list_type_matches_recipe_type_fits() {
        let want = RecipeType::List(Box::new(RecipeType::Uint));
        let samples = [
            RecipeType::Nothing,
            RecipeType::Uint,
            RecipeType::Bool,
            RecipeType::Text,
            RecipeType::List(Box::new(RecipeType::Nothing)),
            RecipeType::List(Box::new(RecipeType::Uint)),
            RecipeType::List(Box::new(RecipeType::Text)),
            RecipeType::List(Box::new(RecipeType::List(Box::new(RecipeType::Uint)))),
            RecipeType::Address(Provenance::Holder),
            RecipeType::Tuple(vec![(Some(String::from("a")), RecipeType::Uint)]),
        ];
        for ty in &samples {
            assert_eq!(is_uint_list_type(ty), ty.fits(&want), "mismatch for {ty:?}");
        }
    }
}

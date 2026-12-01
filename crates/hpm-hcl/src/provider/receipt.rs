//! Compiles provider receipt rules: `binds` and `yields_discovered` (design §3.3, §3.4, §5.3.5;
//! PR-37.1).

use std::collections::BTreeMap;

use alloy_json_abi::{Event, EventParam, Param};
use alloy_primitives::Address;
use hpm_domain::{Chain, ContractId, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{AbiScalar, AbiShape, IdentityKind, TransitionKey};

use super::action::copy_recipe_type;
use super::resource::{children, label, object_fields, validate_fields};
use super::{ProviderNamespaces, contract_ref, error, required_attr, string};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind, TraversalOpKind};
use crate::contracts::ContractSource;
use crate::recipe::{
    self, ActionPart, BinaryOp, BuiltinId, Env, Node, Provenance, RecipeExpr, RecipeType, Root,
    Site, Slot, TypedExpr,
};

/// Compiled `binds { id = erc721_minted(<contract|deployment>) }` rule on a `create` action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindsSpec {
    /// Manifest contract id of the ERC-721 collection.
    pub collection_contract_id: ContractId,
    /// Collection address on the action's chain.
    pub emitter: Address,
}

/// One of the four closed yield asset forms accepted by `yields_discovered.asset` (design §3.4).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed set of four yield asset forms compiled into ReceiptRules (design §3.4)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YieldAssetForm {
    /// `log.emitter`: emitting ERC-20 token contract is the asset.
    LogEmitter,
    /// `log.<field>`: event field carries the ERC-20 token address.
    LogField(String),
    /// `native_if(log.<field> == read.<wrapped_map_read>[log.origin], log.<field>)`.
    NativeIf {
        /// Event field carrying the token address.
        field: String,
        /// Observation map read mapping origin -> wrapped native token address.
        wrapped_map_read: String,
    },
    /// `read.<table_read>[join_key(log.origin, log.<program_id_field>)][.<asset_component>]`.
    ProgramTable {
        /// Observation map read keyed by `join_key(origin, program_id)`.
        table_read: String,
        /// Event field carrying the program id (`uint256`).
        program_id_field: String,
        /// Optional tuple field name on the table entry carrying the token address.
        asset_component: Option<String>,
    },
}

/// Compiled `yields_discovered "<name>"` rule on an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YieldsDiscoveredSpec {
    /// Rule label.
    pub name: String,
    /// Matched event ABI from a manifest-backed namespace.
    pub event: Event,
    /// Map expression `emitter address -> origin (address or key string)`.
    pub emitters: TypedExpr,
    /// Event field filters `(event_field, expected_expr)`.
    pub filter: Vec<(String, TypedExpr)>,
    /// Closed asset form compiled into [`hpm_execution_ir::model::YieldRule`].
    pub asset_form: YieldAssetForm,
    /// Event field name carrying the proceed amount (`uint`).
    pub amount_field: String,
    /// Optional `origin -> list<asset>` map expression evaluated during observation.
    pub origin_assets: Option<TypedExpr>,
}

/// Compiles the optional `binds` block of an action.
pub(super) fn compile_binds(
    arena: &AstArena,
    action_block: &BlockNode,
    key: &TransitionKey,
    identity: IdentityKind,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<Option<BindsSpec>, Diagnostic> {
    let mut blocks = children(arena, action_block).filter(|c| c.kind == BlockKind::Binds);
    let Some(binds_block) = blocks.next() else {
        return Ok(None);
    };
    if let Some(extra) = blocks.next() {
        return Err(error(
            DiagCode::E2105,
            extra.ident_span,
            "action declares more than one `binds` block",
        ));
    }
    if *key != TransitionKey::Create || identity != IdentityKind::Bound {
        return Err(error(
            DiagCode::E3107,
            binds_block.ident_span,
            "`binds` is only valid on a `create` action of a `bound` resource",
        ));
    }
    validate_fields(arena, binds_block, &["id"])?;
    let id_expr_id = required_attr(arena, binds_block, "id")?;
    let expr = arena.get_expr(id_expr_id).ok_or_else(|| {
        error(
            DiagCode::E3107,
            binds_block.ident_span,
            "missing `binds.id`",
        )
    })?;
    let ExprKind::FuncCall {
        ns: None,
        name,
        args,
        ..
    } = expr.kind
    else {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            "`binds.id` must be `erc721_minted(contract.<c>)` or `erc721_minted(deployment.<d>)`",
        ));
    };
    if arena.resolve(name) != Some("erc721_minted") {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            "`binds.id` must call `erc721_minted(...)`",
        ));
    }
    let [arg] = arena.expr_list(args) else {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            "`erc721_minted` takes exactly one `contract.<c>` or `deployment.<d>` argument",
        ));
    };
    let (collection_contract_id, emitter) =
        resolve_contract_or_deployment(arena, *arg, namespaces, chain, expr.span)?;
    Ok(Some(BindsSpec {
        collection_contract_id,
        emitter,
    }))
}

/// Resolves `contract.<alias>` or `deployment.<name>` on `chain` to its manifest id and address.
pub(super) fn resolve_contract_or_deployment(
    arena: &AstArena,
    arg: ExprId,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    fallback: SourceSpan,
) -> Result<(ContractId, Address), Diagnostic> {
    if let Some(alias) = contract_ref(arena, arg) {
        let contract = namespaces.contract(alias).ok_or_else(|| {
            error(
                DiagCode::E3106,
                fallback,
                format!("unknown manifest contract `{alias}`"),
            )
        })?;
        if contract.chain != chain {
            return Err(error(
                DiagCode::E2108,
                fallback,
                format!("contract `{alias}` is on {}, not {chain}", contract.chain),
            ));
        }
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return Err(error(
                DiagCode::E3106,
                fallback,
                format!("contract `{alias}` is not manifest-pinned"),
            ));
        };
        let Ok(id) = ContractId::new(contract_id.as_str()) else {
            return Err(error(
                DiagCode::E3106,
                fallback,
                "invalid manifest contract id",
            ));
        };
        return Ok((id, contract.address));
    }
    if let Some(dep_name) = deployment_ref(arena, arg) {
        let contract = namespaces.deployment(dep_name, chain).ok_or_else(|| {
            error(
                DiagCode::E2108,
                fallback,
                format!("deployment `{dep_name}` has no manifest contract on {chain}"),
            )
        })?;
        let ContractSource::VerifiedHash { contract_id, .. } = &contract.source else {
            return Err(error(
                DiagCode::E3106,
                fallback,
                format!("deployment `{dep_name}` is not manifest-pinned"),
            ));
        };
        let Ok(id) = ContractId::new(contract_id.as_str()) else {
            return Err(error(
                DiagCode::E3106,
                fallback,
                "invalid manifest contract id",
            ));
        };
        return Ok((id, contract.address));
    }
    Err(error(
        DiagCode::E3107,
        arena.get_expr(arg).map_or(fallback, |e| e.span),
        "expected `contract.<alias>` or `deployment.<name>`",
    ))
}

pub(super) fn deployment_ref(arena: &AstArena, id: ExprId) -> Option<&str> {
    let ExprKind::Traversal { root, ops } = arena.get_expr(id)?.kind else {
        return None;
    };
    let ExprKind::Var(symbol) = arena.get_expr(root)?.kind else {
        return None;
    };
    if arena.resolve(symbol)? != "deployment" {
        return None;
    }
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let TraversalOpKind::GetAttr(name) = step.kind else {
        return None;
    };
    arena.resolve(name)
}

/// Compiles all `yields_discovered "<name>"` blocks of an action.
pub(super) fn compile_yields_discovered(
    arena: &AstArena,
    action_block: &BlockNode,
    key: &TransitionKey,
    action_env: &Env,
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<Vec<YieldsDiscoveredSpec>, Diagnostic> {
    let mut specs = Vec::new();
    let mut seen_names = BTreeMap::new();

    for block in children(arena, action_block).filter(|c| c.kind == BlockKind::YieldsDiscovered) {
        let name = label(arena, block, 0)?;
        if seen_names.insert(name, block.ident_span).is_some() {
            return Err(error(
                DiagCode::E2105,
                block.ident_span,
                format!("duplicate `yields_discovered` `{name}`"),
            ));
        }
        validate_fields(
            arena,
            block,
            &[
                "event",
                "emitters",
                "filter",
                "asset",
                "amount",
                "origin_assets",
            ],
        )?;
        let spec = compile_one_yield_discovered(
            arena,
            block,
            name,
            key,
            action_env,
            observe_env,
            namespaces,
            chain,
        )?;
        specs.push(spec);
    }

    Ok(specs)
}

#[expect(
    clippy::too_many_arguments,
    reason = "compiles one yields_discovered block against action, observe, and ABI namespaces"
)]
fn compile_one_yield_discovered(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    key: &TransitionKey,
    action_env: &Env,
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<YieldsDiscoveredSpec, Diagnostic> {
    let event_attr = required_attr(arena, block, "event")?;
    let (event_raw, event_span) = string(arena, event_attr, block.ident_span)?;
    let event = resolve_event_abi(event_raw, event_span, namespaces, chain)?;
    let event_fields = event_field_types(&event, event_span)?;

    // `emitters`: map<address, address> or map<address, string>.
    let emitters_id = required_attr(arena, block, "emitters")?;
    let emitters = compile_emitters_map(arena, emitters_id, action_env)?;

    // `filter`: object `{ event_field = expr }` (unknown event field -> E3103).
    let filter_id = required_attr(arena, block, "filter")?;
    let filter = compile_event_filter(
        arena,
        filter_id,
        &event_fields,
        action_env,
        block.ident_span,
    )?;

    // Build log-enabled environment for `asset` and `amount`.
    let log_env = build_log_env(action_env, key, &event_fields, block.ident_span)?;

    // `amount`: `log.<uint_field>`.
    let amount_id = required_attr(arena, block, "amount")?;
    let amount_raw = recipe::lower(arena, amount_id)?;
    check_log_fields_exist(&amount_raw, &event_fields)?;
    let amount_typed = recipe::typecheck(&amount_raw, &log_env)?;
    let amount_field = match &amount_typed.node {
        Node::Slot(Slot::LogField(field))
            if matches!(amount_typed.ty, RecipeType::Uint | RecipeType::Quantity) =>
        {
            String::from(field.as_str())
        }
        _ => {
            return Err(error(
                DiagCode::E3107,
                amount_typed.span,
                "`yields_discovered.amount` must be `log.<uint_field>`",
            ));
        }
    };

    // `asset`: one of the four closed yield asset forms (design §3.4), else E3107.
    let asset_id = required_attr(arena, block, "asset")?;
    let asset_raw = recipe::lower(arena, asset_id)?;
    check_log_fields_exist(&asset_raw, &event_fields)?;
    let asset_typed = recipe::typecheck(&asset_raw, &log_env)?;
    let asset_form = classify_yield_asset_form(&asset_typed)?;

    // Optional `origin_assets`: map<origin, list<asset>> evaluated in `observe` (reads only).
    let origin_assets = match arena.find_attr(block, "origin_assets") {
        Some(attr) => Some(compile_origin_assets(arena, attr.value, observe_env)?),
        None => None,
    };

    Ok(YieldsDiscoveredSpec {
        name: String::from(name),
        event,
        emitters,
        filter,
        asset_form,
        amount_field,
        origin_assets,
    })
}

fn resolve_event_abi(
    raw: &str,
    span: SourceSpan,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<Event, Diagnostic> {
    let parts: Vec<&str> = raw.split("::").collect();
    let [ns_name, event_name] = parts.as_slice() else {
        return Err(error(
            DiagCode::E3103,
            span,
            format!("invalid event reference `{raw}` (expected `<namespace>::<EventName>`)"),
        ));
    };
    let resolved = namespaces.resolve(ns_name, chain, span).map_err(|diag| {
        if diag.code == DiagCode::E3102 {
            error(
                DiagCode::E3103,
                span,
                format!("unknown event namespace `{ns_name}` in `{raw}`"),
            )
        } else {
            diag
        }
    })?;
    let matches: Vec<&Event> = resolved
        .abi()
        .events()
        .filter(|e| e.name == *event_name)
        .collect();
    let [event_abi] = matches.as_slice() else {
        return Err(error(
            DiagCode::E3103,
            span,
            if matches.is_empty() {
                format!("unknown event `{event_name}` in namespace `{ns_name}`")
            } else {
                format!("ambiguous overloaded event `{event_name}` in namespace `{ns_name}`")
            },
        ));
    };
    if event_abi.anonymous {
        return Err(error(
            DiagCode::E3103,
            span,
            format!("anonymous event `{raw}` is not supported in `yields_discovered`"),
        ));
    }
    Ok(copy_event(event_abi))
}

fn event_field_types(
    event: &Event,
    span: SourceSpan,
) -> Result<BTreeMap<String, RecipeType>, Diagnostic> {
    let mut fields = BTreeMap::new();
    for param in &event.inputs {
        if param.name.is_empty() {
            continue;
        }
        let shape = event_param_shape(param, span)?;
        let ty = shape_to_event_recipe_type(&shape);
        fields.insert(String::from(param.name.as_str()), ty);
    }
    Ok(fields)
}

fn event_param_shape(param: &EventParam, span: SourceSpan) -> Result<AbiShape, Diagnostic> {
    let as_param = Param {
        ty: String::from(param.ty.as_str()),
        name: String::from(param.name.as_str()),
        internal_type: None,
        components: param.components.iter().map(copy_param).collect(),
    };
    crate::abi_shape::shape_of_param(&as_param).map_err(|err| {
        error(
            DiagCode::E3103,
            span,
            format!("unsupported event parameter `{}`: {err}", param.name),
        )
    })
}

fn shape_to_event_recipe_type(shape: &AbiShape) -> RecipeType {
    match shape {
        AbiShape::Scalar(AbiScalar::Bool) => RecipeType::Bool,
        AbiShape::Scalar(AbiScalar::Uint(_)) => RecipeType::Uint,
        AbiShape::Scalar(AbiScalar::Int(_)) => RecipeType::Int,
        AbiShape::Scalar(AbiScalar::Address) => RecipeType::Address(Provenance::Event),
        AbiShape::Scalar(AbiScalar::FixedBytes(n)) => RecipeType::FixedBytes(*n),
        AbiShape::Scalar(AbiScalar::Bytes) => RecipeType::Bytes,
        AbiShape::Scalar(AbiScalar::String) => RecipeType::Text,
        AbiShape::Array(inner) | AbiShape::FixedArray(inner, _) => {
            RecipeType::List(Box::new(shape_to_event_recipe_type(inner)))
        }
        AbiShape::Tuple(fields) => RecipeType::Tuple(
            fields
                .iter()
                .map(|(n, s)| {
                    (
                        n.as_deref().map(String::from),
                        shape_to_event_recipe_type(s),
                    )
                })
                .collect(),
        ),
    }
}

/// Checks every `log.<field>` access in an un-typechecked expression against the event ABI so
/// unknown event fields always report `E3103`.
fn check_log_fields_exist(
    expr: &RecipeExpr,
    event_fields: &BTreeMap<String, RecipeType>,
) -> Result<(), Diagnostic> {
    match expr {
        RecipeExpr::Root {
            root: Root::Log,
            field,
            span,
        } => {
            if field != "emitter" && field != "origin" && !event_fields.contains_key(field.as_str())
            {
                return Err(error(
                    DiagCode::E3103,
                    *span,
                    format!("unknown event field `log.{field}`"),
                ));
            }
            Ok(())
        }
        RecipeExpr::Field { base, .. }
        | RecipeExpr::Position { base, .. }
        | RecipeExpr::Unary { operand: base, .. } => check_log_fields_exist(base, event_fields),
        RecipeExpr::Index { base, key, .. } => {
            check_log_fields_exist(base, event_fields)?;
            check_log_fields_exist(key, event_fields)
        }
        RecipeExpr::Binary { lhs, rhs, .. } => {
            check_log_fields_exist(lhs, event_fields)?;
            check_log_fields_exist(rhs, event_fields)
        }
        RecipeExpr::Conditional {
            condition,
            then,
            otherwise,
            ..
        } => {
            check_log_fields_exist(condition, event_fields)?;
            check_log_fields_exist(then, event_fields)?;
            check_log_fields_exist(otherwise, event_fields)
        }
        RecipeExpr::List { items, .. }
        | RecipeExpr::Builtin { args: items, .. }
        | RecipeExpr::Call { args: items, .. } => {
            for item in items {
                check_log_fields_exist(item, event_fields)?;
            }
            Ok(())
        }
        RecipeExpr::Object { fields, .. } => {
            for (_, val) in fields {
                check_log_fields_exist(val, event_fields)?;
            }
            Ok(())
        }
        RecipeExpr::For(comp) => {
            check_log_fields_exist(&comp.collection, event_fields)?;
            if let Some(k) = &comp.key {
                check_log_fields_exist(k, event_fields)?;
            }
            check_log_fields_exist(&comp.value, event_fields)?;
            if let Some(f) = &comp.filter {
                check_log_fields_exist(f, event_fields)?;
            }
            Ok(())
        }
        RecipeExpr::Literal { .. } | RecipeExpr::Root { .. } | RecipeExpr::Local { .. } => Ok(()),
    }
}

/// Compiles `emitters`: either a map comprehension (`{ for ... : k => v }`) or a literal map
/// object `{ (expr) = origin }` where keys are addresses and values are addresses or strings.
fn compile_emitters_map(arena: &AstArena, id: ExprId, env: &Env) -> Result<TypedExpr, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3107, env_span_fallback(), "missing `emitters`"))?;
    // Support literal `{ (expr) = origin }` (used by e.g. `{ (contract.token) = read.pool }`)
    // by converting single-entry or multi-entry expression-keyed objects into a typed map check.
    if let ExprKind::Object(entries) = expr.kind {
        let items = arena.object_entries(entries);
        if items.is_empty() {
            return Ok(TypedExpr {
                ty: RecipeType::Map(
                    Box::new(RecipeType::Address(Provenance::Contract)),
                    Box::new(RecipeType::Address(Provenance::PinnedRead)),
                ),
                span: expr.span,
                node: Node::Tuple(Vec::new()),
            });
        }
        // Build a `for` over a literal list of `[ { k = ..., v = ... } ]` -> map, which evaluates
        // natively in `recipe::eval` as `RecipeValue::Map`!
        let mut pair_exprs = Vec::with_capacity(items.len());
        for entry in items {
            let key_expr = match entry.key {
                crate::ast::ObjectKeyKind::Expr(k) => recipe::lower(arena, k)?,
                crate::ast::ObjectKeyKind::Ident(sym) => {
                    let text = arena.resolve(sym).unwrap_or_default();
                    RecipeExpr::Literal {
                        value: recipe::Literal::Text(String::from(text)),
                        span: entry.key_span,
                    }
                }
            };
            let val_expr = recipe::lower(arena, entry.value)?;
            pair_exprs.push(RecipeExpr::Object {
                fields: vec![(String::from("k"), key_expr), (String::from("v"), val_expr)],
                span: entry.key_span,
            });
        }
        let synth = RecipeExpr::For(Box::new(recipe::Comprehension {
            key_var: None,
            value_var: String::from("__em"),
            collection: RecipeExpr::List {
                items: pair_exprs,
                span: expr.span,
            },
            key: Some(RecipeExpr::Field {
                base: Box::new(RecipeExpr::Local {
                    name: String::from("__em"),
                    span: expr.span,
                }),
                name: String::from("k"),
                span: expr.span,
            }),
            value: RecipeExpr::Field {
                base: Box::new(RecipeExpr::Local {
                    name: String::from("__em"),
                    span: expr.span,
                }),
                name: String::from("v"),
                span: expr.span,
            },
            filter: None,
            span: expr.span,
        }));
        let typed = recipe::typecheck(&synth, env)?;
        validate_emitters_type(&typed)?;
        return Ok(typed);
    }

    let lowered = recipe::lower(arena, id)?;
    let typed = recipe::typecheck(&lowered, env)?;
    validate_emitters_type(&typed)?;
    Ok(typed)
}

fn validate_emitters_type(typed: &TypedExpr) -> Result<(), Diagnostic> {
    let RecipeType::Map(k, v) = &typed.ty else {
        return Err(error(
            DiagCode::E3107,
            typed.span,
            format!(
                "`yields_discovered.emitters` must be a map from emitter address to origin, got `{}`",
                typed.ty
            ),
        ));
    };
    let key_ok = matches!(k.as_ref(), RecipeType::Address(_) | RecipeType::Asset(_));
    let val_ok = matches!(
        v.as_ref(),
        RecipeType::Address(_) | RecipeType::Asset(_) | RecipeType::Text
    );
    if !key_ok || !val_ok {
        return Err(error(
            DiagCode::E3107,
            typed.span,
            format!(
                "`yields_discovered.emitters` expects map<address, address|string>, got `{}`",
                typed.ty
            ),
        ));
    }
    Ok(())
}

fn compile_event_filter(
    arena: &AstArena,
    id: ExprId,
    event_fields: &BTreeMap<String, RecipeType>,
    action_env: &Env,
    fallback: SourceSpan,
) -> Result<Vec<(String, TypedExpr)>, Diagnostic> {
    let fields = object_fields(arena, id, fallback)?;
    let mut out = Vec::with_capacity(fields.len());
    for (field_name, &val_id) in &fields {
        let Some(expected_ty) = event_fields.get(*field_name) else {
            return Err(error(
                DiagCode::E3103,
                arena.get_expr(val_id).map_or(fallback, |e| e.span),
                format!("unknown event field `{field_name}` in `yields_discovered.filter`"),
            ));
        };
        let typed = recipe::typecheck(&recipe::lower(arena, val_id)?, action_env)?;
        let coerced = recipe::coerce(typed, expected_ty, DiagCode::E3107)?;
        out.push((String::from(*field_name), coerced));
    }
    Ok(out)
}

fn compile_origin_assets(
    arena: &AstArena,
    id: ExprId,
    observe_env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let typed = recipe::typecheck(&recipe::lower(arena, id)?, observe_env)?;
    let RecipeType::Map(k, v) = &typed.ty else {
        return Err(error(
            DiagCode::E3107,
            typed.span,
            format!(
                "`yields_discovered.origin_assets` must be a map from origin to list<asset>, got `{}`",
                typed.ty
            ),
        ));
    };
    let key_ok = matches!(k.as_ref(), RecipeType::Address(_) | RecipeType::Text);
    let val_ok = matches!(
        v.as_ref(),
        RecipeType::List(inner) if matches!(inner.as_ref(), RecipeType::Asset(_) | RecipeType::Address(_))
    );
    if !key_ok || !val_ok {
        return Err(error(
            DiagCode::E3107,
            typed.span,
            format!(
                "`yields_discovered.origin_assets` expects map<origin, list<asset>>, got `{}`",
                typed.ty
            ),
        ));
    }
    Ok(typed)
}

fn build_log_env(
    action_env: &Env,
    key: &TransitionKey,
    event_fields: &BTreeMap<String, RecipeType>,
    span: SourceSpan,
) -> Result<Env, Diagnostic> {
    let key_copy = match key {
        TransitionKey::Create => TransitionKey::Create,
        TransitionKey::Increase => TransitionKey::Increase,
        TransitionKey::Decrease => TransitionKey::Decrease,
        TransitionKey::Update(attr) => TransitionKey::Update(
            hpm_execution_ir::model::AttrName::new(attr.as_str())
                .map_err(|e| error(DiagCode::E3101, span, e.to_string()))?,
        ),
        TransitionKey::Harvest => TransitionKey::Harvest,
        TransitionKey::Destroy => TransitionKey::Destroy,
    };
    let mut env = Env::new(Site::Action {
        transition: key_copy,
        part: ActionPart::YieldsDiscovered,
    });
    env.identity = action_env.identity;
    env.initial = action_env.initial;
    env.funding = action_env.funding;
    for (k, v) in &action_env.attrs {
        env.attrs
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in &action_env.reads {
        env.reads
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for k in &action_env.contracts {
        env.contracts.insert(String::from(k.as_str()));
    }
    for k in &action_env.deployments {
        env.deployments.insert(String::from(k.as_str()));
    }
    for (k, v) in &action_env.quotes {
        env.quotes
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in &action_env.vars {
        env.vars
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    for (k, v) in event_fields {
        env.log
            .insert(String::from(k.as_str()), copy_recipe_type(v));
    }
    Ok(env)
}

fn unwrap_coerce(mut expr: &TypedExpr) -> &TypedExpr {
    while let Node::Coerce { inner, .. } = &expr.node {
        expr = inner;
    }
    expr
}

/// Validates that `yields_discovered.asset` matches one of the four closed yield asset forms
/// (design §3.4), returning `E3107` for any other expression.
fn classify_yield_asset_form(expr: &TypedExpr) -> Result<YieldAssetForm, Diagnostic> {
    let inner = unwrap_coerce(expr);
    if !matches!(inner.ty, RecipeType::Address(_) | RecipeType::Asset(_)) {
        return Err(error(
            DiagCode::E3107,
            expr.span,
            format!(
                "`yields_discovered.asset` must evaluate to an address or asset, got `{}`",
                inner.ty
            ),
        ));
    }

    match &inner.node {
        // Form 1: `log.emitter`
        Node::Slot(Slot::LogEmitter) => Ok(YieldAssetForm::LogEmitter),
        // Form 2: `log.<field>`
        Node::Slot(Slot::LogField(field)) => {
            Ok(YieldAssetForm::LogField(String::from(field.as_str())))
        }
        // Form 3: `native_if(log.<field> == read.<map>[log.origin], log.<field>)`
        Node::Builtin {
            id: BuiltinId::NativeIf,
            args,
        } => classify_native_if_form(args, expr.span),
        // Form 4a: `read.<table_read>[join_key(log.origin, log.<field>)].<component>`
        Node::Field { base, name, .. } => {
            classify_program_table_form(base, name.as_deref(), expr.span)
        }
        // Form 4b: `read.<table_read>[join_key(log.origin, log.<field>)]`
        Node::Index { .. } => classify_program_table_form(inner, None, expr.span),
        _ => Err(error(
            DiagCode::E3107,
            expr.span,
            "`yields_discovered.asset` must be `log.<field>`, `log.emitter`, `native_if(log.<field> == read.<map>[log.origin], log.<field>)`, or `read.<map>[join_key(log.origin, log.<field>)].<field>`",
        )),
    }
}

fn classify_native_if_form(
    args: &[TypedExpr],
    span: SourceSpan,
) -> Result<YieldAssetForm, Diagnostic> {
    let [cond, token_arg] = args else {
        return Err(error(
            DiagCode::E3107,
            span,
            "invalid `native_if` arity in `yields_discovered.asset`",
        ));
    };
    let Node::Slot(Slot::LogField(token_field)) = &unwrap_coerce(token_arg).node else {
        return Err(error(
            DiagCode::E3107,
            token_arg.span,
            "`native_if` second argument in `yields_discovered.asset` must be `log.<field>`",
        ));
    };
    let Node::Binary {
        op: BinaryOp::Eq,
        lhs,
        rhs,
    } = &unwrap_coerce(cond).node
    else {
        return Err(error(
            DiagCode::E3107,
            cond.span,
            "`native_if` condition in `yields_discovered.asset` must compare `log.<field> == read.<map>[log.origin]`",
        ));
    };

    let extract_pair = |a: &TypedExpr, b: &TypedExpr| -> Option<String> {
        let Node::Slot(Slot::LogField(f)) = &unwrap_coerce(a).node else {
            return None;
        };
        if f != token_field {
            return None;
        }
        let Node::Index { base, key } = &unwrap_coerce(b).node else {
            return None;
        };
        let Node::Slot(Slot::Read(map_name)) = &unwrap_coerce(base).node else {
            return None;
        };
        let Node::Slot(Slot::LogOrigin) = &unwrap_coerce(key).node else {
            return None;
        };
        Some(String::from(map_name.as_str()))
    };

    let wrapped_map_read = extract_pair(lhs, rhs)
        .or_else(|| extract_pair(rhs, lhs))
        .ok_or_else(|| {
            error(
                DiagCode::E3107,
                cond.span,
                "`native_if` condition must be `log.<field> == read.<map>[log.origin]` matching the second argument",
            )
        })?;

    Ok(YieldAssetForm::NativeIf {
        field: String::from(token_field.as_str()),
        wrapped_map_read,
    })
}

fn classify_program_table_form(
    index_expr: &TypedExpr,
    component: Option<&str>,
    span: SourceSpan,
) -> Result<YieldAssetForm, Diagnostic> {
    let Node::Index { base, key } = &unwrap_coerce(index_expr).node else {
        return Err(error(
            DiagCode::E3107,
            span,
            "program-table yield asset must be `read.<map>[join_key(log.origin, log.<field>)].<field>`",
        ));
    };
    let Node::Slot(Slot::Read(table_read)) = &unwrap_coerce(base).node else {
        return Err(error(
            DiagCode::E3107,
            base.span,
            "program-table yield asset must index a `read.<map>`",
        ));
    };
    let Node::Builtin {
        id: BuiltinId::JoinKey,
        args,
    } = &unwrap_coerce(key).node
    else {
        return Err(error(
            DiagCode::E3107,
            key.span,
            "program-table yield asset key must be `join_key(log.origin, log.<field>)`",
        ));
    };
    let [origin_arg, id_arg] = args.as_slice() else {
        return Err(error(
            DiagCode::E3107,
            key.span,
            "`join_key` expects `(log.origin, log.<field>)`",
        ));
    };
    if !matches!(&unwrap_coerce(origin_arg).node, Node::Slot(Slot::LogOrigin)) {
        return Err(error(
            DiagCode::E3107,
            origin_arg.span,
            "first argument to `join_key` in `yields_discovered.asset` must be `log.origin`",
        ));
    }
    let Node::Slot(Slot::LogField(program_id_field)) = &unwrap_coerce(id_arg).node else {
        return Err(error(
            DiagCode::E3107,
            id_arg.span,
            "second argument to `join_key` in `yields_discovered.asset` must be `log.<field>`",
        ));
    };
    Ok(YieldAssetForm::ProgramTable {
        table_read: String::from(table_read.as_str()),
        program_id_field: String::from(program_id_field.as_str()),
        asset_component: component.map(String::from),
    })
}

/// Deep-copies an [`alloy_json_abi::Event`] without using `.clone()`.
#[must_use]
pub(super) fn copy_event(event: &Event) -> Event {
    Event {
        name: String::from(event.name.as_str()),
        inputs: event.inputs.iter().map(copy_event_param).collect(),
        anonymous: event.anonymous,
    }
}

fn copy_event_param(param: &EventParam) -> EventParam {
    EventParam {
        ty: String::from(param.ty.as_str()),
        name: String::from(param.name.as_str()),
        indexed: param.indexed,
        components: param.components.iter().map(copy_param).collect(),
        internal_type: None,
    }
}

fn copy_param(param: &Param) -> Param {
    Param {
        ty: String::from(param.ty.as_str()),
        name: String::from(param.name.as_str()),
        components: param.components.iter().map(copy_param).collect(),
        internal_type: None,
    }
}

const fn env_span_fallback() -> SourceSpan {
    SourceSpan::new(hpm_domain::FileId(0), 0, 0)
}

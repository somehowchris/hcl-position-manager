//! Compiles provider receipt rules: `binds` and `yields_discovered` (design §3.3, §3.4, §5.3.5;
//! PR-37.1).

use std::collections::BTreeSet;

use alloy_json_abi::{Event, EventParam, Param};
use alloy_primitives::Address;
use hpm_domain::{Chain, ContractId, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{AbiScalar, AbiShape, IdentityKind, TransitionKey};
use smallvec::SmallVec;

use super::action::copy_recipe_type;
use super::resource::{attributes, children, label, object_fields, validate_fields};
use super::{ProviderNamespaces, contract_ref, error, required_attr, string};
use crate::ast::{
    AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectEntry, ObjectKeyKind, TraversalOpKind,
};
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
    let mut specs: Vec<YieldsDiscoveredSpec> = Vec::new();
    let mut seen_small: SmallVec<[&str; 8]> = SmallVec::new();
    let mut seen_large: Option<BTreeSet<&str>> = None;

    for block in children(arena, action_block).filter(|c| c.kind == BlockKind::YieldsDiscovered) {
        let name = label(arena, block, 0)?;
        let duplicate = match &mut seen_large {
            Some(seen) => !seen.insert(name),
            None if seen_small.contains(&name) => true,
            None => {
                if seen_small.len() >= 16 {
                    let mut set: BTreeSet<&str> = seen_small.iter().copied().collect();
                    set.insert(name);
                    seen_large = Some(set);
                } else {
                    seen_small.push(name);
                }
                false
            }
        };
        if duplicate {
            return Err(error(
                DiagCode::E2105,
                block.ident_span,
                format!("duplicate `yields_discovered` `{name}`"),
            ));
        }
        let attrs = extract_yields_discovered_attrs(arena, block)?;
        let spec = compile_one_yield_discovered(
            arena,
            block,
            name,
            &attrs,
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

#[derive(Default)]
struct YieldsDiscoveredAttrs {
    event: Option<ExprId>,
    emitters: Option<ExprId>,
    filter: Option<ExprId>,
    asset: Option<ExprId>,
    amount: Option<ExprId>,
    origin_assets: Option<ExprId>,
}

/// Validates and extracts all six allowed `yields_discovered` attributes in a single zero-allocation
/// pass over the block's attributes, preserving exact `E1001`/`E2105` diagnostic parity.
fn extract_yields_discovered_attrs(
    arena: &AstArena,
    block: &BlockNode,
) -> Result<YieldsDiscoveredAttrs, Diagnostic> {
    let mut out = YieldsDiscoveredAttrs::default();
    for attr in attributes(arena, block) {
        let name = arena
            .resolve(attr.key)
            .ok_or_else(|| error(DiagCode::E1001, attr.key_span, "invalid provider attribute"))?;
        let slot = match name {
            "event" => &mut out.event,
            "emitters" => &mut out.emitters,
            "filter" => &mut out.filter,
            "asset" => &mut out.asset,
            "amount" => &mut out.amount,
            "origin_assets" => &mut out.origin_assets,
            _ => {
                return Err(error(
                    DiagCode::E1001,
                    attr.key_span,
                    format!("unknown provider attribute {name}"),
                ));
            }
        };
        if slot.is_some() {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                format!("provider attribute {name} is repeated"),
            ));
        }
        *slot = Some(attr.value);
    }
    Ok(out)
}

fn missing_attr(span: SourceSpan, name: &str) -> Diagnostic {
    error(
        DiagCode::E1001,
        span,
        format!("missing provider attribute `{name}`"),
    )
}

type EventFields<'a> = SmallVec<[(&'a str, RecipeType); 8]>;

fn find_event_field<'a>(fields: &'a EventFields<'_>, name: &str) -> Option<&'a RecipeType> {
    fields.iter().find_map(|(k, ty)| (*k == name).then_some(ty))
}

#[expect(
    clippy::too_many_arguments,
    reason = "compiles one yields_discovered block against action, observe, and ABI namespaces"
)]
fn compile_one_yield_discovered(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
    attrs: &YieldsDiscoveredAttrs,
    key: &TransitionKey,
    action_env: &Env,
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<YieldsDiscoveredSpec, Diagnostic> {
    let event_attr = attrs
        .event
        .ok_or_else(|| missing_attr(block.ident_span, "event"))?;
    let (event_raw, event_span) = string(arena, event_attr, block.ident_span)?;
    let event_abi = resolve_event_abi(event_raw, event_span, namespaces, chain)?;
    let event_fields = event_field_types(event_abi, event_span)?;

    // `emitters`: map<address, address> or map<address, string>.
    let emitters_id = attrs
        .emitters
        .ok_or_else(|| missing_attr(block.ident_span, "emitters"))?;
    let emitters = compile_emitters_map(arena, emitters_id, action_env)?;

    // `filter`: object `{ event_field = expr }` (unknown event field -> E3103).
    let filter_id = attrs
        .filter
        .ok_or_else(|| missing_attr(block.ident_span, "filter"))?;
    let filter = compile_event_filter(
        arena,
        filter_id,
        &event_fields,
        action_env,
        block.ident_span,
    )?;

    // `amount`: `log.<uint_field>` (direct AST fast path avoids lowering + log_env cloning).
    let amount_id = attrs
        .amount
        .ok_or_else(|| missing_attr(block.ident_span, "amount"))?;
    let amount_field = compile_yield_amount(
        arena,
        amount_id,
        &event_fields,
        action_env,
        key,
        block.ident_span,
    )?;

    // `asset`: one of the four closed yield asset forms (design §3.4), else E3107.
    let asset_id = attrs
        .asset
        .ok_or_else(|| missing_attr(block.ident_span, "asset"))?;
    let asset_form = compile_yield_asset(
        arena,
        asset_id,
        &event_fields,
        action_env,
        key,
        block.ident_span,
    )?;

    // Optional `origin_assets`: map<origin, list<asset>> evaluated in `observe` (reads only).
    let origin_assets = match attrs.origin_assets {
        Some(value_id) => Some(compile_origin_assets(arena, value_id, observe_env)?),
        None => None,
    };

    Ok(YieldsDiscoveredSpec {
        name: String::from(name),
        event: copy_event(event_abi),
        emitters,
        filter,
        asset_form,
        amount_field,
        origin_assets,
    })
}

fn compile_yield_amount(
    arena: &AstArena,
    amount_id: ExprId,
    event_fields: &EventFields<'_>,
    action_env: &Env,
    key: &TransitionKey,
    block_span: SourceSpan,
) -> Result<String, Diagnostic> {
    if let Some(("log", field, span)) = try_simple_root_expr(arena, amount_id) {
        if field == "emitter" || field == "origin" {
            return Err(error(
                DiagCode::E3107,
                span,
                "`yields_discovered.amount` must be `log.<uint_field>`",
            ));
        }
        let Some(ty) = find_event_field(event_fields, field) else {
            return Err(error(
                DiagCode::E3103,
                span,
                format!("unknown event field `log.{field}`"),
            ));
        };
        if matches!(ty, RecipeType::Uint | RecipeType::Quantity) {
            return Ok(String::from(field));
        }
        return Err(error(
            DiagCode::E3107,
            span,
            "`yields_discovered.amount` must be `log.<uint_field>`",
        ));
    }

    let amount_raw = recipe::lower(arena, amount_id)?;
    let mut needed = SmallVec::<[(Root, &str); 8]>::new();
    check_log_fields_and_collect_roots(&amount_raw, event_fields, &mut needed)?;
    let log_env = build_minimal_log_env(action_env, key, event_fields, &needed, block_span)?;
    let amount_typed = recipe::typecheck(&amount_raw, &log_env)?;
    match &amount_typed.node {
        Node::Slot(Slot::LogField(field))
            if matches!(amount_typed.ty, RecipeType::Uint | RecipeType::Quantity) =>
        {
            Ok(String::from(field.as_str()))
        }
        _ => Err(error(
            DiagCode::E3107,
            amount_typed.span,
            "`yields_discovered.amount` must be `log.<uint_field>`",
        )),
    }
}

fn compile_yield_asset(
    arena: &AstArena,
    asset_id: ExprId,
    event_fields: &EventFields<'_>,
    action_env: &Env,
    key: &TransitionKey,
    block_span: SourceSpan,
) -> Result<YieldAssetForm, Diagnostic> {
    if let Some(("log", field, span)) = try_simple_root_expr(arena, asset_id) {
        if field == "emitter" {
            return Ok(YieldAssetForm::LogEmitter);
        }
        if field == "origin" {
            return Err(error(
                DiagCode::E3107,
                span,
                "`yields_discovered.asset` must evaluate to an address or asset, got `string`",
            ));
        }
        let Some(ty) = find_event_field(event_fields, field) else {
            return Err(error(
                DiagCode::E3103,
                span,
                format!("unknown event field `log.{field}`"),
            ));
        };
        if matches!(ty, RecipeType::Address(_) | RecipeType::Asset(_)) {
            return Ok(YieldAssetForm::LogField(String::from(field)));
        }
        return Err(error(
            DiagCode::E3107,
            span,
            format!("`yields_discovered.asset` must evaluate to an address or asset, got `{ty}`"),
        ));
    }

    let asset_raw = recipe::lower(arena, asset_id)?;
    let mut needed = SmallVec::<[(Root, &str); 8]>::new();
    check_log_fields_and_collect_roots(&asset_raw, event_fields, &mut needed)?;
    let log_env = build_minimal_log_env(action_env, key, event_fields, &needed, block_span)?;
    let asset_typed = recipe::typecheck(&asset_raw, &log_env)?;
    classify_yield_asset_form(&asset_typed)
}

fn resolve_event_abi<'a>(
    raw: &str,
    span: SourceSpan,
    namespaces: &'a ProviderNamespaces,
    chain: Chain,
) -> Result<&'a Event, Diagnostic> {
    let Some((ns_name, event_name)) = raw.split_once("::") else {
        return Err(error(
            DiagCode::E3103,
            span,
            format!("invalid event reference `{raw}` (expected `<namespace>::<EventName>`)"),
        ));
    };
    if event_name.contains("::") {
        return Err(error(
            DiagCode::E3103,
            span,
            format!("invalid event reference `{raw}` (expected `<namespace>::<EventName>`)"),
        ));
    }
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
    let matches = resolved
        .abi()
        .events
        .get(event_name)
        .map_or(&[][..], Vec::as_slice);
    let [event_abi] = matches else {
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
    Ok(event_abi)
}

fn event_field_types<'a>(
    event: &'a Event,
    span: SourceSpan,
) -> Result<EventFields<'a>, Diagnostic> {
    let mut fields: EventFields<'a> = SmallVec::new();
    for param in &event.inputs {
        if param.name.is_empty() {
            continue;
        }
        let ty = event_param_recipe_type(param, span)?;
        let name = param.name.as_str();
        if let Some((_, slot)) = fields.iter_mut().find(|(existing, _)| *existing == name) {
            *slot = ty;
        } else {
            fields.push((name, ty));
        }
    }
    Ok(fields)
}

fn event_param_recipe_type(param: &EventParam, span: SourceSpan) -> Result<RecipeType, Diagnostic> {
    if param.components.is_empty()
        && let Some(ty) = canonical_event_scalar_type(param.ty.as_str())
    {
        return Ok(ty);
    }
    let shape = event_param_shape(param, span)?;
    Ok(shape_to_event_recipe_type(&shape))
}

/// Fast-path mapping for canonical Solidity scalar event parameter types, avoiding temporary
/// `Param` allocations and `AbiShape` construction. Returns `None` for arrays, tuples, or any
/// non-canonical/unrecognized type so the fallback reports identical `E3103` diagnostics.
fn canonical_event_scalar_type(ty: &str) -> Option<RecipeType> {
    match ty {
        "uint256" | "uint" => return Some(RecipeType::Uint),
        "address" => return Some(RecipeType::Address(Provenance::Event)),
        "bool" => return Some(RecipeType::Bool),
        "bytes32" => return Some(RecipeType::FixedBytes(32)),
        "bytes" => return Some(RecipeType::Bytes),
        "string" => return Some(RecipeType::Text),
        "int256" | "int" => return Some(RecipeType::Int),
        _ => {}
    }
    if let Some(bits) = ty.strip_prefix("uint") {
        return is_canonical_int_bits(bits).then_some(RecipeType::Uint);
    }
    if let Some(bits) = ty.strip_prefix("int") {
        return is_canonical_int_bits(bits).then_some(RecipeType::Int);
    }
    if let Some(len) = ty.strip_prefix("bytes") {
        return parse_canonical_fixed_bytes_len(len).map(RecipeType::FixedBytes);
    }
    None
}

fn is_canonical_int_bits(bits: &str) -> bool {
    let bytes = bits.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 || bytes.first() == Some(&b'0') {
        return false;
    }
    let mut val = 0u16;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return false;
        }
        val = val
            .saturating_mul(10)
            .saturating_add(u16::from(b.wrapping_sub(b'0')));
    }
    (8..=256).contains(&val) && val.is_multiple_of(8)
}

fn parse_canonical_fixed_bytes_len(len: &str) -> Option<u8> {
    let bytes = len.as_bytes();
    if bytes.is_empty() || bytes.len() > 2 || bytes.first() == Some(&b'0') {
        return None;
    }
    let mut val = 0u8;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.saturating_mul(10).saturating_add(b.wrapping_sub(b'0'));
    }
    (1..=32).contains(&val).then_some(val)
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
/// unknown event fields always report `E3103`, while collecting the minimal `(Root, field)` set
/// referenced by the expression so `build_minimal_log_env` copies only needed bindings.
fn check_log_fields_and_collect_roots<'a>(
    expr: &'a RecipeExpr,
    event_fields: &EventFields<'_>,
    needed: &mut SmallVec<[(Root, &'a str); 8]>,
) -> Result<(), Diagnostic> {
    match expr {
        RecipeExpr::Root { root, field, span } => {
            if *root == Root::Log
                && field != "emitter"
                && field != "origin"
                && find_event_field(event_fields, field.as_str()).is_none()
            {
                return Err(error(
                    DiagCode::E3103,
                    *span,
                    format!("unknown event field `log.{field}`"),
                ));
            }
            needed.push((*root, field.as_str()));
            Ok(())
        }
        RecipeExpr::Field { base, .. }
        | RecipeExpr::Position { base, .. }
        | RecipeExpr::Unary { operand: base, .. } => {
            check_log_fields_and_collect_roots(base, event_fields, needed)
        }
        RecipeExpr::Index { base, key, .. } => {
            check_log_fields_and_collect_roots(base, event_fields, needed)?;
            check_log_fields_and_collect_roots(key, event_fields, needed)
        }
        RecipeExpr::Binary { lhs, rhs, .. } => {
            check_log_fields_and_collect_roots(lhs, event_fields, needed)?;
            check_log_fields_and_collect_roots(rhs, event_fields, needed)
        }
        RecipeExpr::Conditional {
            condition,
            then,
            otherwise,
            ..
        } => {
            check_log_fields_and_collect_roots(condition, event_fields, needed)?;
            check_log_fields_and_collect_roots(then, event_fields, needed)?;
            check_log_fields_and_collect_roots(otherwise, event_fields, needed)
        }
        RecipeExpr::List { items, .. }
        | RecipeExpr::Builtin { args: items, .. }
        | RecipeExpr::Call { args: items, .. } => {
            for item in items {
                check_log_fields_and_collect_roots(item, event_fields, needed)?;
            }
            Ok(())
        }
        RecipeExpr::Object { fields, .. } => {
            for (_, val) in fields {
                check_log_fields_and_collect_roots(val, event_fields, needed)?;
            }
            Ok(())
        }
        RecipeExpr::For(comp) => {
            check_log_fields_and_collect_roots(&comp.collection, event_fields, needed)?;
            if let Some(k) = &comp.key {
                check_log_fields_and_collect_roots(k, event_fields, needed)?;
            }
            check_log_fields_and_collect_roots(&comp.value, event_fields, needed)?;
            if let Some(f) = &comp.filter {
                check_log_fields_and_collect_roots(f, event_fields, needed)?;
            }
            Ok(())
        }
        RecipeExpr::Literal { .. } | RecipeExpr::Local { .. } => Ok(()),
    }
}

/// Extracts `(root_name, field_name, span)` when `id` is a simple 1-step `root.field` traversal.
fn try_simple_root_expr(arena: &AstArena, id: ExprId) -> Option<(&str, &str, SourceSpan)> {
    let expr = arena.get_expr(id)?;
    let ExprKind::Traversal { root, ops } = expr.kind else {
        return None;
    };
    let ExprKind::Var(root_sym) = arena.get_expr(root)?.kind else {
        return None;
    };
    let [step] = arena.traversal_ops(ops) else {
        return None;
    };
    let TraversalOpKind::GetAttr(field_sym) = step.kind else {
        return None;
    };
    let root_name = arena.resolve(root_sym)?;
    let field_name = arena.resolve(field_sym)?;
    let span = SourceSpan::new(expr.span.file_id, expr.span.start, step.span.end);
    Some((root_name, field_name, span))
}

/// Fast-path direct typechecker for simple `root.field` expressions, skipping intermediate
/// `RecipeExpr` heap allocation and `Checker` setup. Returns `None` for any complex, unknown,
/// or error case so `recipe::lower` + `recipe::typecheck` produces identical diagnostics.
fn try_typecheck_simple_root(arena: &AstArena, id: ExprId, env: &Env) -> Option<TypedExpr> {
    if env.site == Site::Eligibility {
        return None;
    }
    let (root_name, field_name, span) = try_simple_root_expr(arena, id)?;
    let (slot, ty) = match root_name {
        "read" => {
            let ty = env.reads.get(field_name)?;
            (Slot::Read(String::from(field_name)), copy_recipe_type(ty))
        }
        "contract" => {
            if !env.contracts.contains(field_name) {
                return None;
            }
            (
                Slot::Contract(String::from(field_name)),
                RecipeType::Address(Provenance::Contract),
            )
        }
        "deployment" => {
            if !env.deployments.contains(field_name) {
                return None;
            }
            (
                Slot::Deployment(String::from(field_name)),
                RecipeType::Address(Provenance::Contract),
            )
        }
        "self" => match field_name {
            "account" => (Slot::Account, RecipeType::Address(Provenance::Holder)),
            "chain" => (Slot::Chain, RecipeType::Uint),
            "id" if env.identity == IdentityKind::Bound => (Slot::Id, RecipeType::Uint),
            "id" | "initial" => return None,
            attr => {
                let ty = env.attrs.get(attr)?;
                (Slot::Attr(String::from(attr)), copy_recipe_type(ty))
            }
        },
        "vars" => {
            let ty = env.vars.get(field_name)?;
            (Slot::Var(String::from(field_name)), copy_recipe_type(ty))
        }
        "snapshot" => match field_name {
            "timestamp" => (Slot::Timestamp, RecipeType::Uint),
            "number" => (Slot::Number, RecipeType::Uint),
            _ => return None,
        },
        _ => return None,
    };
    Some(TypedExpr {
        ty,
        span,
        node: Node::Slot(slot),
    })
}

fn typecheck_expr_fast(arena: &AstArena, id: ExprId, env: &Env) -> Result<TypedExpr, Diagnostic> {
    if let Some(typed) = try_typecheck_simple_root(arena, id, env) {
        return Ok(typed);
    }
    let lowered = recipe::lower(arena, id)?;
    recipe::typecheck(&lowered, env)
}

const fn map_key_type(ty: &RecipeType) -> Option<RecipeType> {
    match ty {
        RecipeType::Text => Some(RecipeType::Text),
        RecipeType::Address(provenance) => Some(RecipeType::Address(*provenance)),
        RecipeType::Uint => Some(RecipeType::Uint),
        _ => None,
    }
}

/// Compiles `emitters`: either a map comprehension (`{ for ... : k => v }`) or a literal map
/// object `{ (expr) = origin }` where keys are addresses and values are addresses or strings.
fn compile_emitters_map(arena: &AstArena, id: ExprId, env: &Env) -> Result<TypedExpr, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3107, env_span_fallback(), "missing `emitters`"))?;
    // Support literal `{ (expr) = origin }` (used by e.g. `{ (contract.token) = read.pool }`)
    // by constructing the exact synthesized `Node::For` map AST expected by `resolve.rs`.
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
        if let Some(typed) = try_compile_emitters_object_fast(arena, items, expr.span, env)? {
            validate_emitters_type(&typed)?;
            return Ok(typed);
        }
        let typed = compile_emitters_object_slow(arena, items, expr.span, env)?;
        validate_emitters_type(&typed)?;
        return Ok(typed);
    }

    let typed = typecheck_expr_fast(arena, id, env)?;
    validate_emitters_type(&typed)?;
    Ok(typed)
}

fn try_compile_emitters_object_fast(
    arena: &AstArena,
    items: &[ObjectEntry],
    span: SourceSpan,
    env: &Env,
) -> Result<Option<TypedExpr>, Diagnostic> {
    let mut pairs: SmallVec<[(TypedExpr, TypedExpr, SourceSpan); 4]> =
        SmallVec::with_capacity(items.len());
    for entry in items {
        let key_typed = match entry.key {
            ObjectKeyKind::Expr(k) => typecheck_expr_fast(arena, k, env)?,
            ObjectKeyKind::Ident(sym) => {
                let text = arena.resolve(sym).unwrap_or_default();
                TypedExpr {
                    ty: RecipeType::Text,
                    span: entry.key_span,
                    node: Node::Literal(recipe::Literal::Text(String::from(text))),
                }
            }
        };
        let val_typed = typecheck_expr_fast(arena, entry.value, env)?;
        pairs.push((key_typed, val_typed, entry.key_span));
    }
    let Some((first_k, first_v, _)) = pairs.first() else {
        return Ok(None);
    };
    let Some(map_key_ty) = map_key_type(&first_k.ty) else {
        return Ok(None);
    };
    if matches!(first_k.ty, RecipeType::Call(_))
        || matches!(first_v.ty, RecipeType::Call(_))
        || pairs
            .iter()
            .skip(1)
            .any(|(k, v, _)| k.ty != first_k.ty || v.ty != first_v.ty)
    {
        return Ok(None);
    }

    let k_ty = copy_recipe_type(&first_k.ty);
    let v_ty = copy_recipe_type(&first_v.ty);
    let make_pair_ty = || {
        RecipeType::Tuple(vec![
            (Some(String::from("k")), copy_recipe_type(&k_ty)),
            (Some(String::from("v")), copy_recipe_type(&v_ty)),
        ])
    };
    let mut pair_nodes = Vec::with_capacity(pairs.len());
    for (key_typed, val_typed, entry_span) in pairs {
        pair_nodes.push(TypedExpr {
            ty: make_pair_ty(),
            span: entry_span,
            node: Node::Tuple(vec![
                (Some(String::from("k")), key_typed),
                (Some(String::from("v")), val_typed),
            ]),
        });
    }
    let collection = TypedExpr {
        ty: RecipeType::List(Box::new(make_pair_ty())),
        span,
        node: Node::List(pair_nodes),
    };
    let key = Some(TypedExpr {
        ty: copy_recipe_type(&k_ty),
        span,
        node: Node::Field {
            base: Box::new(TypedExpr {
                ty: make_pair_ty(),
                span,
                node: Node::Local(String::from("__em")),
            }),
            position: 0,
            name: Some(String::from("k")),
        },
    });
    let value = TypedExpr {
        ty: copy_recipe_type(&v_ty),
        span,
        node: Node::Field {
            base: Box::new(TypedExpr {
                ty: make_pair_ty(),
                span,
                node: Node::Local(String::from("__em")),
            }),
            position: 1,
            name: Some(String::from("v")),
        },
    };
    Ok(Some(TypedExpr {
        ty: RecipeType::Map(Box::new(map_key_ty), Box::new(v_ty)),
        span,
        node: Node::For(Box::new(recipe::TypedFor {
            key_var: None,
            value_var: String::from("__em"),
            collection,
            key,
            value,
            filter: None,
        })),
    }))
}

fn compile_emitters_object_slow(
    arena: &AstArena,
    items: &[ObjectEntry],
    span: SourceSpan,
    env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let mut pair_exprs = Vec::with_capacity(items.len());
    for entry in items {
        let key_expr = match entry.key {
            ObjectKeyKind::Expr(k) => recipe::lower(arena, k)?,
            ObjectKeyKind::Ident(sym) => {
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
            span,
        },
        key: Some(RecipeExpr::Field {
            base: Box::new(RecipeExpr::Local {
                name: String::from("__em"),
                span,
            }),
            name: String::from("k"),
            span,
        }),
        value: RecipeExpr::Field {
            base: Box::new(RecipeExpr::Local {
                name: String::from("__em"),
                span,
            }),
            name: String::from("v"),
            span,
        },
        filter: None,
        span,
    }));
    recipe::typecheck(&synth, env)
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
    event_fields: &EventFields<'_>,
    action_env: &Env,
    fallback: SourceSpan,
) -> Result<Vec<(String, TypedExpr)>, Diagnostic> {
    let Some(expr) = arena.get_expr(id) else {
        return Err(error(
            DiagCode::E3101,
            fallback,
            "schema field requires an object",
        ));
    };
    let ExprKind::Object(entries) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "schema field requires an object",
        ));
    };
    let items = arena.object_entries(entries);
    if items.len() <= 16 {
        let mut fields: SmallVec<[(&str, ExprId); 8]> = SmallVec::with_capacity(items.len());
        for entry in items {
            let key = match entry.key {
                ObjectKeyKind::Ident(sym) => arena
                    .resolve(sym)
                    .ok_or_else(|| error(DiagCode::E3101, entry.key_span, "invalid schema key"))?,
                ObjectKeyKind::Expr(key_expr) => string(arena, key_expr, entry.key_span)?.0,
            };
            if fields.iter().any(|(existing, _)| *existing == key) {
                return Err(error(
                    DiagCode::E2105,
                    entry.key_span,
                    format!("duplicate schema property {key}"),
                ));
            }
            fields.push((key, entry.value));
        }
        fields.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut out = Vec::with_capacity(fields.len());
        for (field_name, val_id) in fields {
            out.push(compile_filter_entry(
                arena,
                field_name,
                val_id,
                event_fields,
                action_env,
                fallback,
            )?);
        }
        return Ok(out);
    }

    let fields = object_fields(arena, id, fallback)?;
    let mut out = Vec::with_capacity(fields.len());
    for (field_name, &val_id) in &fields {
        out.push(compile_filter_entry(
            arena,
            field_name,
            val_id,
            event_fields,
            action_env,
            fallback,
        )?);
    }
    Ok(out)
}

fn compile_filter_entry(
    arena: &AstArena,
    field_name: &str,
    val_id: ExprId,
    event_fields: &EventFields<'_>,
    action_env: &Env,
    fallback: SourceSpan,
) -> Result<(String, TypedExpr), Diagnostic> {
    let Some(expected_ty) = find_event_field(event_fields, field_name) else {
        return Err(error(
            DiagCode::E3103,
            arena.get_expr(val_id).map_or(fallback, |e| e.span),
            format!("unknown event field `{field_name}` in `yields_discovered.filter`"),
        ));
    };
    let typed = typecheck_expr_fast(arena, val_id, action_env)?;
    let coerced = recipe::coerce(typed, expected_ty, DiagCode::E3107)?;
    Ok((String::from(field_name), coerced))
}

fn compile_origin_assets(
    arena: &AstArena,
    id: ExprId,
    observe_env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let typed = typecheck_expr_fast(arena, id, observe_env)?;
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

/// Builds a demand-driven `log`-enabled environment containing ONLY the `(Root, field)` bindings
/// referenced by the expression being typechecked, avoiding deep-cloning the entire `action_env`.
fn build_minimal_log_env(
    action_env: &Env,
    key: &TransitionKey,
    event_fields: &EventFields<'_>,
    needed: &[(Root, &str)],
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

    for &(root, field) in needed {
        match root {
            Root::SelfRef => {
                if !env.attrs.contains_key(field)
                    && let Some(ty) = action_env.attrs.get(field)
                {
                    env.attrs.insert(String::from(field), copy_recipe_type(ty));
                }
            }
            Root::Read => {
                if !env.reads.contains_key(field)
                    && let Some(ty) = action_env.reads.get(field)
                {
                    env.reads.insert(String::from(field), copy_recipe_type(ty));
                }
            }
            Root::Contract => {
                if action_env.contracts.contains(field) && !env.contracts.contains(field) {
                    env.contracts.insert(String::from(field));
                }
            }
            Root::Deployment => {
                if action_env.deployments.contains(field) && !env.deployments.contains(field) {
                    env.deployments.insert(String::from(field));
                }
            }
            Root::Quote => {
                if !env.quotes.contains_key(field)
                    && let Some(ty) = action_env.quotes.get(field)
                {
                    env.quotes.insert(String::from(field), copy_recipe_type(ty));
                }
            }
            Root::Vars => {
                if !env.vars.contains_key(field)
                    && let Some(ty) = action_env.vars.get(field)
                {
                    env.vars.insert(String::from(field), copy_recipe_type(ty));
                }
            }
            Root::Log => {
                if !env.log.contains_key(field)
                    && let Some(ty) = find_event_field(event_fields, field)
                {
                    env.log.insert(String::from(field), copy_recipe_type(ty));
                }
            }
            Root::Snapshot | Root::Each | Root::Plan | Root::Pending | Root::Pool => {}
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_source;
    use crate::provider::compile_provider_namespaces;
    use hpm_domain::{FileId, SourceFile};
    use hpm_registry::ContractRegistry;
    use std::path::PathBuf;

    fn load_aero_namespaces() -> Result<ProviderNamespaces, String> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let registry = ContractRegistry::load_from_dir(&root.join("contracts"))
            .map_err(|e| format!("load registry: {e}"))?;
        let text = std::fs::read_to_string(root.join("protocols/aero/provider.hcl"))
            .map_err(|e| format!("read aero provider.hcl: {e}"))?;
        let src = SourceFile::new(FileId(1), "protocols/aero/provider.hcl", text)
            .map_err(|e| format!("source: {e}"))?;
        compile_provider_namespaces(&src, &registry).map_err(|e| format!("namespaces: {e:?}"))
    }

    fn base_action_env() -> Env {
        let mut env = Env::new(Site::Action {
            transition: TransitionKey::Harvest,
            part: ActionPart::Body,
        });
        env.identity = IdentityKind::Bound;
        env.reads.insert(
            String::from("pool_addr"),
            RecipeType::Address(Provenance::PinnedRead),
        );
        env.reads.insert(
            String::from("gauge"),
            RecipeType::Address(Provenance::PinnedRead),
        );
        env.reads.insert(
            String::from("wrapped_by_origin"),
            RecipeType::Map(
                Box::new(RecipeType::Text),
                Box::new(RecipeType::Address(Provenance::PinnedRead)),
            ),
        );
        env.reads.insert(
            String::from("program_table"),
            RecipeType::Map(
                Box::new(RecipeType::Text),
                Box::new(RecipeType::Tuple(vec![(
                    Some(String::from("token")),
                    RecipeType::Address(Provenance::PinnedRead),
                )])),
            ),
        );
        env.reads.insert(
            String::from("program_addr_table"),
            RecipeType::Map(
                Box::new(RecipeType::Text),
                Box::new(RecipeType::Address(Provenance::PinnedRead)),
            ),
        );
        env.contracts.insert(String::from("token"));
        env.contracts.insert(String::from("erc20"));
        env
    }

    fn parse_first_transition(hcl: &str) -> Result<(AstArena, BlockNode), String> {
        let src = SourceFile::new(FileId(2), "test.hcl", String::from(hcl))
            .map_err(|e| format!("source: {e}"))?;
        let parsed = parse_source(&src);
        if !parsed.diagnostics.diagnostics.is_empty() {
            return Err(format!(
                "parse errors: {:?}",
                parsed.diagnostics.diagnostics
            ));
        }
        let res = parsed
            .arena
            .blocks(&parsed.arena.top_blocks)
            .next()
            .ok_or_else(|| String::from("missing resource block"))?;
        let act = *children(&parsed.arena, res)
            .find(|c| c.kind == BlockKind::Transition)
            .ok_or_else(|| String::from("missing action block"))?;
        Ok((parsed.arena, act))
    }

    fn check_eq<T: PartialEq + core::fmt::Debug>(
        got: &T,
        want: &T,
        ctx: &str,
    ) -> Result<(), String> {
        if got == want {
            Ok(())
        } else {
            Err(format!("{ctx}: got {got:?}, want {want:?}"))
        }
    }

    #[test]
    fn canonical_event_scalar_matches_shape_fallback() -> Result<(), String> {
        let span = env_span_fallback();
        let mut valid_types = vec![
            String::from("address"),
            String::from("bool"),
            String::from("bytes"),
            String::from("string"),
            String::from("uint"),
            String::from("int"),
        ];
        for bits in (8..=256).step_by(8) {
            valid_types.push(format!("uint{bits}"));
            valid_types.push(format!("int{bits}"));
        }
        for len in 1..=32 {
            valid_types.push(format!("bytes{len}"));
        }
        for ty in &valid_types {
            let param = EventParam {
                ty: ty.clone(),
                name: String::from("p"),
                indexed: false,
                components: Vec::new(),
                internal_type: None,
            };
            let fast = canonical_event_scalar_type(ty.as_str())
                .ok_or_else(|| format!("expected fast path for `{ty}`"))?;
            let shape = event_param_shape(&param, span)
                .map_err(|e| format!("fallback shape for `{ty}`: {e:?}"))?;
            let slow = shape_to_event_recipe_type(&shape);
            check_eq(&fast, &slow, ty)?;
        }

        for rejected in [
            "uint0",
            "uint7",
            "uint08",
            "uint264",
            "int0",
            "int7",
            "int08",
            "bytes0",
            "bytes01",
            "bytes33",
            "uint256[]",
            "address[2]",
            "tuple",
            "function",
            "fixed128x18",
        ] {
            if canonical_event_scalar_type(rejected).is_some() {
                return Err(format!("expected fallback for `{rejected}`"));
            }
        }
        Ok(())
    }

    #[test]
    fn fast_emitters_matches_slow_path_ast_exactly() -> Result<(), String> {
        let hcl = r#"
resource "r" {
  action "harvest" {
    yields_discovered "single" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { to = self.account, from = read.gauge }
      asset    = log.emitter
      amount   = log.value
    }
    yields_discovered "multi_homo" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr, (contract.erc20) = read.gauge }
      filter   = { from = read.gauge }
      asset    = log.from
      amount   = log.value
    }
    yields_discovered "multi_hetero" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr, (read.gauge) = read.pool_addr }
      filter   = { from = read.gauge }
      asset    = log.emitter
      amount   = log.value
    }
  }
}
"#;
        let (arena, action) = parse_first_transition(hcl)?;
        let env = base_action_env();
        let namespaces = load_aero_namespaces()?;
        let observe_env = Env::new(Site::Observe);

        let specs = compile_yields_discovered(
            &arena,
            &action,
            &TransitionKey::Harvest,
            &env,
            &observe_env,
            &namespaces,
            Chain::Base,
        )
        .map_err(|e| format!("compile failed: {e:?}"))?;
        check_eq(&specs.len(), &3, "spec count")?;
        let first = specs.first().ok_or_else(|| String::from("missing first"))?;
        let filter_names: Vec<&str> = first.filter.iter().map(|(k, _)| k.as_str()).collect();
        check_eq(&filter_names, &vec!["from", "to"], "sorted filter names")?;

        for (block, spec) in children(&arena, &action)
            .filter(|c| c.kind == BlockKind::YieldsDiscovered)
            .zip(&specs)
        {
            let em_id = required_attr(&arena, block, "emitters")
                .map_err(|e| format!("emitters attr: {e:?}"))?;
            let expr = arena
                .get_expr(em_id)
                .ok_or_else(|| String::from("missing expr"))?;
            let ExprKind::Object(entries) = expr.kind else {
                return Err(String::from("expected object emitters"));
            };
            let slow = compile_emitters_object_slow(
                &arena,
                arena.object_entries(entries),
                expr.span,
                &env,
            )
            .map_err(|e| format!("slow emitters: {e:?}"))?;
            check_eq(&spec.emitters, &slow, "fast vs slow emitters AST")?;
        }
        Ok(())
    }

    const ALL_FOUR_FORMS_HCL: &str = r#"
resource "r" {
  action "harvest" {
    yields_discovered "f1" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge }
      asset    = log.emitter
      amount   = log.value
    }
    yields_discovered "f2" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge }
      asset    = log.from
      amount   = log.value
    }
    yields_discovered "f3" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge }
      asset    = native_if(log.from == read.wrapped_by_origin[log.origin], log.from)
      amount   = log.value
    }
    yields_discovered "f4_comp" {
      event         = "erc20::Transfer"
      emitters      = { (contract.token) = read.pool_addr }
      filter        = { from = read.gauge }
      asset         = read.program_table[join_key(log.origin, log.value)].token
      amount        = log.value
      origin_assets = read.origin_asset_map
    }
    yields_discovered "f4_direct" {
      event    = "erc20::Transfer"
      emitters = { (contract.token) = read.pool_addr }
      filter   = { from = read.gauge }
      asset    = read.program_addr_table[join_key(log.origin, log.value)]
      amount   = log.value
    }
  }
}
"#;

    #[test]
    fn all_four_yield_asset_forms_compile_cleanly() -> Result<(), String> {
        let namespaces = load_aero_namespaces()?;
        let env = base_action_env();
        let mut observe_env = Env::new(Site::Observe);
        observe_env.reads.insert(
            String::from("origin_asset_map"),
            RecipeType::Map(
                Box::new(RecipeType::Text),
                Box::new(RecipeType::List(Box::new(RecipeType::Asset(
                    Provenance::PinnedRead,
                )))),
            ),
        );

        let (arena, action) = parse_first_transition(ALL_FOUR_FORMS_HCL)?;
        let specs = compile_yields_discovered(
            &arena,
            &action,
            &TransitionKey::Harvest,
            &env,
            &observe_env,
            &namespaces,
            Chain::Base,
        )
        .map_err(|e| format!("all 4 forms failed: {e:?}"))?;
        let [s0, s1, s2, s3, s4] = specs.as_slice() else {
            return Err(format!("expected 5 specs, got {}", specs.len()));
        };
        check_eq(&s0.asset_form, &YieldAssetForm::LogEmitter, "f1")?;
        check_eq(
            &s1.asset_form,
            &YieldAssetForm::LogField(String::from("from")),
            "f2",
        )?;
        check_eq(
            &s2.asset_form,
            &YieldAssetForm::NativeIf {
                field: String::from("from"),
                wrapped_map_read: String::from("wrapped_by_origin"),
            },
            "f3",
        )?;
        check_eq(
            &s3.asset_form,
            &YieldAssetForm::ProgramTable {
                table_read: String::from("program_table"),
                program_id_field: String::from("value"),
                asset_component: Some(String::from("token")),
            },
            "f4_comp",
        )?;
        if s3.origin_assets.is_none() {
            return Err(String::from("expected origin_assets on f4_comp"));
        }
        check_eq(
            &s4.asset_form,
            &YieldAssetForm::ProgramTable {
                table_read: String::from("program_addr_table"),
                program_id_field: String::from("value"),
                asset_component: None,
            },
            "f4_direct",
        )?;
        Ok(())
    }

    #[test]
    fn yield_error_diagnostics_preserve_exact_codes() -> Result<(), String> {
        let namespaces = load_aero_namespaces()?;
        let env = base_action_env();
        let observe_env = Env::new(Site::Observe);
        let err_cases = [
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter\namount = log.missing",
                DiagCode::E3103,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter\namount = log.from",
                DiagCode::E3107,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter\namount = log.emitter",
                DiagCode::E3107,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.origin\namount = log.value",
                DiagCode::E3107,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.value\namount = log.value",
                DiagCode::E3107,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.missing\namount = log.value",
                DiagCode::E3103,
            ),
            (
                "event = \"erc20::Transfer::Extra\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter\namount = log.value",
                DiagCode::E3103,
            ),
            (
                "event = \"erc20::Transfer\"\nbogus = 1\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter\namount = log.value",
                DiagCode::E1001,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge }\nasset = log.emitter",
                DiagCode::E1001,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { from = read.gauge, \"from\" = self.account }\nasset = log.emitter\namount = log.value",
                DiagCode::E2105,
            ),
            (
                "event = \"erc20::Transfer\"\nemitters = { (contract.token) = read.pool_addr }\nfilter = { bogus = read.gauge }\nasset = log.emitter\namount = log.value",
                DiagCode::E3103,
            ),
        ];
        for (body, expected_code) in err_cases {
            let hcl = format!(
                "resource \"r\" {{\n  action \"harvest\" {{\n    yields_discovered \"a\" {{\n{body}\n    }}\n  }}\n}}\n"
            );
            let (arena, action) = parse_first_transition(&hcl)?;
            let Err(err) = compile_yields_discovered(
                &arena,
                &action,
                &TransitionKey::Harvest,
                &env,
                &observe_env,
                &namespaces,
                Chain::Base,
            ) else {
                return Err(format!("expected diagnostic for {body}"));
            };
            check_eq(&err.code, &expected_code, body)?;
        }
        Ok(())
    }

    #[test]
    fn duplicate_yields_discovered_over_sixteen_blocks_is_rejected() -> Result<(), String> {
        let namespaces = load_aero_namespaces()?;
        let env = base_action_env();
        let observe_env = Env::new(Site::Observe);
        let mut hcl = String::from("resource \"r\" {\n  action \"harvest\" {\n");
        for i in 0..17usize {
            let _ = std::fmt::Write::write_fmt(
                &mut hcl,
                format_args!(
                    "    yields_discovered \"y{i}\" {{\n      event = \"erc20::Transfer\"\n      emitters = {{ (contract.token) = read.pool_addr }}\n      filter = {{ from = read.gauge }}\n      asset = log.emitter\n      amount = log.value\n    }}\n"
                ),
            );
        }
        hcl.push_str(
            "    yields_discovered \"y0\" {\n      event = \"erc20::Transfer\"\n      emitters = { (contract.token) = read.pool_addr }\n      filter = { from = read.gauge }\n      asset = log.emitter\n      amount = log.value\n    }\n  }\n}\n",
        );
        let (arena, action) = parse_first_transition(&hcl)?;
        let Err(err) = compile_yields_discovered(
            &arena,
            &action,
            &TransitionKey::Harvest,
            &env,
            &observe_env,
            &namespaces,
            Chain::Base,
        ) else {
            return Err(String::from("expected E2105 duplicate yields_discovered"));
        };
        check_eq(&err.code, &DiagCode::E2105, "duplicate > 16")
    }
}

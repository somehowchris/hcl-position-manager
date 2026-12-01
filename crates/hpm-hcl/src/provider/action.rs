//! Type-checks provider `action` blocks, bounds, quotes, vars, preconditions, and verifies
//! (design §3.3, §3.5, DD-42, DD-44, DD-46).

use std::collections::{BTreeMap, BTreeSet};

use hpm_domain::{Chain, DiagCode, Diagnostic, SourceSpan};
use hpm_execution_ir::model::{
    AbiScalar, AbiShape, ArgPath, AttrName, Completion, RateKind, TokenStandard, TransitionKey,
    YieldClass,
};

use super::import::{check_amount, check_asset, check_bool, check_text, compile_flow_list};
use super::receipt::{BindsSpec, YieldsDiscoveredSpec, compile_binds, compile_yields_discovered};
use super::resource::{
    attributes, children, label, object_fields, object_text, optional_text, validate_fields,
};
use super::{ProviderCall, ProviderNamespaces, ResourceHeader, error, required_attr, string};
use crate::abi_shape::{output_value_shape, project_shape};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind};
use crate::recipe::{
    self, ActionPart, Env, Node, RecipeType, Site, Slot, TypedExpr, check_call_provenance,
};

/// Default gas hint when an action does not specify `gas_hint`.
const DEFAULT_ACTION_GAS_HINT: u64 = 250_000;

/// Typed `{ asset, amount }` flow recipe used by `consumes` and `valuation.holdings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRecipe {
    /// Asset expression (`asset`).
    pub asset: TypedExpr,
    /// Amount expression (`quantity` or `uint`).
    pub amount: TypedExpr,
}

/// How a yield's enforcement mode was declared in the provider.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed yield enforcement modes (§3.3)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum YieldEnforcementMode {
    /// `enforced = "min_out"`.
    MinOut,
    /// `enforced = "exact_out"`.
    ExactOut,
    /// `enforced = "none"`.
    None,
}

/// Typed `{ asset, amount, class, enforced, rate? }` entry in `action.yields`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YieldRecipe {
    /// Yielded asset expression (`asset`).
    pub asset: TypedExpr,
    /// Expected amount expression (`quantity` or `uint`).
    pub amount: TypedExpr,
    /// Yield class (`market` or `protocol_rate`).
    pub class: YieldClass,
    /// Declared enforcement mode.
    pub enforced: YieldEnforcementMode,
    /// Conversion rate kind (`fixed` or `variable`).
    pub rate: RateKind,
}

/// Typed `{ asset, spender, amount, standard? }` entry in `action.approve`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproveRecipe {
    /// Token or NFT collection (`asset` or `address`).
    pub asset: TypedExpr,
    /// Spender address (`address`).
    pub spender: TypedExpr,
    /// Amount (ERC-20) or token id (ERC-721).
    pub amount: TypedExpr,
    /// Token standard (`erc20` or `erc721`).
    pub standard: TokenStandard,
}

/// Named read-only `quote` call inside an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderQuote {
    /// Quote name referenced as `quote.<name>`.
    pub name: String,
    /// Manifest-backed read-only call.
    pub call: ProviderCall,
}

/// Typed `bound` kind on a provider `call`.
#[expect(clippy::exhaustive_enums, reason = "closed bound kinds (§3.3)")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionBoundKind {
    /// `bound "max_spent" { asset, amount, by }`.
    MaxSpent {
        /// Spent asset.
        asset: TypedExpr,
        /// Maximum spent amount.
        amount: TypedExpr,
    },
    /// `bound "min_received" { asset, amount, by }`.
    MinReceived {
        /// Received asset.
        asset: TypedExpr,
        /// Minimum received amount.
        amount: TypedExpr,
    },
    /// `bound "deadline" { at, by }`.
    Deadline {
        /// Deadline unix timestamp.
        at: TypedExpr,
    },
    /// `bound "recipient" { address, by }`.
    Recipient {
        /// Recipient address.
        address: TypedExpr,
    },
}

/// Where a bound is enforced inside a provider `call`.
#[expect(clippy::exhaustive_enums, reason = "closed BoundBy forms (§3.3)")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundBySpec {
    /// `by = arg("...")`.
    Arg(ArgPath),
    /// `by = tx_value()`.
    TxValue,
    /// `by = allowance()`.
    Allowance,
}

/// Typed `bound` block attached to an action `call`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionBoundSpec {
    /// Bound semantics and evaluated fields.
    pub kind: ActionBoundKind,
    /// Enforcement site (`arg`, `tx_value`, or `allowance`).
    pub by: BoundBySpec,
}

/// Typed `call "<name>"` block inside an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionCallSpec {
    /// Call label.
    pub name: String,
    /// Manifest-backed ABI call and pin.
    pub call: ProviderCall,
    /// Optional native ETH value (`value = ...`).
    pub value: Option<TypedExpr>,
    /// Declared bounds verified against the ABI inputs and action approvals.
    pub bounds: Vec<ActionBoundSpec>,
}

/// Typed `precondition "<name>"` block inside an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreconditionSpec {
    /// Precondition label.
    pub name: String,
    /// Boolean predicate.
    pub holds: TypedExpr,
    /// Reason shown when `holds` is false.
    pub reason: TypedExpr,
    /// True when the predicate or reason depends on `quote.*` or action-local `vars.*`.
    pub uses_bind_stage: bool,
}

/// Expected post-apply read-back relation in a `verify` block.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed verify comparison modes (§3.3)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyExpectation {
    /// `equals = Expr`.
    Equals(TypedExpr),
    /// `at_least = Expr`.
    AtLeast(TypedExpr),
}

/// Typed `verify "<name>"` block inside an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifySpec {
    /// Verification label.
    pub name: String,
    /// Read-only call executed after inclusion.
    pub call: ProviderCall,
    /// Optional projected tuple field path.
    pub field: Option<String>,
    /// Comparison expectation (`equals` or `at_least`).
    pub expected: VerifyExpectation,
    /// Failure reason (`E7104`).
    pub reason: TypedExpr,
}

/// Complete typed compilation of one `action` block on one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderAction {
    /// Transition key (`Create`, `Increase`, `Decrease`, `Update(attr)`, `Harvest`, `Destroy`).
    pub key: TransitionKey,
    /// Consumed assets.
    pub consumes: Vec<FlowRecipe>,
    /// Yielded assets.
    pub yields: Vec<YieldRecipe>,
    /// Required approvals.
    pub approves: Vec<ApproveRecipe>,
    /// Follow-up `update` attributes appended in the same round.
    pub followed_by: Vec<AttrName>,
    /// Immediate vs deferred completion.
    pub completion: Completion,
    /// Mandatory reversibility expression (DD-46).
    pub reversibility: TypedExpr,
    /// Gas estimate hint.
    pub gas_hint: u64,
    /// Action-scoped read-only quotes (run at bind time).
    pub quotes: Vec<ProviderQuote>,
    /// Action-scoped variables (evaluated sequentially after quotes).
    pub vars: Vec<(String, TypedExpr)>,
    /// Ordered ABI calls with proven arguments (`E3108`) and verified bounds (`E3105`).
    pub calls: Vec<ActionCallSpec>,
    /// Action preconditions (partitioned by `uses_bind_stage`).
    pub preconditions: Vec<PreconditionSpec>,
    /// Post-execution read-back verifications.
    pub verifies: Vec<VerifySpec>,
    /// Optional ERC-721 `binds` rule on `create` of a bound resource.
    pub binds: Option<BindsSpec>,
    /// Discovered receipt-event yield rules (`yields_discovered`).
    pub yields_discovered: Vec<YieldsDiscoveredSpec>,
}

pub(super) fn compile_all(
    arena: &AstArena,
    resource_block: &BlockNode,
    header: &ResourceHeader,
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<BTreeMap<TransitionKey, ProviderAction>, Diagnostic> {
    let mut actions = BTreeMap::new();
    for block in children(arena, resource_block).filter(|c| c.kind == BlockKind::Transition) {
        let key = action_key(arena, block)?;
        let action = compile_one(arena, block, key, header, observe_env, namespaces, chain)?;
        let key_out = match &action.key {
            TransitionKey::Create => TransitionKey::Create,
            TransitionKey::Increase => TransitionKey::Increase,
            TransitionKey::Decrease => TransitionKey::Decrease,
            TransitionKey::Update(attr) => TransitionKey::Update(
                AttrName::new(attr.as_str())
                    .map_err(|e| error(DiagCode::E3101, block.ident_span, e.to_string()))?,
            ),
            TransitionKey::Harvest => TransitionKey::Harvest,
            TransitionKey::Destroy => TransitionKey::Destroy,
        };
        actions.insert(key_out, action);
    }
    Ok(actions)
}

fn action_key(arena: &AstArena, block: &BlockNode) -> Result<TransitionKey, Diagnostic> {
    let kind = label(arena, block, 0)?;
    match kind {
        "create" => Ok(TransitionKey::Create),
        "increase" => Ok(TransitionKey::Increase),
        "decrease" => Ok(TransitionKey::Decrease),
        "update" => {
            let attr = label(arena, block, 1)?;
            let attr = AttrName::new(attr)
                .map_err(|err| error(DiagCode::E3101, block.ident_span, err.to_string()))?;
            Ok(TransitionKey::Update(attr))
        }
        "harvest" => Ok(TransitionKey::Harvest),
        "destroy" => Ok(TransitionKey::Destroy),
        _ => Err(error(
            DiagCode::E2107,
            block.ident_span,
            format!("unknown provider action `{kind}`"),
        )),
    }
}

fn build_action_env(
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    header: &ResourceHeader,
    chain: Chain,
    key: &TransitionKey,
    span: SourceSpan,
) -> Result<Env, Diagnostic> {
    let key_copy = match key {
        TransitionKey::Create => TransitionKey::Create,
        TransitionKey::Increase => TransitionKey::Increase,
        TransitionKey::Decrease => TransitionKey::Decrease,
        TransitionKey::Update(attr) => TransitionKey::Update(
            AttrName::new(attr.as_str())
                .map_err(|err| error(DiagCode::E3101, span, err.to_string()))?,
        ),
        TransitionKey::Harvest => TransitionKey::Harvest,
        TransitionKey::Destroy => TransitionKey::Destroy,
    };
    let mut env = namespaces.recipe_env(
        chain,
        Site::Action {
            transition: key_copy,
            part: ActionPart::Body,
        },
    );
    env.identity = header.spec.identity;
    env.initial = header.spec.initial;
    env.funding = header.spec.funding;
    env.attrs.extend(
        header
            .fields
            .iter()
            .map(|(name, field)| (String::from(name.as_str()), field.recipe_type())),
    );
    for (name, ty) in &observe_env.reads {
        env.reads
            .insert(String::from(name.as_str()), copy_recipe_type(ty));
    }
    for (name, ty) in &observe_env.vars {
        env.vars
            .insert(String::from(name.as_str()), copy_recipe_type(ty));
    }
    Ok(env)
}

pub(super) fn copy_recipe_type(ty: &RecipeType) -> RecipeType {
    match ty {
        RecipeType::Bool => RecipeType::Bool,
        RecipeType::Uint => RecipeType::Uint,
        RecipeType::Int => RecipeType::Int,
        RecipeType::Address(p) => RecipeType::Address(*p),
        RecipeType::Bytes => RecipeType::Bytes,
        RecipeType::FixedBytes(n) => RecipeType::FixedBytes(*n),
        RecipeType::Text => RecipeType::Text,
        RecipeType::Asset(p) => RecipeType::Asset(*p),
        RecipeType::Quantity => RecipeType::Quantity,
        RecipeType::Bps => RecipeType::Bps,
        RecipeType::List(inner) => RecipeType::List(Box::new(copy_recipe_type(inner))),
        RecipeType::Map(k, v) => {
            RecipeType::Map(Box::new(copy_recipe_type(k)), Box::new(copy_recipe_type(v)))
        }
        RecipeType::Tuple(fields) => RecipeType::Tuple(
            fields
                .iter()
                .map(|(n, t)| (n.as_deref().map(String::from), copy_recipe_type(t)))
                .collect(),
        ),
        RecipeType::Reversibility => RecipeType::Reversibility,
        RecipeType::Call(inner) => RecipeType::Call(Box::new(copy_recipe_type(inner))),
        RecipeType::Nothing => RecipeType::Nothing,
    }
}

fn compile_one(
    arena: &AstArena,
    block: &BlockNode,
    key: TransitionKey,
    header: &ResourceHeader,
    observe_env: &Env,
    namespaces: &ProviderNamespaces,
    chain: Chain,
) -> Result<ProviderAction, Diagnostic> {
    validate_fields(
        arena,
        block,
        &[
            "consumes",
            "yields",
            "approve",
            "followed_by",
            "completion",
            "reversibility",
            "gas_hint",
        ],
    )?;
    check_reserved_action_children(arena, block)?;

    let completion = match optional_text(arena, block, "completion")? {
        None | Some(("immediate", _)) => Completion::Immediate,
        Some(("deferred", span)) => {
            return Err(error(
                DiagCode::E1212,
                span,
                "deferred completion (`settle`) is not supported in this release",
            ));
        }
        Some((other, span)) => {
            return Err(error(
                DiagCode::E3101,
                span,
                format!("unknown completion `{other}` (expected `immediate` or `deferred`)"),
            ));
        }
    };
    let gas_hint = parse_gas_hint(arena, block)?;
    let mut env = build_action_env(
        observe_env,
        namespaces,
        header,
        chain,
        &key,
        block.ident_span,
    )?;
    let observe_var_names: BTreeSet<String> = observe_env
        .vars
        .keys()
        .map(|k| String::from(k.as_str()))
        .collect();

    // 1. Quotes first (actions see reads -> quotes -> vars -> calls/preconditions/flows).
    let quotes = compile_quotes(arena, block, namespaces, chain, &mut env)?;
    // 2. Action-level vars in declaration order.
    let vars = compile_vars(arena, block, &mut env)?;
    // 3. Reversibility (mandatory: E1213).
    let reversibility = compile_reversibility(arena, block, &env)?;
    // 4. Flows & approvals.
    let consumes = match arena.find_attr(block, "consumes") {
        Some(attr) => compile_flow_list(arena, attr.value, &env, attr.span)?,
        None => Vec::new(),
    };
    let yields = match arena.find_attr(block, "yields") {
        Some(attr) => compile_yields(arena, attr.value, &env, attr.span)?,
        None => Vec::new(),
    };
    let approves = match arena.find_attr(block, "approve") {
        Some(attr) => compile_approves(arena, attr.value, &env, attr.span)?,
        None => Vec::new(),
    };
    let followed_by = header.spec.followed_by.get(&key).map_or_default(|list| {
        list.iter()
            .filter_map(|name| AttrName::new(name.as_str()).ok())
            .collect()
    });
    // 5. Calls (with bounds E3105 + provenance E3108), preconditions, verifies.
    let approval_presence = if approves.is_empty() {
        ApprovalPresence::NoApprovals
    } else {
        ApprovalPresence::HasApprovals
    };
    let calls = compile_action_calls(arena, block, namespaces, chain, &env, approval_presence)?;
    let preconditions = compile_preconditions(arena, block, &env, &observe_var_names)?;
    let verifies = compile_verifies(arena, block, namespaces, chain, &env)?;
    let binds = compile_binds(arena, block, &key, header.spec.identity, namespaces, chain)?;
    let yields_discovered =
        compile_yields_discovered(arena, block, &key, &env, observe_env, namespaces, chain)?;

    Ok(ProviderAction {
        key,
        consumes,
        yields,
        approves,
        followed_by,
        completion,
        reversibility,
        gas_hint,
        quotes,
        vars,
        calls,
        preconditions,
        verifies,
        binds,
        yields_discovered,
    })
}

fn check_reserved_action_children(arena: &AstArena, block: &BlockNode) -> Result<(), Diagnostic> {
    for child in children(arena, block) {
        match child.kind {
            BlockKind::Vars
            | BlockKind::Quote
            | BlockKind::Call
            | BlockKind::Precondition
            | BlockKind::Verify
            | BlockKind::Binds
            | BlockKind::YieldsDiscovered => {}
            BlockKind::Gate | BlockKind::Settle | BlockKind::Estimate => {
                let name = arena.resolve(child.ident).unwrap_or("block");
                return Err(error(
                    DiagCode::E1212,
                    child.ident_span,
                    format!("action `{name}` block is not supported in this release"),
                ));
            }
            _ => {
                let name = arena.resolve(child.ident).unwrap_or("block");
                return Err(error(
                    DiagCode::E1001,
                    child.ident_span,
                    format!("unexpected block `{name}` inside `action`"),
                ));
            }
        }
    }
    Ok(())
}

fn parse_gas_hint(arena: &AstArena, block: &BlockNode) -> Result<u64, Diagnostic> {
    let Some(attr) = arena.find_attr(block, "gas_hint") else {
        return Ok(DEFAULT_ACTION_GAS_HINT);
    };
    let expr = arena
        .get_expr(attr.value)
        .ok_or_else(|| error(DiagCode::E3101, attr.span, "missing `gas_hint`"))?;
    let ExprKind::Int { value, .. } = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "`gas_hint` must be a non-negative integer",
        ));
    };
    Ok(value)
}

fn compile_reversibility(
    arena: &AstArena,
    block: &BlockNode,
    env: &Env,
) -> Result<TypedExpr, Diagnostic> {
    let Some(attr) = arena.find_attr(block, "reversibility") else {
        return Err(error(
            DiagCode::E1213,
            block.ident_span,
            "every provider action must declare `reversibility` (e.g. `reversible()`, `permanent()`, `locked_until(...)`, or `queued_exit(...)`)",
        ));
    };
    let expr = recipe::typecheck(&recipe::lower(arena, attr.value)?, env)?;
    if expr.ty != RecipeType::Reversibility {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            format!(
                "`reversibility` must evaluate to `reversibility`, got `{}`",
                expr.ty
            ),
        ));
    }
    Ok(expr)
}

fn compile_quotes(
    arena: &AstArena,
    block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &mut Env,
) -> Result<Vec<ProviderQuote>, Diagnostic> {
    let mut quotes = Vec::new();
    for child in children(arena, block).filter(|c| c.kind == BlockKind::Quote) {
        validate_fields(arena, child, &["call", "target", "pin", "static"])?;
        let name = label(arena, child, 0)?;
        if env.quotes.contains_key(name) {
            return Err(error(
                DiagCode::E2105,
                child.ident_span,
                format!("duplicate `quote` `{name}`"),
            ));
        }
        let call = namespaces.compile_call(arena, child, chain, env)?;
        let RecipeType::Call(result) = &call.call.ty else {
            return Err(error(
                DiagCode::E3101,
                call.call.span,
                "expected a typed ABI call in `quote`",
            ));
        };
        env.quotes
            .insert(String::from(name), copy_recipe_type(result));
        quotes.push(ProviderQuote {
            name: String::from(name),
            call,
        });
    }
    Ok(quotes)
}

pub(super) fn compile_vars(
    arena: &AstArena,
    block: &BlockNode,
    env: &mut Env,
) -> Result<Vec<(String, TypedExpr)>, Diagnostic> {
    let mut vars = Vec::new();
    for child in children(arena, block).filter(|c| c.kind == BlockKind::Vars) {
        for attr in attributes(arena, child) {
            let name = arena
                .resolve(attr.key)
                .ok_or_else(|| error(DiagCode::E3101, attr.key_span, "invalid var name"))?;
            if env.vars.contains_key(name) {
                return Err(error(
                    DiagCode::E2105,
                    attr.key_span,
                    format!("duplicate `vars` binding `{name}`"),
                ));
            }
            let expr = recipe::typecheck(&recipe::lower(arena, attr.value)?, env)?;
            env.vars
                .insert(String::from(name), copy_recipe_type(&expr.ty));
            vars.push((String::from(name), expr));
        }
    }
    Ok(vars)
}

fn compile_yields(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
    fallback: SourceSpan,
) -> Result<Vec<YieldRecipe>, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3101, fallback, "missing `yields` list"))?;
    let ExprKind::Array(items) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "`yields` must be a list of yield objects",
        ));
    };
    let mut out = Vec::new();
    for &item_id in arena.expr_list(items) {
        let fields = object_fields(arena, item_id, expr.span)?;
        if let Some((&bad, _)) = fields
            .iter()
            .find(|(k, _)| !matches!(**k, "asset" | "amount" | "class" | "enforced" | "rate"))
        {
            return Err(error(
                DiagCode::E1001,
                expr.span,
                format!("unexpected `yields` field `{bad}`"),
            ));
        }
        let asset_id = *fields
            .get("asset")
            .ok_or_else(|| error(DiagCode::E1001, expr.span, "`yields` missing `asset`"))?;
        let amount_id = *fields
            .get("amount")
            .ok_or_else(|| error(DiagCode::E1001, expr.span, "`yields` missing `amount`"))?;
        let (class_str, class_span) = object_text(arena, &fields, "class", expr.span)?;
        let class = match class_str {
            "market" => YieldClass::Market,
            "protocol_rate" => YieldClass::ProtocolRate,
            _ => {
                return Err(error(
                    DiagCode::E3101,
                    class_span,
                    format!(
                        "unknown yield class `{class_str}` (expected `market` or `protocol_rate`)"
                    ),
                ));
            }
        };
        let (enf_str, enf_span) = object_text(arena, &fields, "enforced", expr.span)?;
        let enforced = match enf_str {
            "min_out" => YieldEnforcementMode::MinOut,
            "exact_out" => YieldEnforcementMode::ExactOut,
            "none" => YieldEnforcementMode::None,
            _ => {
                return Err(error(
                    DiagCode::E3101,
                    enf_span,
                    format!(
                        "unknown yield `enforced` `{enf_str}` (expected `min_out`, `exact_out`, or `none`)"
                    ),
                ));
            }
        };
        let rate = match fields.get("rate") {
            None => RateKind::Variable,
            Some(&rate_id) => {
                let (rate_str, rate_span) = string(arena, rate_id, expr.span)?;
                match rate_str {
                    "fixed" => RateKind::Fixed,
                    "variable" => RateKind::Variable,
                    _ => {
                        return Err(error(
                            DiagCode::E3101,
                            rate_span,
                            format!(
                                "unknown yield `rate` `{rate_str}` (expected `fixed` or `variable`)"
                            ),
                        ));
                    }
                }
            }
        };
        out.push(YieldRecipe {
            asset: check_asset(arena, asset_id, env)?,
            amount: check_amount(arena, amount_id, env)?,
            class,
            enforced,
            rate,
        });
    }
    Ok(out)
}

fn compile_approves(
    arena: &AstArena,
    id: ExprId,
    env: &Env,
    fallback: SourceSpan,
) -> Result<Vec<ApproveRecipe>, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3101, fallback, "missing `approve` list"))?;
    let ExprKind::Array(items) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "`approve` must be a list of approval objects",
        ));
    };
    let mut out = Vec::new();
    for &item_id in arena.expr_list(items) {
        let fields = object_fields(arena, item_id, expr.span)?;
        if let Some((&bad, _)) = fields
            .iter()
            .find(|(k, _)| !matches!(**k, "asset" | "spender" | "amount" | "standard"))
        {
            return Err(error(
                DiagCode::E1001,
                expr.span,
                format!("unexpected `approve` field `{bad}`"),
            ));
        }
        let asset_id = *fields
            .get("asset")
            .ok_or_else(|| error(DiagCode::E1001, expr.span, "`approve` missing `asset`"))?;
        let spender_id = *fields
            .get("spender")
            .ok_or_else(|| error(DiagCode::E1001, expr.span, "`approve` missing `spender`"))?;
        let amount_id = *fields
            .get("amount")
            .ok_or_else(|| error(DiagCode::E1001, expr.span, "`approve` missing `amount`"))?;
        let standard = match fields.get("standard") {
            None => TokenStandard::Erc20,
            Some(&std_id) => {
                let (std_str, std_span) = string(arena, std_id, expr.span)?;
                match std_str {
                    "erc20" => TokenStandard::Erc20,
                    "erc721" => TokenStandard::Erc721,
                    _ => {
                        return Err(error(
                            DiagCode::E3101,
                            std_span,
                            format!(
                                "unknown approval `standard` `{std_str}` (expected `erc20` or `erc721`)"
                            ),
                        ));
                    }
                }
            }
        };
        let asset = check_asset(arena, asset_id, env)?;
        let spender_raw = recipe::typecheck(&recipe::lower(arena, spender_id)?, env)?;
        let spender = recipe::coerce(spender_raw, &RecipeType::address(), DiagCode::E3101)?;
        let amount = check_amount(arena, amount_id, env)?;
        out.push(ApproveRecipe {
            asset,
            spender,
            amount,
            standard,
        });
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApprovalPresence {
    HasApprovals,
    NoApprovals,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TxValuePresence {
    Present,
    Absent,
}

fn compile_action_calls(
    arena: &AstArena,
    action_block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &Env,
    approval_presence: ApprovalPresence,
) -> Result<Vec<ActionCallSpec>, Diagnostic> {
    let mut calls = Vec::new();
    let mut seen = BTreeSet::new();
    for call_block in children(arena, action_block).filter(|c| c.kind == BlockKind::Call) {
        validate_fields(arena, call_block, &["call", "target", "pin", "value"])?;
        let name = label(arena, call_block, 0)?;
        if !seen.insert(name) {
            return Err(error(
                DiagCode::E2105,
                call_block.ident_span,
                format!("duplicate `call` `{name}` in action"),
            ));
        }
        let call = namespaces.compile_call(arena, call_block, chain, env)?;
        let value = match arena.find_attr(call_block, "value") {
            Some(attr) => Some(check_amount(arena, attr.value, env)?),
            None => None,
        };
        let tx_value_presence = if value.is_some() {
            TxValuePresence::Present
        } else {
            TxValuePresence::Absent
        };
        let Node::Call { function, .. } = &call.call.node else {
            return Err(error(
                DiagCode::E3102,
                call.call.span,
                "expected an ABI call site",
            ));
        };
        let (bounds, recipient_paths) = compile_bounds(
            arena,
            call_block,
            &function.inputs,
            env,
            tx_value_presence,
            approval_presence,
        )?;
        // DD-44: Enforce address provenance on every provider call argument (E3108)!
        check_call_provenance(&call.call, &recipient_paths)?;
        calls.push(ActionCallSpec {
            name: String::from(name),
            call,
            value,
            bounds,
        });
    }
    Ok(calls)
}

fn compile_bounds(
    arena: &AstArena,
    call_block: &BlockNode,
    inputs: &AbiShape,
    env: &Env,
    tx_value_presence: TxValuePresence,
    approval_presence: ApprovalPresence,
) -> Result<(Vec<ActionBoundSpec>, Vec<ArgPath>), Diagnostic> {
    let mut bounds = Vec::new();
    let mut recipient_paths = Vec::new();
    for bound_block in children(arena, call_block) {
        if bound_block.kind != BlockKind::Bound {
            return Err(error(
                DiagCode::E1001,
                bound_block.ident_span,
                "unexpected child block inside `call` (expected `bound`)",
            ));
        }
        let kind_label = label(arena, bound_block, 0)?;
        let kind = compile_bound_kind(arena, bound_block, kind_label, env)?;
        let by = compile_bound_by(
            arena,
            bound_block,
            &kind,
            inputs,
            tx_value_presence,
            approval_presence,
        )?;
        if matches!(kind, ActionBoundKind::Recipient { .. })
            && let BoundBySpec::Arg(ref path) = by
            && let Ok(parsed) = ArgPath::new(path.as_str())
        {
            recipient_paths.push(parsed);
        }
        bounds.push(ActionBoundSpec { kind, by });
    }
    Ok((bounds, recipient_paths))
}

fn compile_bound_kind(
    arena: &AstArena,
    block: &BlockNode,
    kind_label: &str,
    env: &Env,
) -> Result<ActionBoundKind, Diagnostic> {
    match kind_label {
        "max_spent" => {
            validate_fields(arena, block, &["asset", "amount", "by"])?;
            let asset = check_asset(arena, required_attr(arena, block, "asset")?, env)?;
            let amount = check_amount(arena, required_attr(arena, block, "amount")?, env)?;
            Ok(ActionBoundKind::MaxSpent { asset, amount })
        }
        "min_received" => {
            validate_fields(arena, block, &["asset", "amount", "by"])?;
            let asset = check_asset(arena, required_attr(arena, block, "asset")?, env)?;
            let amount = check_amount(arena, required_attr(arena, block, "amount")?, env)?;
            Ok(ActionBoundKind::MinReceived { asset, amount })
        }
        "deadline" => {
            validate_fields(arena, block, &["at", "by"])?;
            let at = check_amount(arena, required_attr(arena, block, "at")?, env)?;
            Ok(ActionBoundKind::Deadline { at })
        }
        "recipient" => {
            validate_fields(arena, block, &["address", "by"])?;
            let raw = recipe::typecheck(
                &recipe::lower(arena, required_attr(arena, block, "address")?)?,
                env,
            )?;
            let address = recipe::coerce(raw, &RecipeType::address(), DiagCode::E3101)?;
            Ok(ActionBoundKind::Recipient { address })
        }
        _ => Err(error(
            DiagCode::E3105,
            block.ident_span,
            format!(
                "unknown bound kind `{kind_label}` (expected `max_spent`, `min_received`, `deadline`, or `recipient`)"
            ),
        )),
    }
}

fn compile_bound_by(
    arena: &AstArena,
    block: &BlockNode,
    kind: &ActionBoundKind,
    inputs: &AbiShape,
    tx_value_presence: TxValuePresence,
    approval_presence: ApprovalPresence,
) -> Result<BoundBySpec, Diagnostic> {
    let by_id = required_attr(arena, block, "by")?;
    let expr = arena
        .get_expr(by_id)
        .ok_or_else(|| error(DiagCode::E3105, block.ident_span, "missing `by`"))?;
    let ExprKind::FuncCall {
        ns: None,
        name,
        args,
        ..
    } = expr.kind
    else {
        return Err(error(
            DiagCode::E3105,
            expr.span,
            "`bound.by` must be `arg(\"...\")`, `tx_value()`, or `allowance()`",
        ));
    };
    let args = arena.expr_list(args);
    match (arena.resolve(name), args) {
        (Some("arg"), [arg_id]) => {
            let (raw_path, path_span) = string(arena, *arg_id, expr.span)?;
            let path = ArgPath::new(raw_path).map_err(|err| {
                error(
                    DiagCode::E3105,
                    path_span,
                    format!("invalid arg path: {err}"),
                )
            })?;
            let projected = project_shape(inputs, path.as_str()).map_err(|err| {
                error(
                    DiagCode::E3105,
                    path_span,
                    format!("arg path `{raw_path}` does not match call ABI inputs: {err}"),
                )
            })?;
            check_bound_shape(kind, projected, path_span)?;
            Ok(BoundBySpec::Arg(path))
        }
        (Some("tx_value"), []) => {
            if !matches!(kind, ActionBoundKind::MaxSpent { .. })
                || tx_value_presence != TxValuePresence::Present
            {
                return Err(error(
                    DiagCode::E3105,
                    expr.span,
                    "`tx_value()` is only valid on `bound \"max_spent\"` of a call that sets `value`",
                ));
            }
            Ok(BoundBySpec::TxValue)
        }
        (Some("allowance"), []) => {
            if !matches!(kind, ActionBoundKind::MaxSpent { .. })
                || approval_presence != ApprovalPresence::HasApprovals
            {
                return Err(error(
                    DiagCode::E3105,
                    expr.span,
                    "`allowance()` is only valid on `bound \"max_spent\"` when the action declares `approve`",
                ));
            }
            Ok(BoundBySpec::Allowance)
        }
        _ => Err(error(
            DiagCode::E3105,
            expr.span,
            "`bound.by` must be `arg(\"...\")`, `tx_value()`, or `allowance()`",
        )),
    }
}

fn check_bound_shape(
    kind: &ActionBoundKind,
    projected: &AbiShape,
    span: SourceSpan,
) -> Result<(), Diagnostic> {
    let ok = match kind {
        ActionBoundKind::MaxSpent { .. }
        | ActionBoundKind::MinReceived { .. }
        | ActionBoundKind::Deadline { .. } => {
            matches!(projected, AbiShape::Scalar(AbiScalar::Uint(_)))
        }
        ActionBoundKind::Recipient { .. } => {
            matches!(projected, AbiShape::Scalar(AbiScalar::Address))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(error(
            DiagCode::E3105,
            span,
            "projected ABI parameter has incompatible type for this `bound`",
        ))
    }
}

fn compile_preconditions(
    arena: &AstArena,
    action_block: &BlockNode,
    env: &Env,
    observe_var_names: &BTreeSet<String>,
) -> Result<Vec<PreconditionSpec>, Diagnostic> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for block in children(arena, action_block).filter(|c| c.kind == BlockKind::Precondition) {
        if let Some(attr) = arena.find_attr(block, "for_each") {
            return Err(error(
                DiagCode::E1212,
                attr.span,
                "`precondition.for_each` is not supported in this release",
            ));
        }
        validate_fields(arena, block, &["holds", "reason"])?;
        let name = label(arena, block, 0)?;
        if !seen.insert(name) {
            return Err(error(
                DiagCode::E2105,
                block.ident_span,
                format!("duplicate `precondition` `{name}`"),
            ));
        }
        let holds = check_bool(arena, required_attr(arena, block, "holds")?, env)?;
        let reason = check_text(arena, required_attr(arena, block, "reason")?, env)?;
        let uses_bind_stage = expr_uses_bind_stage(&holds, observe_var_names)
            || expr_uses_bind_stage(&reason, observe_var_names);
        out.push(PreconditionSpec {
            name: String::from(name),
            holds,
            reason,
            uses_bind_stage,
        });
    }
    Ok(out)
}

fn compile_verifies(
    arena: &AstArena,
    action_block: &BlockNode,
    namespaces: &ProviderNamespaces,
    chain: Chain,
    env: &Env,
) -> Result<Vec<VerifySpec>, Diagnostic> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for block in children(arena, action_block).filter(|c| c.kind == BlockKind::Verify) {
        if let Some(attr) = arena.find_attr(block, "for_each") {
            return Err(error(
                DiagCode::E1212,
                attr.span,
                "`verify.for_each` is not supported in this release",
            ));
        }
        validate_fields(
            arena,
            block,
            &[
                "call", "target", "pin", "static", "field", "equals", "at_least", "reason",
            ],
        )?;
        let name = label(arena, block, 0)?;
        if !seen.insert(name) {
            return Err(error(
                DiagCode::E2105,
                block.ident_span,
                format!("duplicate `verify` `{name}`"),
            ));
        }
        let call = namespaces.compile_call(arena, block, chain, env)?;
        let Node::Call { function, .. } = &call.call.node else {
            return Err(error(DiagCode::E3102, call.call.span, "expected ABI call"));
        };
        let field = optional_text(arena, block, "field")?.map(|(s, sp)| (String::from(s), sp));
        let target_shape = match &field {
            Some((path, sp)) => project_shape(output_value_shape(&function.outputs), path.as_str())
                .map_err(|err| {
                    error(
                        DiagCode::E3100,
                        *sp,
                        format!("verify field `{path}` not found on call output: {err}"),
                    )
                })?,
            None => output_value_shape(&function.outputs),
        };
        let expected_ty = RecipeType::of_shape(target_shape, recipe::Provenance::PinnedRead);
        let eq_attr = arena.find_attr(block, "equals");
        let ge_attr = arena.find_attr(block, "at_least");
        let expected = match (eq_attr, ge_attr) {
            (Some(_), Some(ge)) => {
                return Err(error(
                    DiagCode::E1004,
                    ge.span,
                    "`verify` cannot set both `equals` and `at_least`",
                ));
            }
            (Some(eq), None) => {
                let raw = recipe::typecheck(&recipe::lower(arena, eq.value)?, env)?;
                let coerced = recipe::coerce(raw, &expected_ty, DiagCode::E3101)?;
                VerifyExpectation::Equals(coerced)
            }
            (None, Some(ge)) => {
                if !matches!(expected_ty, RecipeType::Uint | RecipeType::Quantity) {
                    return Err(error(
                        DiagCode::E3101,
                        ge.span,
                        "`verify.at_least` requires a `uint` return value",
                    ));
                }
                VerifyExpectation::AtLeast(check_amount(arena, ge.value, env)?)
            }
            (None, None) => {
                return Err(error(
                    DiagCode::E1001,
                    block.ident_span,
                    "`verify` requires `equals` or `at_least`",
                ));
            }
        };
        let reason = check_text(arena, required_attr(arena, block, "reason")?, env)?;
        out.push(VerifySpec {
            name: String::from(name),
            call,
            field: field.map(|(s, _)| s),
            expected,
            reason,
        });
    }
    Ok(out)
}

/// Returns `true` if `expr` references a bind-stage `quote.*` or action-local `vars.*` slot.
fn expr_uses_bind_stage(expr: &TypedExpr, observe_var_names: &BTreeSet<String>) -> bool {
    match &expr.node {
        Node::Slot(Slot::Quote(_)) => true,
        Node::Slot(Slot::Var(name)) => !observe_var_names.contains(name.as_str()),
        Node::Literal(_) | Node::Slot(_) | Node::Local(_) => false,
        Node::Field { base, .. } | Node::Not(base) | Node::Coerce { inner: base, .. } => {
            expr_uses_bind_stage(base, observe_var_names)
        }
        Node::Index { base, key } => {
            expr_uses_bind_stage(base, observe_var_names)
                || expr_uses_bind_stage(key, observe_var_names)
        }
        Node::Binary { lhs, rhs, .. } => {
            expr_uses_bind_stage(lhs, observe_var_names)
                || expr_uses_bind_stage(rhs, observe_var_names)
        }
        Node::Conditional {
            condition,
            then,
            otherwise,
        } => {
            expr_uses_bind_stage(condition, observe_var_names)
                || expr_uses_bind_stage(then, observe_var_names)
                || expr_uses_bind_stage(otherwise, observe_var_names)
        }
        Node::List(items) | Node::Builtin { args: items, .. } | Node::Call { args: items, .. } => {
            items
                .iter()
                .any(|item| expr_uses_bind_stage(item, observe_var_names))
        }
        Node::Tuple(fields) => fields
            .iter()
            .any(|(_, field)| expr_uses_bind_stage(field, observe_var_names)),
        Node::For(f) => {
            expr_uses_bind_stage(&f.collection, observe_var_names)
                || f.key
                    .as_ref()
                    .is_some_and(|k| expr_uses_bind_stage(k, observe_var_names))
                || expr_uses_bind_stage(&f.value, observe_var_names)
                || f.filter
                    .as_ref()
                    .is_some_and(|flt| expr_uses_bind_stage(flt, observe_var_names))
        }
    }
}

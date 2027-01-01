//! Provider resource headers and schema attributes.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use alloy_primitives::{B256, U256};
use hpm_domain::{Bps, Chain, DiagCode, Diagnostic, ResourceAddress, ResourceTypeRef, SourceSpan};
use hpm_execution_ir::model::{
    AbsorbsDecl, Accrual, AttrKind, AttrName, AttrRole, AttrSpec, DestroyMode, Discovery,
    FundingMode, Fungibility, IdentityKind, InitialPolicy, MinChange, ResourceSpec, TransitionKey,
};

use super::action::{self, ProviderAction};
use super::import::{self, ProviderImport, ProviderValuation};
use super::namespaces::RecipeEnvs;
use super::{ProviderObservation, error, observe, required_attr, string};
use crate::ast::{AstArena, BlockKind, BlockNode, ExprId, ExprKind, ObjectKeyKind};
use crate::recipe::{self, Env, Provenance, RecipeType, TypedExpr};

/// Typed `absorbs` target expression(s) on a provider resource.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed absorbs shapes: single asset or CLMM pair of assets"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompiledAbsorbs {
    /// Single asset (`absorbs = expr`).
    Single(TypedExpr),
    /// CLMM token pair (`absorbs = [expr0, expr1]`).
    Pair(TypedExpr, TypedExpr),
}

/// Typed CLMM pair funding expressions (`sqrt_price`, `tick_lower`, `tick_upper`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClmmPairFunding {
    /// Pool `sqrtPriceX96` expression (`uint`).
    pub sqrt_price: TypedExpr,
    /// Lower tick (`int`).
    pub tick_lower: TypedExpr,
    /// Upper tick (`int`).
    pub tick_upper: TypedExpr,
}

/// Typed `funding` recipe on a provider resource.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed funding recipes: single asset or CLMM pair split"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FundingRecipe {
    /// Single-asset funding (`plan.amount`).
    Single,
    /// CLMM pair split (`plan.amount0`, `plan.amount1`).
    ClmmPair(Box<ClmmPairFunding>),
}

/// Fully compiled provider resource (PR-16, PR-37): schema, observations, absorbs, funding,
/// import, valuation, and typed actions across all declared chains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompiledResource {
    /// Resource header, schema specification, and per-chain observations.
    pub header: ResourceHeader,
    /// Optional per-chain typed `absorbs` asset expression(s).
    pub absorbs: BTreeMap<Chain, CompiledAbsorbs>,
    /// Per-chain typed `funding` recipe (`Single` or `ClmmPair`).
    pub funding: BTreeMap<Chain, FundingRecipe>,
    /// Optional per-chain typed `import` block.
    pub imports: BTreeMap<Chain, ProviderImport>,
    /// Optional per-chain typed `valuation` block.
    pub valuations: BTreeMap<Chain, ProviderValuation>,
    /// Typed action recipes keyed by `(chain, transition_key)`.
    pub actions: BTreeMap<(Chain, TransitionKey), ProviderAction>,
}

impl CompiledResource {
    /// Returns the provider-independent [`ResourceSpec`].
    #[must_use]
    pub const fn spec(&self) -> &ResourceSpec {
        &self.header.spec
    }

    /// Returns the typed observation recipe for `chain`.
    #[must_use]
    pub fn observation(&self, chain: Chain) -> Option<&ProviderObservation> {
        self.header.observations.get(&chain)
    }

    /// Returns the typed action recipe for `(chain, key)`.
    #[must_use]
    pub fn action(&self, chain: Chain, key: &TransitionKey) -> Option<&ProviderAction> {
        match key {
            TransitionKey::Create => self.actions.get(&(chain, TransitionKey::Create)),
            TransitionKey::Increase => self.actions.get(&(chain, TransitionKey::Increase)),
            TransitionKey::Decrease => self.actions.get(&(chain, TransitionKey::Decrease)),
            TransitionKey::Harvest => self.actions.get(&(chain, TransitionKey::Harvest)),
            TransitionKey::Destroy => self.actions.get(&(chain, TransitionKey::Destroy)),
            TransitionKey::Update(name) => self
                .actions
                .range((
                    Bound::Excluded((chain, TransitionKey::Decrease)),
                    Bound::Excluded((chain, TransitionKey::Harvest)),
                ))
                .find(|((_, candidate), _)| {
                    matches!(candidate, TransitionKey::Update(other) if other == name)
                })
                .map(|(_, action)| action),
        }
    }
}

/// Provider schema retained for strategy argument typing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceHeader {
    /// Provider-independent diff and planning metadata.
    pub spec: ResourceSpec,
    /// Strategy argument types by schema name.
    pub fields: BTreeMap<String, SchemaField>,
    /// Typed observation recipes by supported chain.
    pub observations: BTreeMap<Chain, ProviderObservation>,
}

/// Type and constraints of a provider schema field.
#[expect(
    clippy::exhaustive_enums,
    reason = "schema field types admitted by the current pass"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchemaField {
    /// A chain-qualified token or native asset.
    Asset,
    /// An EVM address supplied by the strategy.
    Address,
    /// Quantity with its denomination.
    Quantity {
        /// Asset attribute that resolves decimals for an asset quantity.
        asset: Option<AttrName>,
        /// Units used by the provider.
        unit: QuantityUnit,
    },
    /// Boolean flag.
    Flag,
    /// Text chosen from a closed set.
    Enum(BTreeSet<String>),
    /// Concentrated-liquidity pool identity `(token0, token1, tick_spacing)`.
    PoolKey,
    /// Concentrated-liquidity tick range `(lower, upper)`.
    TickRange,
}

impl SchemaField {
    /// Type of this field in a recipe.
    #[must_use]
    pub fn recipe_type(&self) -> RecipeType {
        match self {
            Self::Asset => RecipeType::Asset(Provenance::Asset),
            Self::Address => RecipeType::Address(Provenance::Declared),
            Self::Quantity { .. } => RecipeType::Quantity,
            Self::Flag => RecipeType::Bool,
            Self::Enum(_) => RecipeType::Text,
            Self::PoolKey => RecipeType::Tuple(vec![
                (
                    Some(String::from("token0")),
                    RecipeType::Address(Provenance::Asset),
                ),
                (
                    Some(String::from("token1")),
                    RecipeType::Address(Provenance::Asset),
                ),
                (Some(String::from("tick_spacing")), RecipeType::Int),
            ]),
            Self::TickRange => RecipeType::Tuple(vec![
                (Some(String::from("lower")), RecipeType::Int),
                (Some(String::from("upper")), RecipeType::Int),
            ]),
        }
    }
}

/// Units of a provider's target and observed quantity.
#[expect(clippy::exhaustive_enums, reason = "closed provider quantity units")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuantityUnit {
    /// Native units of the associated asset.
    Asset,
    /// Integer share units.
    Shares,
    /// Integer liquidity units.
    Liquidity,
}

pub(super) fn compile(
    arena: &AstArena,
    block: &BlockNode,
    source: &str,
    sha256: B256,
    observations: &mut RecipeEnvs<'_>,
) -> Result<ResourceHeader, Diagnostic> {
    let mut header = compile_header(arena, block, source, sha256)?;
    header.observations = header
        .spec
        .chains
        .iter()
        .map(|&chain| {
            let (observation, _env) = observe::compile(arena, block, &header, observations, chain)?;
            Ok((chain, observation))
        })
        .collect::<Result<_, _>>()?;
    Ok(header)
}

pub(super) fn compile_full(
    arena: &AstArena,
    block: &BlockNode,
    source: &str,
    sha256: B256,
    observations: &mut RecipeEnvs<'_>,
    action_envs: &mut RecipeEnvs<'_>,
) -> Result<CompiledResource, Diagnostic> {
    for child in children(arena, block) {
        if !matches!(
            child.kind,
            BlockKind::Schema
                | BlockKind::Observe
                | BlockKind::Import
                | BlockKind::Valuation
                | BlockKind::Transition
        ) {
            return Err(error(
                DiagCode::E1001,
                child.ident_span,
                "unexpected child block inside `resource`",
            ));
        }
    }
    let mut header = compile_header(arena, block, source, sha256)?;
    let chains: Vec<Chain> = header.spec.chains.iter().copied().collect();
    let mut absorbs = BTreeMap::new();
    let mut funding = BTreeMap::new();
    let mut imports = BTreeMap::new();
    let mut valuations = BTreeMap::new();
    let mut actions = BTreeMap::new();

    for chain in chains {
        let (observation, obs_env) = observe::compile(arena, block, &header, observations, chain)?;
        header.observations.insert(chain, observation);
        if let Some(attr) = arena.find_attr(block, "absorbs") {
            let compiled =
                compile_absorbs(arena, attr.value, attr.span, header.spec.funding, obs_env)?;
            absorbs.insert(chain, compiled);
        }
        let funding_recipe = compile_funding_recipe(arena, block, header.spec.funding, obs_env)?;
        funding.insert(chain, funding_recipe);
        if let Some(imp) = import::compile_import(arena, block, obs_env)? {
            imports.insert(chain, imp);
        }
        if let Some(val) = import::compile_valuation(arena, block, obs_env)? {
            valuations.insert(chain, val);
        }
        for (key, compiled_action) in
            action::compile_all(arena, block, &header, obs_env, action_envs, chain)?
        {
            actions.insert((chain, key), compiled_action);
        }
    }

    Ok(CompiledResource {
        header,
        absorbs,
        funding,
        imports,
        valuations,
        actions,
    })
}

fn compile_header(
    arena: &AstArena,
    block: &BlockNode,
    source: &str,
    sha256: B256,
) -> Result<ResourceHeader, Diagnostic> {
    let name = label(arena, block, 0)?;
    ResourceAddress::new(name, None)
        .map_err(|err| error(DiagCode::E2105, block.ident_span, err.to_string()))?;
    validate_fields(
        arena,
        block,
        &[
            "identity",
            "id_type",
            "chains",
            "fungible",
            "absorbs",
            "destroy",
            "funding",
            "unmanage_ends_at",
        ],
    )?;
    let identity = identity(arena, block)?;
    let chains = chain_set(
        arena,
        required_attr(arena, block, "chains")?,
        block.ident_span,
    )?;
    let fungibility = if boolean_attr(arena, block, "fungible")? == Some(true) {
        Fungibility::Fungible
    } else {
        Fungibility::NonFungible
    };
    if identity == IdentityKind::Bound && fungibility == Fungibility::Fungible {
        return Err(error(
            DiagCode::E3101,
            block.ident_span,
            "a bound instance cannot represent a fungible balance",
        ));
    }
    let funding = parse_funding(arena, block)?;
    if let Some(attr) = arena.find_attr(block, "unmanage_ends_at") {
        return Err(error(
            DiagCode::E1212,
            attr.span,
            "unmanage_ends_at requires a provider observation session",
        ));
    }
    let schema = only_block(arena, block, BlockKind::Schema)?;
    let (attrs, fields, initial) = compile_schema(arena, schema)?;
    let (transitions, followed_by) = transition_headers(arena, block, &attrs)?;

    let discovery = validate_bound_discovery(arena, block, identity, &transitions)?;

    let destroy = match optional_text(arena, block, "destroy")? {
        Some(("action", _)) | None if transitions.contains(&TransitionKey::Destroy) => {
            DestroyMode::Action
        }
        Some(("unmanage", _)) | None => DestroyMode::Unmanage,
        Some((_, span)) => {
            return Err(error(
                DiagCode::E3101,
                span,
                "destroy requires unmanage or a declared destroy action",
            ));
        }
    };
    let absorbs = if arena.find_attr(block, "absorbs").is_some() {
        AbsorbsDecl::Declared
    } else {
        AbsorbsDecl::Undeclared
    };
    Ok(ResourceHeader {
        spec: ResourceSpec {
            type_ref: ResourceTypeRef {
                module_source: String::from(source),
                module_sha256: sha256,
                resource: String::from(name),
            },
            identity,
            fungibility,
            chains,
            attrs,
            transitions,
            followed_by,
            destroy,
            absorbs,
            discovery,
            initial,
            funding,
        },
        fields,
        observations: BTreeMap::new(),
    })
}

fn validate_bound_discovery(
    arena: &AstArena,
    block: &BlockNode,
    identity: IdentityKind,
    transitions: &BTreeSet<TransitionKey>,
) -> Result<Discovery, Diagnostic> {
    let observe_block = only_block(arena, block, BlockKind::Observe)?;
    let has_discover = children(arena, observe_block).any(|c| c.kind == BlockKind::Discover);
    // Enforce E2111: bound resources that can create instances must declare `observe.discover`.
    if identity == IdentityKind::Bound
        && transitions.contains(&TransitionKey::Create)
        && !has_discover
    {
        return Err(error(
            DiagCode::E2111,
            block.ident_span,
            "bound resource with a `create` action requires `observe.discover`",
        ));
    }
    Ok(if has_discover {
        Discovery::Declared
    } else {
        Discovery::Absent
    })
}

fn parse_funding(arena: &AstArena, block: &BlockNode) -> Result<FundingMode, Diagnostic> {
    let Some(attr) = arena.find_attr(block, "funding") else {
        return Ok(FundingMode::Single);
    };
    let expr = arena
        .get_expr(attr.value)
        .ok_or_else(|| error(DiagCode::E3101, attr.span, "missing `funding` value"))?;
    match expr.kind {
        ExprKind::Object(_) => {
            let fields = object_fields(arena, attr.value, attr.span)?;
            if let Some((&bad, &id)) = fields
                .iter()
                .find(|(k, _)| !matches!(**k, "kind" | "sqrt_price" | "tick_lower" | "tick_upper"))
            {
                return Err(error(
                    DiagCode::E1001,
                    expr_span(arena, id, attr.span),
                    format!("unexpected `funding` field `{bad}`"),
                ));
            }
            let (kind, kind_span) = object_text(arena, &fields, "kind", attr.span)?;
            if kind != "clmm_pair" {
                return Err(error(
                    DiagCode::E3107,
                    kind_span,
                    format!("unknown funding kind `{kind}` (expected `clmm_pair`)"),
                ));
            }
            for req in ["sqrt_price", "tick_lower", "tick_upper"] {
                if !fields.contains_key(req) {
                    return Err(error(
                        DiagCode::E1001,
                        attr.span,
                        format!("`clmm_pair` funding requires `{req}`"),
                    ));
                }
            }
            Ok(FundingMode::ClmmPair)
        }
        ExprKind::String(sym) => match arena.resolve(sym) {
            Some("single") => Ok(FundingMode::Single),
            Some(other) => Err(error(
                DiagCode::E3107,
                expr.span,
                format!(
                    "unknown funding mode `{other}` (expected `\"single\"` or `{{ kind = \"clmm_pair\", ... }}`)"
                ),
            )),
            None => Err(error(DiagCode::E3101, expr.span, "invalid funding string")),
        },
        _ => Err(error(
            DiagCode::E3101,
            expr.span,
            "expected `\"single\"` or a funding object",
        )),
    }
}

fn compile_absorbs(
    arena: &AstArena,
    id: ExprId,
    fallback: SourceSpan,
    funding: FundingMode,
    obs_env: &Env,
) -> Result<CompiledAbsorbs, Diagnostic> {
    let expr = arena
        .get_expr(id)
        .ok_or_else(|| error(DiagCode::E3107, fallback, "missing `absorbs` expression"))?;
    if let ExprKind::Array(items) = expr.kind {
        let [a0, a1] = arena.expr_list(items) else {
            return Err(error(
                DiagCode::E3107,
                expr.span,
                "pair `absorbs` must list exactly two assets `[token0, token1]`",
            ));
        };
        if funding != FundingMode::ClmmPair {
            return Err(error(
                DiagCode::E3107,
                expr.span,
                "pair `absorbs = [token0, token1]` requires `funding = { kind = \"clmm_pair\", ... }`",
            ));
        }
        let t0 = import::check_asset(arena, *a0, obs_env)?;
        let t1 = import::check_asset(arena, *a1, obs_env)?;
        return Ok(CompiledAbsorbs::Pair(t0, t1));
    }
    Ok(CompiledAbsorbs::Single(import::check_asset(
        arena, id, obs_env,
    )?))
}

fn compile_funding_recipe(
    arena: &AstArena,
    block: &BlockNode,
    mode: FundingMode,
    obs_env: &Env,
) -> Result<FundingRecipe, Diagnostic> {
    if mode == FundingMode::Single {
        return Ok(FundingRecipe::Single);
    }
    let Some(attr) = arena.find_attr(block, "funding") else {
        return Ok(FundingRecipe::Single);
    };
    let fields = object_fields(arena, attr.value, attr.span)?;
    let sp_id = *fields
        .get("sqrt_price")
        .ok_or_else(|| error(DiagCode::E1001, attr.span, "funding missing `sqrt_price`"))?;
    let lo_id = *fields
        .get("tick_lower")
        .ok_or_else(|| error(DiagCode::E1001, attr.span, "funding missing `tick_lower`"))?;
    let hi_id = *fields
        .get("tick_upper")
        .ok_or_else(|| error(DiagCode::E1001, attr.span, "funding missing `tick_upper`"))?;

    let sqrt_price = recipe::typecheck(&recipe::lower(arena, sp_id)?, obs_env)?;
    if !matches!(sqrt_price.ty, RecipeType::Uint | RecipeType::Quantity) {
        return Err(error(
            DiagCode::E3107,
            sqrt_price.span,
            format!(
                "`funding.sqrt_price` expects `uint`, got `{}`",
                sqrt_price.ty
            ),
        ));
    }
    let tick_lower = recipe::typecheck(&recipe::lower(arena, lo_id)?, obs_env)?;
    if tick_lower.ty != RecipeType::Int {
        return Err(error(
            DiagCode::E3107,
            tick_lower.span,
            format!(
                "`funding.tick_lower` expects `int`, got `{}`",
                tick_lower.ty
            ),
        ));
    }
    let tick_upper = recipe::typecheck(&recipe::lower(arena, hi_id)?, obs_env)?;
    if tick_upper.ty != RecipeType::Int {
        return Err(error(
            DiagCode::E3107,
            tick_upper.span,
            format!(
                "`funding.tick_upper` expects `int`, got `{}`",
                tick_upper.ty
            ),
        ));
    }
    Ok(FundingRecipe::ClmmPair(Box::new(ClmmPairFunding {
        sqrt_price,
        tick_lower,
        tick_upper,
    })))
}

fn identity(arena: &AstArena, block: &BlockNode) -> Result<IdentityKind, Diagnostic> {
    let (kind, span) = required_text(arena, block, "identity")?;
    let id_type = optional_text(arena, block, "id_type")?;
    match (kind, id_type.map(|(kind, _)| kind)) {
        ("derived", None) => Ok(IdentityKind::Derived),
        ("bound", Some("uint256")) => Ok(IdentityKind::Bound),
        ("derived" | "bound", _) => Err(error(
            DiagCode::E3101,
            span,
            "id_type = \"uint256\" is required only for bound identity",
        )),
        _ => Err(error(
            DiagCode::E3101,
            span,
            "expected derived or bound identity",
        )),
    }
}

type SchemaParts = (
    BTreeMap<AttrName, AttrSpec>,
    BTreeMap<String, SchemaField>,
    InitialPolicy,
);

fn compile_schema(arena: &AstArena, schema: &BlockNode) -> Result<SchemaParts, Diagnostic> {
    let mut attrs = BTreeMap::new();
    let mut fields = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut initial = InitialPolicy::Refused;
    for attr in attributes(arena, schema) {
        let name = arena
            .resolve(attr.key)
            .ok_or_else(|| error(DiagCode::E3101, attr.key_span, "invalid schema name"))?;
        let name = AttrName::new(name)
            .map_err(|err| error(DiagCode::E3101, attr.key_span, err.to_string()))?;
        if !seen.insert(name.clone()) {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                format!("schema field {name} is declared twice"),
            ));
        }
        let object = object_fields(arena, attr.value, attr.span)?;
        let (kind, span) = object_text(arena, &object, "type", attr.span)?;
        let (role, role_span) = object_text(arena, &object, "role", attr.span)?;
        let role = match role {
            "identity" => AttrRole::Identity,
            "target" => AttrRole::Target,
            "policy" => AttrRole::Policy,
            _ => {
                return Err(error(
                    DiagCode::E3101,
                    role_span,
                    "expected identity, target or policy role",
                ));
            }
        };
        let required = object
            .get("required")
            .map_or(Ok(true), |&id| boolean(arena, id, attr.span))?;
        validate_schema_fields(arena, &object, kind, span)?;
        let (field, comparison) = match kind {
            "asset" => (SchemaField::Asset, AttrKind::Exact),
            "address" => (SchemaField::Address, AttrKind::Exact),
            "flag" => (SchemaField::Flag, AttrKind::Exact),
            "enum" => {
                let id = object_value(&object, "values", span)?;
                let choices = string_set(arena, id, span)?;
                (SchemaField::Enum(choices), AttrKind::Exact)
            }
            "quantity" => quantity(arena, &object, span)?,
            "initial" if name.as_str() == "initial" && role == AttrRole::Target && !required => {
                initial = InitialPolicy::Accepted;
                continue;
            }
            "initial" => {
                return Err(error(
                    DiagCode::E1207,
                    span,
                    "initial must be named initial and declared as an optional target",
                ));
            }
            "pool_key" => (SchemaField::PoolKey, AttrKind::Exact),
            "tick_range" => (SchemaField::TickRange, AttrKind::Exact),
            "weights" | "term" | "object" => {
                return Err(error(
                    DiagCode::E1212,
                    span,
                    format!("schema type {kind} is reserved"),
                ));
            }
            _ => {
                return Err(error(
                    DiagCode::E3101,
                    span,
                    format!("unknown schema type {kind}"),
                ));
            }
        };
        fields.insert(String::from(name.as_str()), field);
        attrs.insert(
            name,
            AttrSpec {
                role,
                kind: comparison,
                required,
            },
        );
    }
    for field in fields.values() {
        if let SchemaField::Quantity {
            asset: Some(asset), ..
        } = field
            && !matches!(fields.get(asset.as_str()), Some(SchemaField::Asset))
        {
            return Err(error(
                DiagCode::E3101,
                schema.ident_span,
                format!("quantity denomination {asset} must name an asset attribute"),
            ));
        }
    }
    Ok((attrs, fields, initial))
}

fn validate_schema_fields(
    arena: &AstArena,
    fields: &BTreeMap<&str, ExprId>,
    kind: &str,
    span: SourceSpan,
) -> Result<(), Diagnostic> {
    let specific: &[&str] = match kind {
        "quantity" => &["of", "unit", "accrual", "tolerance_bps", "min_change"],
        "enum" => &["values"],
        "weights" | "term" | "object" => return Ok(()),
        _ => &[],
    };
    if let Some((&field, &id)) = fields.iter().find(|(field, _)| {
        !matches!(**field, "type" | "role" | "required") && !specific.contains(field)
    }) {
        return Err(error(
            DiagCode::E1001,
            expr_span(arena, id, span),
            format!("schema field {field} is invalid for {kind}"),
        ));
    }
    Ok(())
}

fn quantity(
    arena: &AstArena,
    object: &BTreeMap<&str, ExprId>,
    span: SourceSpan,
) -> Result<(SchemaField, AttrKind), Diagnostic> {
    let asset = object
        .get("of")
        .map(|&id| {
            let (name, span) = string(arena, id, span)?;
            AttrName::new(name).map_err(|err| error(DiagCode::E3101, span, err.to_string()))
        })
        .transpose()?;
    let (unit, unit_span) = object
        .get("unit")
        .map_or(Ok(("asset", span)), |&id| string(arena, id, span))?;
    let unit = match (unit, asset.is_some()) {
        ("asset", true) => QuantityUnit::Asset,
        ("shares", _) => QuantityUnit::Shares,
        ("liquidity", false) => QuantityUnit::Liquidity,
        _ => {
            return Err(error(
                DiagCode::E3101,
                unit_span,
                "invalid unit or missing asset denomination",
            ));
        }
    };
    let (accrual, accrual_span) = object
        .get("accrual")
        .map_or(Ok(("none", span)), |&id| string(arena, id, span))?;
    let accrual = match accrual {
        "up" => Accrual::Up,
        "none" => Accrual::None,
        _ => {
            return Err(error(
                DiagCode::E3101,
                accrual_span,
                "accrual requires up or none",
            ));
        }
    };
    let tolerance_bps = object.get("tolerance_bps").map_or(Ok(Bps::ZERO), |&id| {
        let expr = arena
            .get_expr(id)
            .ok_or_else(|| error(DiagCode::E3101, span, "missing tolerance"))?;
        let ExprKind::Int { value, .. } = expr.kind else {
            return Err(error(
                DiagCode::E3101,
                expr.span,
                "tolerance requires integer basis points",
            ));
        };
        u32::try_from(value)
            .ok()
            .and_then(|bps| Bps::new(bps).ok())
            .ok_or_else(|| {
                error(
                    DiagCode::E3101,
                    expr.span,
                    "tolerance must be 0 to 10,000 basis points",
                )
            })
    })?;
    let min_change = object
        .get("min_change")
        .map_or(Ok(MinChange::ZERO), |&id| {
            let (raw, span) = string(arena, id, span)?;
            match unit {
                QuantityUnit::Asset => {
                    MinChange::parse_decimal(raw).map_err(|msg| error(DiagCode::E3101, span, msg))
                }
                QuantityUnit::Shares | QuantityUnit::Liquidity => {
                    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(error(
                            DiagCode::E3101,
                            span,
                            "min_change for shares/liquidity requires an integer in smallest units",
                        ));
                    }
                    U256::from_str_radix(raw, 10)
                        .map(MinChange::Raw)
                        .map_err(|err| error(DiagCode::E3101, span, err.to_string()))
                }
            }
        })?;
    Ok((
        SchemaField::Quantity { asset, unit },
        AttrKind::Quantity {
            tolerance_bps,
            min_change,
            accrual,
        },
    ))
}

type TransitionHeaders = (
    BTreeSet<TransitionKey>,
    BTreeMap<TransitionKey, Vec<AttrName>>,
);

fn transition_headers(
    arena: &AstArena,
    block: &BlockNode,
    attrs: &BTreeMap<AttrName, AttrSpec>,
) -> Result<TransitionHeaders, Diagnostic> {
    let mut transitions = BTreeSet::new();
    let mut followed_by = BTreeMap::new();
    for action in children(arena, block).filter(|child| child.kind == BlockKind::Transition) {
        let name = label(arena, action, 0)?;
        let key = match name {
            "create" => TransitionKey::Create,
            "increase" => TransitionKey::Increase,
            "decrease" => TransitionKey::Decrease,
            "update" => {
                let attr = label(arena, action, 1)?;
                let attr = AttrName::new(attr)
                    .map_err(|err| error(DiagCode::E3101, action.ident_span, err.to_string()))?;
                if !attrs.contains_key(&attr) {
                    return Err(error(
                        DiagCode::E2107,
                        action.ident_span,
                        format!("update names unknown schema attribute {attr}"),
                    ));
                }
                TransitionKey::Update(attr)
            }
            "destroy" => TransitionKey::Destroy,
            "harvest" => TransitionKey::Harvest,
            _ => {
                return Err(error(
                    DiagCode::E2107,
                    action.ident_span,
                    format!("unknown provider action {name}"),
                ));
            }
        };
        let count = if name == "update" { 2 } else { 1 };
        if arena.labels(action.labels).len() != count {
            return Err(error(
                DiagCode::E1209,
                action.ident_span,
                format!("{name} requires {count} action label(s)"),
            ));
        }
        if !transitions.insert(key.clone()) {
            return Err(error(
                DiagCode::E2105,
                action.ident_span,
                format!("repeated provider action {name}"),
            ));
        }
        if let Some(attr) = arena.find_attr(action, "followed_by") {
            let names = strings(arena, attr.value, attr.span)?;
            let mut names_seen = BTreeSet::new();
            let names = names
                .into_iter()
                .map(|name| {
                    let name = AttrName::new(name)
                        .map_err(|err| error(DiagCode::E3101, attr.span, err.to_string()))?;
                    if !names_seen.insert(name.clone()) {
                        return Err(error(
                            DiagCode::E2105,
                            attr.span,
                            format!("followed_by repeats {name}"),
                        ));
                    }
                    Ok(name)
                })
                .collect::<Result<_, _>>()?;
            followed_by.insert(key, names);
        }
    }
    check_successors(block, &transitions, &followed_by)?;
    Ok((transitions, followed_by))
}

fn check_successors(
    block: &BlockNode,
    transitions: &BTreeSet<TransitionKey>,
    followed_by: &BTreeMap<TransitionKey, Vec<AttrName>>,
) -> Result<(), Diagnostic> {
    if followed_by.is_empty() {
        return Ok(());
    }
    let mut update_ids: BTreeMap<&str, usize> = BTreeMap::new();
    for key in transitions {
        if let TransitionKey::Update(attr) = key {
            let id = update_ids.len();
            update_ids.insert(attr.as_str(), id);
        }
    }
    let update_count = update_ids.len();
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); update_count];
    let mut remaining_deps: Vec<usize> = vec![0; update_count];
    for (key, list) in followed_by {
        let source_update = match key {
            TransitionKey::Update(attr) => update_ids.get(attr.as_str()).copied(),
            TransitionKey::Create
            | TransitionKey::Increase
            | TransitionKey::Decrease
            | TransitionKey::Harvest
            | TransitionKey::Destroy => None,
        };
        for attr in list {
            let Some(&target_id) = update_ids.get(attr.as_str()) else {
                return Err(error(
                    DiagCode::E2107,
                    block.ident_span,
                    format!("followed_by has no update action for {attr}"),
                ));
            };
            if let Some(source_id) = source_update {
                if let Some(slot) = dependents.get_mut(target_id) {
                    slot.push(source_id);
                }
                if let Some(count) = remaining_deps.get_mut(source_id) {
                    *count = count.saturating_add(1);
                }
            }
        }
    }
    let mut ready: Vec<usize> = Vec::with_capacity(update_count);
    for (id, &deps) in remaining_deps.iter().enumerate() {
        if deps == 0 {
            ready.push(id);
        }
    }
    let mut resolved: usize = 0;
    while let Some(node) = ready.pop() {
        resolved = resolved.saturating_add(1);
        if let Some(waiters) = dependents.get(node) {
            for &dependent in waiters {
                if let Some(count) = remaining_deps.get_mut(dependent) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        ready.push(dependent);
                    }
                }
            }
        }
    }
    if resolved != update_count {
        return Err(error(
            DiagCode::E4103,
            block.ident_span,
            "provider action dependencies contain a cycle",
        ));
    }
    Ok(())
}

pub(super) fn attributes<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> impl Iterator<Item = &'a crate::ast::AttrNode> {
    arena
        .child_attrs(block.attrs)
        .iter()
        .filter_map(|&id| arena.get_attr(id))
}

pub(super) fn children<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
) -> impl Iterator<Item = &'a BlockNode> {
    arena.blocks(arena.child_blocks(block.blocks))
}

pub(super) fn only_block<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    kind: BlockKind,
) -> Result<&'a BlockNode, Diagnostic> {
    let mut found = children(arena, block).filter(|child| child.kind == kind);
    match (found.next(), found.next()) {
        (Some(child), None) => Ok(child),
        _ => Err(error(
            DiagCode::E1001,
            block.ident_span,
            format!(
                "expected exactly one {} block",
                kind.keyword().unwrap_or("provider")
            ),
        )),
    }
}

pub(super) fn label<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    index: usize,
) -> Result<&'a str, Diagnostic> {
    arena
        .labels(block.labels)
        .get(index)
        .and_then(|label| arena.resolve(label.value))
        .ok_or_else(|| {
            error(
                DiagCode::E1209,
                block.ident_span,
                "missing required provider label",
            )
        })
}

pub(super) fn required_text<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    name: &str,
) -> Result<(&'a str, SourceSpan), Diagnostic> {
    string(arena, required_attr(arena, block, name)?, block.ident_span)
}

pub(super) fn optional_text<'a>(
    arena: &'a AstArena,
    block: &BlockNode,
    name: &str,
) -> Result<Option<(&'a str, SourceSpan)>, Diagnostic> {
    arena
        .find_attr(block, name)
        .map(|attr| string(arena, attr.value, attr.span))
        .transpose()
}

pub(super) fn boolean_attr(
    arena: &AstArena,
    block: &BlockNode,
    name: &str,
) -> Result<Option<bool>, Diagnostic> {
    arena
        .find_attr(block, name)
        .map(|attr| boolean(arena, attr.value, attr.span))
        .transpose()
}

fn boolean(arena: &AstArena, id: ExprId, span: SourceSpan) -> Result<bool, Diagnostic> {
    if let Some(expr) = arena.get_expr(id)
        && let ExprKind::Bool(value) = expr.kind
    {
        return Ok(value);
    }
    Err(error(
        DiagCode::E3101,
        expr_span(arena, id, span),
        "expected a boolean literal",
    ))
}

pub(super) fn chain_set(
    arena: &AstArena,
    id: ExprId,
    span: SourceSpan,
) -> Result<BTreeSet<Chain>, Diagnostic> {
    string_set(arena, id, span)?
        .iter()
        .map(|chain| {
            Chain::from_slug(chain).map_err(|err| error(DiagCode::E2108, span, err.to_string()))
        })
        .collect()
}

pub(super) fn string_set(
    arena: &AstArena,
    id: ExprId,
    span: SourceSpan,
) -> Result<BTreeSet<String>, Diagnostic> {
    let names = strings(arena, id, span)?;
    if names.is_empty() {
        return Err(error(
            DiagCode::E3101,
            span,
            "expected at least one list entry",
        ));
    }
    let mut set = BTreeSet::new();
    for name in names {
        if !set.insert(String::from(name)) {
            return Err(error(
                DiagCode::E2105,
                span,
                format!("list contains {name} twice"),
            ));
        }
    }
    Ok(set)
}

pub(super) fn string_list(
    arena: &AstArena,
    id: ExprId,
    span: SourceSpan,
) -> Result<Vec<(&str, SourceSpan)>, Diagnostic> {
    let Some(expr) = arena.get_expr(id) else {
        return Err(error(DiagCode::E3101, span, "expected a list of strings"));
    };
    let ExprKind::Array(items) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "expected a list of strings",
        ));
    };
    arena
        .expr_list(items)
        .iter()
        .map(|&item| string(arena, item, expr.span))
        .collect()
}

pub(super) fn strings(
    arena: &AstArena,
    id: ExprId,
    span: SourceSpan,
) -> Result<Vec<&str>, Diagnostic> {
    let Some(expr) = arena.get_expr(id) else {
        return Err(error(DiagCode::E3101, span, "expected a list of strings"));
    };
    let ExprKind::Array(items) = expr.kind else {
        return Err(error(
            DiagCode::E3101,
            expr.span,
            "expected a list of strings",
        ));
    };
    arena
        .expr_list(items)
        .iter()
        .map(|&item| string(arena, item, expr.span).map(|(text, _)| text))
        .collect()
}

pub(super) fn object_fields(
    arena: &AstArena,
    id: ExprId,
    span: SourceSpan,
) -> Result<BTreeMap<&str, ExprId>, Diagnostic> {
    let Some(expr) = arena.get_expr(id) else {
        return Err(error(
            DiagCode::E3101,
            span,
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
    let mut fields = BTreeMap::new();
    for entry in arena.object_entries(entries) {
        let key = match entry.key {
            ObjectKeyKind::Ident(sym) => arena
                .resolve(sym)
                .ok_or_else(|| error(DiagCode::E3101, entry.key_span, "invalid schema key"))?,
            ObjectKeyKind::Expr(expr) => string(arena, expr, entry.key_span)?.0,
        };
        if fields.insert(key, entry.value).is_some() {
            return Err(error(
                DiagCode::E2105,
                entry.key_span,
                format!("duplicate schema property {key}"),
            ));
        }
    }
    Ok(fields)
}

fn object_value(
    fields: &BTreeMap<&str, ExprId>,
    name: &str,
    span: SourceSpan,
) -> Result<ExprId, Diagnostic> {
    fields.get(name).copied().ok_or_else(|| {
        error(
            DiagCode::E3101,
            span,
            format!("schema field requires {name}"),
        )
    })
}

pub(super) fn object_text<'a>(
    arena: &'a AstArena,
    fields: &BTreeMap<&str, ExprId>,
    name: &str,
    span: SourceSpan,
) -> Result<(&'a str, SourceSpan), Diagnostic> {
    string(arena, object_value(fields, name, span)?, span)
}

fn expr_span(arena: &AstArena, id: ExprId, span: SourceSpan) -> SourceSpan {
    arena.get_expr(id).map_or(span, |expr| expr.span)
}

pub(super) fn validate_fields(
    arena: &AstArena,
    block: &BlockNode,
    allowed: &[&str],
) -> Result<(), Diagnostic> {
    let mut names = BTreeSet::new();
    for attr in attributes(arena, block) {
        let name = arena
            .resolve(attr.key)
            .ok_or_else(|| error(DiagCode::E1001, attr.key_span, "invalid provider attribute"))?;
        if !allowed.contains(&name) {
            return Err(error(
                DiagCode::E1001,
                attr.key_span,
                format!("unknown provider attribute {name}"),
            ));
        }
        if !names.insert(name) {
            return Err(error(
                DiagCode::E2105,
                attr.key_span,
                format!("provider attribute {name} is repeated"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::RangeSlice;
    use hpm_domain::FileId;
    use hpm_execution_ir::model::Completion;
    use hpm_hcl_test_helpers::dummy_block;

    mod hpm_hcl_test_helpers {
        use super::*;

        pub(super) fn dummy_block() -> BlockNode {
            BlockNode {
                kind: BlockKind::Resource,
                ident: hpm_domain::Sym(0),
                ident_span: SourceSpan::new(FileId(0), 0, 8),
                labels: RangeSlice { start: 0, len: 0 },
                attrs: RangeSlice { start: 0, len: 0 },
                blocks: RangeSlice { start: 0, len: 0 },
                span: SourceSpan::new(FileId(0), 0, 8),
            }
        }
    }

    fn attr_name(name: &str) -> AttrName {
        AttrName::new(name).expect("valid attr name")
    }

    #[test]
    fn check_successors_unknown_target_preserves_first_e2107_order() {
        let block = dummy_block();
        let transitions = BTreeSet::from([
            TransitionKey::Create,
            TransitionKey::Update(attr_name("alpha")),
            TransitionKey::Update(attr_name("beta")),
        ]);
        let mut followed_by = BTreeMap::new();
        followed_by.insert(
            TransitionKey::Create,
            vec![attr_name("alpha"), attr_name("missing_from_create")],
        );
        followed_by.insert(
            TransitionKey::Update(attr_name("alpha")),
            vec![attr_name("missing_from_update")],
        );

        // `TransitionKey::Create` sorts before `TransitionKey::Update(_)`, so its missing target
        // must be reported first.
        let err = check_successors(&block, &transitions, &followed_by).expect_err("missing target");
        assert_eq!(err.code, DiagCode::E2107);
        assert!(
            err.message.contains("missing_from_create"),
            "unexpected E2107 message: {}",
            err.message
        );

        // Fixing Create's list reports Update("alpha")'s missing target next.
        followed_by.insert(TransitionKey::Create, vec![attr_name("alpha")]);
        let err2 = check_successors(&block, &transitions, &followed_by).expect_err("second miss");
        assert_eq!(err2.code, DiagCode::E2107);
        assert!(err2.message.contains("missing_from_update"));
    }

    #[test]
    fn check_successors_detects_cycles_and_accepts_150_action_chain() {
        let block = dummy_block();

        // 2-node cycle: u0 -> u1 -> u0.
        let u0 = attr_name("u0");
        let u1 = attr_name("u1");
        let two_transitions = BTreeSet::from([
            TransitionKey::Update(u0.clone()),
            TransitionKey::Update(u1.clone()),
        ]);
        let two_cycle = BTreeMap::from([
            (TransitionKey::Update(u0.clone()), vec![u1.clone()]),
            (TransitionKey::Update(u1), vec![u0.clone()]),
        ]);
        let cycle_err = check_successors(&block, &two_transitions, &two_cycle).expect_err("cycle");
        assert_eq!(cycle_err.code, DiagCode::E4103);

        // Self-loop: u0 -> u0.
        let self_loop = BTreeMap::from([(TransitionKey::Update(u0.clone()), vec![u0.clone()])]);
        let self_err = check_successors(
            &block,
            &BTreeSet::from([TransitionKey::Update(u0)]),
            &self_loop,
        )
        .expect_err("self-loop");
        assert_eq!(self_err.code, DiagCode::E4103);

        // 150-action acyclic chain + Create -> u0.
        let mut transitions = BTreeSet::from([TransitionKey::Create]);
        let mut followed_by = BTreeMap::new();
        followed_by.insert(TransitionKey::Create, vec![attr_name("u0")]);
        for i in 0usize..150 {
            let cur = attr_name(&format!("u{i}"));
            transitions.insert(TransitionKey::Update(cur.clone()));
            let next_idx = i.saturating_add(1);
            if next_idx < 150 {
                followed_by.insert(
                    TransitionKey::Update(cur),
                    vec![attr_name(&format!("u{next_idx}"))],
                );
            }
        }
        assert_eq!(check_successors(&block, &transitions, &followed_by), Ok(()));
    }

    #[test]
    fn compiled_resource_action_matches_all_transition_keys_across_chains() {
        let type_ref = ResourceTypeRef {
            module_source: String::from("test/provider.hcl"),
            module_sha256: B256::ZERO,
            resource: String::from("vault"),
        };
        let header = ResourceHeader {
            spec: ResourceSpec {
                type_ref,
                identity: IdentityKind::Derived,
                fungibility: Fungibility::Fungible,
                funding: FundingMode::Single,
                initial: InitialPolicy::Refused,
                absorbs: AbsorbsDecl::Undeclared,
                chains: Chain::ALL.into_iter().collect(),
                attrs: BTreeMap::new(),
                transitions: BTreeSet::new(),
                followed_by: BTreeMap::new(),
                discovery: Discovery::Absent,
                destroy: DestroyMode::Action,
            },
            fields: BTreeMap::new(),
            observations: BTreeMap::new(),
        };
        let dummy_rev = TypedExpr {
            ty: RecipeType::Reversibility,
            span: SourceSpan::new(FileId(0), 0, 0),
            node: recipe::Node::Literal(recipe::Literal::Bool(true)),
        };

        let keys = [
            TransitionKey::Create,
            TransitionKey::Increase,
            TransitionKey::Decrease,
            TransitionKey::Update(attr_name("alpha")),
            TransitionKey::Update(attr_name("beta")),
            TransitionKey::Harvest,
            TransitionKey::Destroy,
        ];
        let mut actions = BTreeMap::new();
        let mut gas_counter = 10_000u64;
        for chain in [Chain::EthereumMainnet, Chain::Base, Chain::ArbitrumOne] {
            for key in &keys {
                gas_counter = gas_counter.saturating_add(1);
                actions.insert(
                    (chain, key.clone()),
                    ProviderAction {
                        key: key.clone(),
                        consumes: Vec::new(),
                        yields: Vec::new(),
                        approves: Vec::new(),
                        followed_by: Vec::new(),
                        completion: Completion::Immediate,
                        reversibility: dummy_rev.clone(),
                        gas_hint: gas_counter,
                        quotes: Vec::new(),
                        vars: Vec::new(),
                        calls: Vec::new(),
                        preconditions: Vec::new(),
                        verifies: Vec::new(),
                        binds: None,
                        yields_discovered: Vec::new(),
                    },
                );
            }
        }
        let resource = CompiledResource {
            header,
            absorbs: BTreeMap::new(),
            funding: BTreeMap::new(),
            imports: BTreeMap::new(),
            valuations: BTreeMap::new(),
            actions,
        };

        let mut expected_gas = 10_000u64;
        for chain in [Chain::EthereumMainnet, Chain::Base, Chain::ArbitrumOne] {
            for key in &keys {
                expected_gas = expected_gas.saturating_add(1);
                let found = resource.action(chain, key).expect("action present");
                assert_eq!(found.gas_hint, expected_gas);
                assert_eq!(&found.key, key);
            }
            assert!(
                resource
                    .action(chain, &TransitionKey::Update(attr_name("missing")))
                    .is_none()
            );
        }
        assert!(
            resource
                .action(Chain::Optimism, &TransitionKey::Create)
                .is_none()
        );
        assert!(
            resource
                .action(Chain::Optimism, &TransitionKey::Update(attr_name("alpha")))
                .is_none()
        );
    }
}

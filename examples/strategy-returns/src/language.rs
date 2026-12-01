use std::collections::{BTreeMap, BTreeSet};

use hcl_edit::{
    expr::{Expression, TraversalOperator},
    structure::{Block, Body, Structure},
};

use crate::{Error, Result};

pub(crate) const BPS: u64 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Asset<'a> {
    pub name: &'a str,
    pub chain: u64,
    decimals: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Collateral,
    Yield,
    Debt,
    Reserve,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Leg<'a> {
    pub name: &'a str,
    pub asset: Asset<'a>,
    pub role: Role,
    pub funded_by: Option<&'a str>,
}

#[derive(Debug)]
pub(crate) enum Trigger {
    Any(Vec<Trigger>),
    All(Vec<Trigger>),
    Proceeds(u64),
    Elapsed(u64),
    Piggyback,
}

#[derive(Debug)]
pub(crate) struct Allocation<'a> {
    pub name: &'a str,
    pub source: Leg<'a>,
    pub target: Leg<'a>,
    pub weight: u64,
}

#[derive(Debug)]
pub(crate) struct Finance<'a> {
    pub collateral: Leg<'a>,
    pub debt: Leg<'a>,
    pub deploy: Leg<'a>,
    pub max_borrow: u64,
    pub target_ltv: u64,
    pub min_health: u64,
    pub min_advantage: u64,
}

#[derive(Debug)]
pub(crate) struct Strategy<'a> {
    pub base: Asset<'a>,
    pub legs: BTreeMap<&'a str, Leg<'a>>,
    pub assets: BTreeMap<&'a str, Asset<'a>>,
    pub trigger: Trigger,
    pub cooldown: u64,
    pub horizon: u64,
    pub min_advantage: u64,
    pub max_cost: u64,
    pub allocations: Vec<Allocation<'a>>,
    pub finance: Option<Finance<'a>>,
}

pub(crate) fn parse(source: &str) -> Result<Body> {
    hcl_edit::parser::parse_body(source).map_err(|error| Error::Definition(error.to_string()))
}

pub(crate) fn compile(body: &Body) -> Result<BTreeMap<&str, Strategy<'_>>> {
    check_fields(body, &[], &["asset", "strategy"])?;
    let assets = blocks(body, "asset")?
        .into_iter()
        .map(|(name, body)| {
            check_fields(body, &["chain_id", "decimals"], &[])?;
            let decimals = integer(attr(body, "decimals")?)?;
            if decimals > 18 {
                return invalid(format!("asset.{name}: decimals must be at most 18"));
            }
            Ok((
                name,
                Asset {
                    name,
                    chain: positive(integer(attr(body, "chain_id")?)?, "asset chain")?,
                    decimals: u32::try_from(decimals).map_err(|_| Error::Overflow)?,
                },
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    let definitions = blocks(body, "strategy")?;
    if definitions.is_empty() {
        return invalid("define at least one strategy");
    }
    definitions
        .into_iter()
        .map(|(name, body)| {
            compile_strategy(body, &assets)
                .map(|strategy| (name, strategy))
                .map_err(|error| Error::Definition(format!("strategy.{name}: {error}")))
        })
        .collect()
}

fn compile_strategy<'a>(
    body: &'a Body,
    assets: &BTreeMap<&'a str, Asset<'a>>,
) -> Result<Strategy<'a>> {
    check_fields(
        body,
        &[
            "denomination",
            "trigger",
            "cooldown_seconds",
            "horizon_seconds",
            "min_advantage",
            "max_cost",
        ],
        &["leg", "allocate", "finance"],
    )?;
    let base = asset(attr(body, "denomination")?, assets)?;
    let legs = blocks(body, "leg")?
        .into_iter()
        .map(|(name, body)| {
            check_fields(body, &["asset", "role", "funded_by"], &[])?;
            let role = match string(attr(body, "role")?)? {
                "collateral" => Role::Collateral,
                "yield" => Role::Yield,
                "debt" => Role::Debt,
                "reserve" => Role::Reserve,
                role => return invalid(format!("leg.{name}: unknown role {role}")),
            };
            let funded_by = body
                .get_attribute("funded_by")
                .map(|field| reference(&field.value, "leg"))
                .transpose()?;
            Ok((
                name,
                Leg {
                    name,
                    asset: asset(attr(body, "asset")?, assets)?,
                    role,
                    funded_by,
                },
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    let mut assigned_debt = BTreeSet::new();
    for leg in legs.values() {
        if let Some(name) = leg.funded_by {
            let debt = lookup(&legs, name, "leg")?;
            if leg.role != Role::Yield
                || debt.role != Role::Debt
                || leg.asset != debt.asset
                || !assigned_debt.insert(name)
            {
                return invalid(format!(
                    "leg.{}: funded_by requires a unique same-asset debt leg",
                    leg.name
                ));
            }
        }
    }

    let mut total_by_source = BTreeMap::<_, u64>::new();
    let allocations = blocks(body, "allocate")?
        .into_iter()
        .map(|(name, body)| {
            check_fields(body, &["from", "to", "weight_bps"], &[])?;
            let source = leg(attr(body, "from")?, &legs)?;
            let target = leg(attr(body, "to")?, &legs)?;
            let weight = positive(integer(attr(body, "weight_bps")?)?, "allocation weight")?;
            let total = total_by_source.entry(source.name).or_default();
            *total = total.checked_add(weight).ok_or(Error::Overflow)?;
            if *total > BPS || source.asset.chain != target.asset.chain {
                return invalid(format!(
                    "allocate.{name}: weights exceed 100% or require cross-chain settlement"
                ));
            }
            Ok(Allocation {
                name,
                source,
                target,
                weight,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if allocations.is_empty() {
        return invalid("define at least one allocation");
    }

    let finance = match blocks(body, "finance")?.as_slice() {
        [] => None,
        [(_, body)] => Some(compile_finance(body, &legs, base)?),
        _ => return invalid("define at most one financing rule"),
    };
    Ok(Strategy {
        base,
        legs,
        assets: assets.clone(),
        trigger: trigger(attr(body, "trigger")?, base, 0)?,
        cooldown: integer(attr(body, "cooldown_seconds")?)?,
        horizon: positive(integer(attr(body, "horizon_seconds")?)?, "horizon")?,
        min_advantage: positive(
            units(attr(body, "min_advantage")?, base)?,
            "minimum advantage",
        )?,
        max_cost: units(attr(body, "max_cost")?, base)?,
        allocations,
        finance,
    })
}

fn compile_finance<'a>(
    body: &'a Body,
    legs: &BTreeMap<&'a str, Leg<'a>>,
    base: Asset<'a>,
) -> Result<Finance<'a>> {
    check_fields(
        body,
        &[
            "collateral",
            "debt",
            "deploy",
            "max_borrow",
            "target_ltv_bps",
            "min_health_bps",
            "min_advantage",
        ],
        &[],
    )?;
    let collateral = leg(attr(body, "collateral")?, legs)?;
    let debt = leg(attr(body, "debt")?, legs)?;
    let deploy = leg(attr(body, "deploy")?, legs)?;
    if collateral.role != Role::Collateral
        || debt.role != Role::Debt
        || deploy.role != Role::Yield
        || deploy.funded_by != Some(debt.name)
        || collateral.asset.chain != debt.asset.chain
    {
        return invalid("finance requires collateral, debt, and its funded yield leg on one chain");
    }
    let target_ltv = integer(attr(body, "target_ltv_bps")?)?;
    let min_health = integer(attr(body, "min_health_bps")?)?;
    if target_ltv == 0 || target_ltv >= BPS || min_health <= BPS {
        return invalid("finance requires 0 < target LTV < 100% and minimum health > 1");
    }
    Ok(Finance {
        collateral,
        debt,
        deploy,
        max_borrow: positive(
            units(attr(body, "max_borrow")?, debt.asset)?,
            "maximum borrow",
        )?,
        target_ltv,
        min_health,
        min_advantage: positive(
            units(attr(body, "min_advantage")?, base)?,
            "financing advantage",
        )?,
    })
}

fn trigger(expression: &Expression, base: Asset<'_>, depth: u8) -> Result<Trigger> {
    if depth >= 8 {
        return invalid("trigger nesting exceeds eight levels");
    }
    let (name, args) = call(expression)?;
    match (name, args.as_slice()) {
        ("any" | "all", args) if !args.is_empty() => {
            let children = args
                .iter()
                .map(|arg| trigger(arg, base, depth + 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(if name == "any" {
                Trigger::Any(children)
            } else {
                Trigger::All(children)
            })
        }
        ("proceeds_at_least", [amount]) => Ok(Trigger::Proceeds(positive(
            units(amount, base)?,
            "trigger proceeds",
        )?)),
        ("elapsed_since_settlement", [seconds]) => Ok(Trigger::Elapsed(positive(
            integer(seconds)?,
            "trigger interval",
        )?)),
        ("piggyback", []) => Ok(Trigger::Piggyback),
        _ => invalid(format!("unknown trigger or wrong argument count: {name}")),
    }
}

fn units(expr: &Expression, expected: Asset<'_>) -> Result<u64> {
    let (name, args) = call(expr)?;
    let ("units", [value, unit]) = (name, args.as_slice()) else {
        return invalid("expected units(\"decimal\", asset.name)");
    };
    if reference(unit, "asset")? != expected.name {
        return invalid(format!("expected quantity in asset.{}", expected.name));
    }
    let value = string(value)?;
    let (whole, fraction) = match value.split_once('.') {
        Some((_, "")) => return invalid(format!("invalid fixed-point amount {value}")),
        Some(parts) => parts,
        None => (value, ""),
    };
    let places = u32::try_from(fraction.len()).map_err(|_| Error::Overflow)?;
    if whole.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
        || places > expected.decimals
    {
        return invalid(format!(
            "invalid fixed-point amount {value} for {}",
            expected.name
        ));
    }
    let whole = whole.parse::<u64>().map_err(|_| Error::Overflow)?;
    let fraction = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse::<u64>()
            .map_err(|_| Error::Definition(format!("invalid amount {value}")))?
    };
    whole
        .checked_mul(10_u64.pow(expected.decimals))
        .and_then(|raw| raw.checked_add(fraction * 10_u64.pow(expected.decimals - places)))
        .ok_or(Error::Overflow)
}

fn blocks<'a>(body: &'a Body, kind: &str) -> Result<Vec<(&'a str, &'a Body)>> {
    let mut names = BTreeSet::new();
    body.iter()
        .filter_map(Structure::as_block)
        .filter(|block| block.ident.as_str() == kind)
        .map(|Block { labels, body, .. }| {
            let [label] = labels.as_slice() else {
                return invalid(format!("{kind} requires one name"));
            };
            let name = label.as_str();
            if !names.insert(name) {
                return invalid(format!("duplicate {kind}.{name}"));
            }
            Ok((name, body))
        })
        .collect()
}

fn check_fields(body: &Body, attrs: &[&str], blocks: &[&str]) -> Result<()> {
    for item in body.iter() {
        match item {
            Structure::Attribute(attr) if attrs.contains(&attr.key.as_str()) => {}
            Structure::Block(block) if blocks.contains(&block.ident.as_str()) => {}
            Structure::Attribute(attr) => {
                return invalid(format!("unexpected attribute {}", attr.key));
            }
            Structure::Block(block) => return invalid(format!("unexpected block {}", block.ident)),
        }
    }
    Ok(())
}

fn attr<'a>(body: &'a Body, name: &str) -> Result<&'a Expression> {
    body.get_attribute(name)
        .map(|attr| &attr.value)
        .ok_or_else(|| Error::Definition(format!("missing attribute {name}")))
}

fn asset<'a>(expression: &Expression, assets: &BTreeMap<&str, Asset<'a>>) -> Result<Asset<'a>> {
    lookup(assets, reference(expression, "asset")?, "asset")
}

fn leg<'a>(expression: &Expression, legs: &BTreeMap<&str, Leg<'a>>) -> Result<Leg<'a>> {
    lookup(legs, reference(expression, "leg")?, "leg")
}

fn lookup<T: Copy>(map: &BTreeMap<&str, T>, name: &str, kind: &str) -> Result<T> {
    map.get(name)
        .copied()
        .ok_or_else(|| Error::Definition(format!("unknown {kind}.{name}")))
}

fn reference<'a>(expression: &'a Expression, namespace: &str) -> Result<&'a str> {
    if let Expression::Traversal(path) = expression
        && let Expression::Variable(root) = &path.expr
        && root.as_str() == namespace
        && let [operator] = path.operators.as_slice()
        && let TraversalOperator::GetAttr(name) = operator.value()
    {
        return Ok(name.as_str());
    }
    invalid(format!("expected {namespace}.name reference"))
}

fn call(expr: &Expression) -> Result<(&str, Vec<&Expression>)> {
    match expr {
        Expression::FuncCall(call) if !call.name.is_namespaced() && !call.args.expand_final() => {
            Ok((call.name.name.as_str(), call.args.iter().collect()))
        }
        _ => invalid("expected a non-namespaced function call"),
    }
}

fn string(expression: &Expression) -> Result<&str> {
    match expression {
        Expression::String(value) => Ok(value.as_str()),
        _ => invalid("expected a literal string"),
    }
}

fn integer(expression: &Expression) -> Result<u64> {
    match expression {
        Expression::Number(value) => value
            .as_u64()
            .ok_or_else(|| Error::Definition("expected a nonnegative integer".into())),
        _ => invalid("expected a nonnegative integer"),
    }
}

fn positive(value: u64, label: &str) -> Result<u64> {
    if value == 0 {
        invalid(format!("{label} must be positive"))
    } else {
        Ok(value)
    }
}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(Error::Definition(message.into()))
}

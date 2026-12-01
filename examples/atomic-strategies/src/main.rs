use std::{collections::BTreeMap, env, fs, process::ExitCode};

use hcl_edit::{
    expr::{Expression, TraversalOperator},
    structure::{Block, Body, Structure},
};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asset {
    Weth,
    Usdc,
}

impl Asset {
    fn label(self) -> &'static str {
        match self {
            Self::Weth => "weth",
            Self::Usdc => "usdc",
        }
    }

    fn decimals(self) -> u32 {
        match self {
            Self::Weth => 18,
            Self::Usdc => 6,
        }
    }
}

fn compile(text: &str) -> Result<BTreeMap<String, Value>> {
    let body = hcl_edit::parser::parse_body(text).map_err(|error| error.to_string())?;
    fields(&body, &[], &["strategy"])?;
    let mut plans = BTreeMap::new();
    for block in body.iter().filter_map(Structure::as_block) {
        let name = label(block)?;
        let plan = strategy(&block.body).map_err(|error| format!("strategy {name}: {error}"))?;
        if plans.insert(name.to_owned(), plan).is_some() {
            return Err(format!("duplicate strategy {name}"));
        }
    }
    if plans.is_empty() {
        return Err("declare at least one strategy".into());
    }
    Ok(plans)
}

fn strategy(body: &Body) -> Result<Value> {
    fields(
        body,
        &["accounting_asset", "equity", "atomic"],
        &[
            "liquidity",
            "position",
            "unwind",
            "yield_sleeve",
            "cash_reserve",
        ],
    )?;
    if reference(attr(body, "accounting_asset")?, "asset")? != "weth"
        || !matches!(attr(body, "atomic")?, Expression::Bool(value) if **value)
    {
        return Err("the proof requires atomic WETH-denominated settlement".into());
    }
    let equity = units(attr(body, "equity")?, Asset::Weth)?;
    if equity == 0 {
        return Err("equity must be positive".into());
    }

    let liquidity = singleton(body, "liquidity")?;
    fields(liquidity, &["provider", "max_fee"], &[])?;
    let provider = reference(attr(liquidity, "provider")?, "lender")?;
    let aave = position(body, "aave")?;
    let max_weth_debt = units(attr(aave, "debt_cap")?, Asset::Weth)?;
    let min_aave_health = health(aave)?;
    let (
        mode,
        flash_asset,
        flash,
        auxiliary,
        buffer,
        max_usdc_debt,
        min_morpho_health,
        collateral_floor,
        aave_usdc_floor,
        aave_weth,
        aave_weth_floor,
        reserve_input,
        reserve_output,
    ) = match provider {
        "aave_simple"
            if count(body, "position") == 1
                && count(body, "yield_sleeve") == 0
                && count(body, "cash_reserve") == 0 =>
        {
            let collateral = units(attr(aave, "collateral")?, Asset::Weth)?;
            let flash = collateral
                .checked_sub(equity)
                .ok_or("collateral below equity")?;
            let buffer = settlement(attr(aave, "borrow")?, Asset::Weth)?;
            if buffer != 0 {
                return Err("the one-venue proof settles exact lender repayment".into());
            }
            (
                0,
                Asset::Weth,
                flash,
                0,
                0,
                0,
                0,
                0,
                0,
                floor(aave, Asset::Weth, collateral)?,
                0,
                0,
                0,
            )
        }
        "morpho_blue" if count(body, "position") == 2 => {
            let morpho = position(body, "morpho")?;
            let sleeve = singleton(body, "yield_sleeve")?;
            fields(sleeve, &["supply", "floor"], &[])?;
            let flash = units(attr(sleeve, "supply")?, Asset::Usdc)?;
            let sleeve_floor = units(attr(sleeve, "floor")?, Asset::Usdc)?;
            if sleeve_floor == 0 || sleeve_floor > flash {
                return Err("yield sleeve floor must be positive and no higher than supply".into());
            }
            let aave_weth = units(attr(aave, "collateral")?, Asset::Weth)?;
            let reserve = singleton(body, "cash_reserve")?;
            fields(reserve, &["input", "min_output"], &[])?;
            let reserve_input = units(attr(reserve, "input")?, Asset::Weth)?;
            let reserve_output = units(attr(reserve, "min_output")?, Asset::Usdc)?;
            if reserve_input == 0 || reserve_output == 0 {
                return Err(
                    "the unwind reserve must have funded input and a positive output floor".into(),
                );
            }
            let auxiliary = units(attr(aave, "borrow")?, Asset::Weth)?;
            let collateral = units(attr(morpho, "collateral")?, Asset::Weth)?;
            if auxiliary == 0
                || auxiliary > max_weth_debt
                || equity
                    .checked_sub(reserve_input)
                    .ok_or("reserve exceeds equity")?
                    .checked_sub(aave_weth)
                    .and_then(|remainder| remainder.checked_add(auxiliary))
                    != Some(collateral)
            {
                return Err(
                    "Morpho collateral must be funded by equity and bounded Aave borrowing".into(),
                );
            }
            (
                1,
                Asset::Usdc,
                flash,
                auxiliary,
                settlement(attr(morpho, "borrow")?, Asset::Usdc)?,
                units(attr(morpho, "debt_cap")?, Asset::Usdc)?,
                health(morpho)?,
                floor(morpho, Asset::Weth, collateral)?,
                sleeve_floor,
                aave_weth,
                floor(aave, Asset::Weth, aave_weth)?,
                reserve_input,
                reserve_output,
            )
        }
        _ => return Err("unsupported lender and position topology".into()),
    };
    let max_fee = units(attr(liquidity, "max_fee")?, flash_asset)?;
    let repay_max = flash
        .checked_add(max_fee)
        .and_then(|amount| amount.checked_add(buffer))
        .ok_or("obligation overflow")?;
    let cap = if mode == 0 {
        max_weth_debt
    } else {
        max_usdc_debt
    };
    if flash == 0 || repay_max > cap || (mode == 1 && max_fee != 0) {
        return Err("flash obligation exceeds the debt cap or provider fee contract".into());
    }
    let unwind = singleton(body, "unwind")?;
    fields(
        unwind,
        &[
            "flash_cap",
            "weth_repay_cap",
            "usdc_repay_cap",
            "min_equity_out",
        ],
        &[],
    )?;
    let close_loan = units(attr(unwind, "flash_cap")?, flash_asset)?;
    let weth_repay = units(attr(unwind, "weth_repay_cap")?, Asset::Weth)?;
    let usdc_repay = units(attr(unwind, "usdc_repay_cap")?, Asset::Usdc)?;
    let min_out = units(attr(unwind, "min_equity_out")?, Asset::Weth)?;
    let covered = if mode == 0 { weth_repay } else { usdc_repay };
    if close_loan < covered
        || weth_repay < max_weth_debt
        || usdc_repay < max_usdc_debt
        || min_out == 0
        || (mode == 0 && usdc_repay != 0)
    {
        return Err("unwind cash and repayment bounds cannot cover the declared debt caps".into());
    }
    Ok(json!({
        "mode": mode,
        "equity": equity.to_string(),
        "flash_asset": flash_asset.label(),
        // Arguments are native atoms, in receiver ABI order, without the runner's deadline.
        "open": strings([flash, auxiliary, buffer, max_fee, collateral_floor, max_weth_debt,
                         max_usdc_debt, min_aave_health, min_morpho_health, aave_usdc_floor,
                         aave_weth, aave_weth_floor, reserve_input, reserve_output]),
        "close": strings([close_loan, max_fee, weth_repay, usdc_repay, min_out]),
    }))
}

fn strings<const N: usize>(amounts: [u128; N]) -> [String; N] {
    amounts.map(|amount| amount.to_string())
}

fn position<'a>(body: &'a Body, venue: &str) -> Result<&'a Body> {
    let matches = body
        .iter()
        .filter_map(Structure::as_block)
        .filter(|block| block.ident.as_str() == "position")
        .filter(|block| label(block) == Ok(venue));
    let block = one(matches, venue)?;
    fields(
        &block.body,
        &[
            "collateral",
            "collateral_floor",
            "borrow",
            "debt_cap",
            "min_health",
        ],
        &[],
    )?;
    Ok(&block.body)
}

fn floor(body: &Body, asset: Asset, target: u128) -> Result<u128> {
    let floor = units(attr(body, "collateral_floor")?, asset)?;
    if floor == 0 || floor > target {
        return Err("collateral_floor must be positive and no higher than the target".into());
    }
    Ok(floor)
}

fn health(body: &Body) -> Result<u128> {
    let value = decimal(literal(attr(body, "min_health")?)?, 18)?;
    if value <= 1_000_000_000_000_000_000 {
        return Err("min_health must exceed one".into());
    }
    Ok(value)
}

fn settlement(expr: &Expression, asset: Asset) -> Result<u128> {
    let args = arguments(expr, "settle_flash")?;
    match args.as_slice() {
        [reserve] => units(reserve, asset),
        _ => Err("settle_flash takes a bounded cash reserve".into()),
    }
}

fn units(expr: &Expression, asset: Asset) -> Result<u128> {
    let args = arguments(expr, "units")?;
    match args.as_slice() {
        [amount, token] if reference(token, "asset")? == asset.label() => {
            decimal(literal(amount)?, asset.decimals())
        }
        _ => Err(format!(
            "expected units(\"amount\", asset.{})",
            asset.label()
        )),
    }
}

fn decimal(value: &str, places: u32) -> Result<u128> {
    let (whole, fraction) = match value.split_once('.') {
        Some((_, "")) => return Err("invalid decimal".into()),
        Some(parts) => parts,
        None => (value, ""),
    };
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return Err("invalid decimal".into());
    }
    let digits = u32::try_from(fraction.len()).map_err(|error| error.to_string())?;
    let padding = places
        .checked_sub(digits)
        .ok_or("amount exceeds asset precision")?;
    let scaled = whole
        .parse::<u128>()
        .map_err(|error| error.to_string())?
        .checked_mul(10_u128.pow(places))
        .ok_or("amount overflow")?;
    let tail = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse::<u128>()
            .map_err(|error| error.to_string())?
            * 10_u128.pow(padding)
    };
    scaled
        .checked_add(tail)
        .ok_or_else(|| "amount overflow".into())
}

fn arguments<'a>(expr: &'a Expression, name: &str) -> Result<Vec<&'a Expression>> {
    match expr {
        Expression::FuncCall(call)
            if call.name.name.as_str() == name
                && !call.name.is_namespaced()
                && !call.args.expand_final() =>
        {
            Ok(call.args.iter().collect())
        }
        _ => Err(format!("expected {name}(...)")),
    }
}

fn reference<'a>(expr: &'a Expression, namespace: &str) -> Result<&'a str> {
    if let Expression::Traversal(path) = expr
        && let Expression::Variable(root) = &path.expr
        && root.as_str() == namespace
        && let [operator] = path.operators.as_slice()
        && let TraversalOperator::GetAttr(name) = operator.value()
    {
        return Ok(name.as_str());
    }
    Err(format!("expected {namespace}.name"))
}

fn literal(expr: &Expression) -> Result<&str> {
    match expr {
        Expression::String(text) => Ok(text.as_str()),
        _ => Err("expected decimal string".into()),
    }
}

fn fields(body: &Body, attrs: &[&str], blocks: &[&str]) -> Result<()> {
    for field in body.iter() {
        match field {
            Structure::Attribute(item) if attrs.contains(&item.key.as_str()) => {}
            Structure::Block(block) if blocks.contains(&block.ident.as_str()) => {}
            _ => return Err("unexpected field".into()),
        }
    }
    Ok(())
}

fn attr<'a>(body: &'a Body, name: &str) -> Result<&'a Expression> {
    body.get_attribute(name)
        .map(|field| &field.value)
        .ok_or_else(|| format!("missing {name}"))
}

fn label(block: &Block) -> Result<&str> {
    match block.labels.as_slice() {
        [name] => Ok(name.as_str()),
        _ => Err(format!("{} requires one label", block.ident)),
    }
}

fn singleton<'a>(body: &'a Body, kind: &str) -> Result<&'a Body> {
    let block = one(
        body.iter()
            .filter_map(Structure::as_block)
            .filter(|block| block.ident.as_str() == kind),
        kind,
    )?;
    if !block.labels.is_empty() {
        return Err(format!("{kind} takes no labels"));
    }
    Ok(&block.body)
}

fn count(body: &Body, kind: &str) -> usize {
    body.iter()
        .filter_map(Structure::as_block)
        .filter(|block| block.ident.as_str() == kind)
        .count()
}

fn one<'a>(mut blocks: impl Iterator<Item = &'a Block>, name: &str) -> Result<&'a Block> {
    match (blocks.next(), blocks.next()) {
        (Some(block), None) => Ok(block),
        _ => Err(format!("expected exactly one {name}")),
    }
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let file = args
        .next()
        .ok_or("usage: hpm-atomic-strategies-experiment STRATEGIES.hcl")?;
    if args.next().is_some() {
        return Err("expected one input file".into());
    }
    let source = fs::read_to_string(file).map_err(|error| error.to_string())?;
    let plans = compile(&source)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&plans).map_err(|error| error.to_string())?
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../strategies.hcl");

    #[test]
    fn derives_flash_and_unwind_from_targets() -> Result<()> {
        let plans = compile(SAMPLE)?;
        assert_eq!(plans.len(), 2);
        assert_eq!(plans["one_venue"]["open"][0], "500000000000000000");
        assert_eq!(plans["two_venues"]["open"][0], "500000000");
        assert_eq!(plans["two_venues"]["open"][1], "200000000000000000");
        Ok(())
    }

    #[test]
    fn rejects_cross_asset_and_unfunded_targets() {
        assert!(
            compile(&SAMPLE.replace("units(\"0.8\", asset.weth)", "units(\"1.3\", asset.weth)"))
                .is_err()
        );
        assert!(
            compile(&SAMPLE.replace("units(\"500\", asset.usdc)", "units(\"500\", asset.weth)"))
                .is_err()
        );
        assert!(
            compile(&SAMPLE.replace("units(\"502\", asset.usdc)", "units(\"499\", asset.usdc)"))
                .is_err()
        );
        assert!(compile(&SAMPLE.replace("atomic           = true", "atomic = false")).is_err());
        assert!(
            compile(&SAMPLE.replace("units(\"0.2\", asset.weth)", "units(\"0.2\", asset.usdc)"))
                .is_err()
        );
    }
}

use std::collections::BTreeMap;

use hpm_kernel::{mul_div_ceil_u64, mul_div_floor_u64, pro_rata_allocate_u128};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    language::{Asset, BPS, Finance, Leg, Role, Strategy, Trigger},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Case {
    pub name: String,
    pub strategy: String,
    pub snapshot: Snapshot,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    horizon_seconds: u64,
    fresh: bool,
    seconds_since_settlement: u64,
    piggyback: bool,
    conversion_fee_bps: u64,
    execution_cost: u64,
    markets: BTreeMap<String, Market>,
    legs: BTreeMap<String, LegState>,
    financing: Option<FinanceState>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Market {
    mark: Ratio,
    horizon_mark: Ratio,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ratio {
    numerator: u64,
    denominator: u64,
}

impl Ratio {
    fn down(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        Ok(mul_div_floor_u64(amount, self.numerator, self.denominator)?)
    }

    fn up(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        Ok(mul_div_ceil_u64(amount, self.numerator, self.denominator)?)
    }

    fn inverse_down(&self, amount: u64) -> Result<u64> {
        self.valid()?;
        Ok(mul_div_floor_u64(amount, self.denominator, self.numerator)?)
    }

    fn valid(&self) -> Result<()> {
        if self.numerator == 0 || self.denominator == 0 {
            return Err(Error::Observation("price ratios must be positive".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegState {
    balance: u64,
    #[serde(default)]
    undistributed_yield: u64,
    #[serde(default)]
    withdrawable: u64,
    #[serde(default)]
    unreserved_interest: u64,
    horizon_return_bps: u64,
    #[serde(default)]
    rewards: Vec<Reward>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reward {
    receipt: String,
    asset: String,
    amount: u64,
    status: RewardStatus,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RewardStatus {
    Settled,
    Pending,
    Reported,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinanceState {
    oracle_debt_per_collateral: Ratio,
    stressed_debt_per_collateral: Ratio,
    liquidation_threshold_bps: u64,
    available_borrow_and_deploy: u64,
    max_post_debt: u64,
    incremental_cost: u64,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Decision {
    Stale,
    Cooldown,
    TriggerNotMet,
    NoAllocation,
    CostLimit,
    WaitWins,
    Allocate,
    AllocateAndFinance,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum FinancingStatus {
    NotEvaluated,
    ObservationMissing,
    NoCapacity,
    BelowMinimumBenefit,
    CostLimit,
    Eligible,
}

#[derive(Debug, Serialize)]
pub(crate) struct Evaluation<'a> {
    pub decision: Decision,
    denomination: &'a str,
    pub eligible_value: u64,
    pub reserved_interest: Vec<InterestReserve<'a>>,
    pub lots: Vec<Lot<'a>>,
    pub conversions: Vec<Conversion<'a>>,
    pub allocation_advantage: Option<i128>,
    pub finance: Option<FinancePreview<'a>>,
    financing_status: FinancingStatus,
    pub allocation_cost: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct InterestReserve<'a> {
    source: &'a str,
    debt: &'a str,
    asset: &'a str,
    pub amount: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Lot<'a> {
    pub source: &'a str,
    asset: &'a str,
    receipt: Option<&'a str>,
    pub available: u64,
    pub remaining_if_executed: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct Conversion<'a> {
    from_asset: &'a str,
    to_asset: &'a str,
    pub input: u64,
    pub output: u64,
    pub unallocated_output: u64,
    pub fills: Vec<Fill<'a>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Fill<'a> {
    allocation: &'a str,
    pub source: &'a str,
    pub target: &'a str,
    action: AllocationAction,
    receipt: Option<&'a str>,
    pub input: u64,
    pub output: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum AllocationAction {
    PostCollateral,
    Deploy,
    Repay,
    Reserve,
}

#[derive(Debug, Serialize)]
pub(crate) struct FinancePreview<'a> {
    pub amount: u64,
    debt_leg: &'a str,
    deploy_leg: &'a str,
    asset: &'a str,
    pub additional_advantage: i128,
    pub incremental_cost: u64,
    pub eligible: bool,
}

#[derive(Debug)]
struct AllocationInput<'a> {
    name: &'a str,
    source: &'a str,
    target: Leg<'a>,
    receipt: Option<&'a str>,
    amount: u64,
}

impl Snapshot {
    fn leg(&self, leg: Leg<'_>) -> Result<&LegState> {
        self.legs
            .get(leg.name)
            .ok_or_else(|| missing("leg", leg.name))
    }

    fn market(&self, asset: Asset<'_>) -> Result<&Market> {
        self.markets
            .get(asset.name)
            .ok_or_else(|| missing("market", asset.name))
    }
}

pub(crate) fn evaluate<'a>(
    strategy: &Strategy<'a>,
    snapshot: &'a Snapshot,
) -> Result<Evaluation<'a>> {
    let mut evaluation = Evaluation {
        decision: Decision::Stale,
        denomination: strategy.base.name,
        eligible_value: 0,
        reserved_interest: Vec::new(),
        lots: Vec::new(),
        conversions: Vec::new(),
        allocation_advantage: None,
        finance: None,
        financing_status: FinancingStatus::NotEvaluated,
        allocation_cost: None,
    };
    if !snapshot.fresh {
        return Ok(evaluation);
    }
    if snapshot.horizon_seconds != strategy.horizon || snapshot.conversion_fee_bps >= BPS {
        return Err(Error::Observation(
            "horizon mismatch or invalid conversion fee".into(),
        ));
    }
    let base_market = snapshot.market(strategy.base)?;
    for price in [&base_market.mark, &base_market.horizon_mark] {
        if price.numerator == 0 || price.numerator != price.denominator {
            return Err(Error::Observation("denomination price must be one".into()));
        }
    }
    collect_lots(strategy, snapshot, &mut evaluation)?;
    if snapshot.seconds_since_settlement < strategy.cooldown {
        evaluation.decision = Decision::Cooldown;
        return Ok(evaluation);
    }
    if !triggered(&strategy.trigger, snapshot, evaluation.eligible_value) {
        evaluation.decision = Decision::TriggerNotMet;
        return Ok(evaluation);
    }

    let mut inputs = BTreeMap::<_, Vec<_>>::new();
    let mut staged_remaining: Vec<u64> = evaluation
        .lots
        .iter()
        .map(|lot| lot.remaining_if_executed)
        .collect();
    for allocation in &strategy.allocations {
        for (lot_idx, lot) in evaluation.lots.iter().enumerate() {
            if lot.source != allocation.source.name {
                continue;
            }
            let amount = mul_div_floor_u64(lot.available, allocation.weight, BPS)?;
            if amount == 0 {
                continue;
            }
            let rem = staged_remaining
                .get_mut(lot_idx)
                .ok_or(Error::Overflow)?;
            *rem = rem.checked_sub(amount).ok_or(Error::Overflow)?;
            let asset = find_asset(strategy, lot.asset)?;
            if asset.chain != allocation.target.asset.chain {
                return Err(Error::Observation(
                    "reward asset needs cross-chain settlement".into(),
                ));
            }
            inputs
                .entry((asset, allocation.target.asset))
                .or_default()
                .push(AllocationInput {
                    name: allocation.name,
                    source: lot.source,
                    target: allocation.target,
                    receipt: lot.receipt,
                    amount,
                });
        }
    }

    if inputs.is_empty() {
        evaluation.decision = Decision::NoAllocation;
        return Ok(evaluation);
    }

    let mut advantage = -i128::from(snapshot.execution_cost);
    let mut cost = snapshot.execution_cost;
    let mut post_debt_payments = BTreeMap::<_, u64>::new();
    let mut staged_conversions = Vec::with_capacity(inputs.len());
    for ((source, target), orders) in inputs {
        let batch = conversion(snapshot, source, target, &orders)?;
        if source != target {
            let input_mark = snapshot.market(source)?.mark.up(batch.input)?;
            let output_mark = snapshot.market(target)?.mark.down(batch.output)?;
            cost = add(
                cost,
                input_mark.checked_sub(output_mark).ok_or(Error::Overflow)?,
            )?;
        }
        for (order, fill) in orders.iter().zip(&batch.fills) {
            if fill.output == 0 {
                evaluation.decision = Decision::NoAllocation;
                return Ok(evaluation);
            }
            if order.target.role == Role::Debt {
                let paid = post_debt_payments.entry(order.target.name).or_default();
                *paid = add(*paid, fill.output)?;
                if *paid > snapshot.leg(order.target)?.balance {
                    return Err(Error::Observation(format!(
                        "allocations exceed debt in {}",
                        order.target.name
                    )));
                }
            }
            let carry = match order.receipt {
                Some(_) => 0,
                None => {
                    snapshot
                        .legs
                        .get(order.source)
                        .ok_or_else(|| missing("leg", order.source))?
                        .horizon_return_bps
                }
            };
            let wait = snapshot.market(source)?.horizon_mark.up(horizon_amount(
                fill.input,
                carry,
                mul_div_ceil_u64,
            )?)?;
            let allocated = snapshot.market(target)?.horizon_mark.down(horizon_amount(
                fill.output,
                snapshot.leg(order.target)?.horizon_return_bps,
                mul_div_floor_u64,
            )?)?;
            advantage = advantage
                .checked_add(i128::from(allocated) - i128::from(wait))
                .ok_or(Error::Overflow)?;
        }
        staged_conversions.push(batch);
    }
    for (lot, rem) in evaluation.lots.iter_mut().zip(staged_remaining) {
        lot.remaining_if_executed = rem;
    }
    evaluation.conversions = staged_conversions;
    evaluation.allocation_advantage = Some(advantage);
    evaluation.allocation_cost = Some(cost);
    if cost > strategy.max_cost {
        evaluation.decision = Decision::CostLimit;
        return Ok(evaluation);
    }
    if let Some(policy) = &strategy.finance {
        evaluation.financing_status = match &snapshot.financing {
            None => FinancingStatus::ObservationMissing,
            Some(state) => {
                evaluation.finance = finance(policy, state, snapshot, &evaluation.conversions)?;
                match &evaluation.finance {
                    None => FinancingStatus::NoCapacity,
                    Some(finance) if !finance.eligible => FinancingStatus::BelowMinimumBenefit,
                    Some(finance) if add(cost, finance.incremental_cost)? > strategy.max_cost => {
                        FinancingStatus::CostLimit
                    }
                    Some(_) => FinancingStatus::Eligible,
                }
            }
        };
    }
    if let Some(finance) = &evaluation.finance
        && matches!(evaluation.financing_status, FinancingStatus::Eligible)
        && advantage
            .checked_add(finance.additional_advantage)
            .ok_or(Error::Overflow)?
            >= i128::from(strategy.min_advantage)
    {
        evaluation.decision = Decision::AllocateAndFinance;
    } else if advantage >= i128::from(strategy.min_advantage) {
        evaluation.decision = Decision::Allocate;
    } else {
        evaluation.decision = Decision::WaitWins;
    }
    Ok(evaluation)
}

fn collect_lots<'a>(
    strategy: &Strategy<'a>,
    snapshot: &'a Snapshot,
    evaluation: &mut Evaluation<'a>,
) -> Result<()> {
    let mut receipts = std::collections::BTreeSet::new();
    for leg in strategy.legs.values() {
        let state = snapshot.leg(*leg)?;
        if state.undistributed_yield > state.balance
            || state.withdrawable > state.balance
            || (leg.role != Role::Yield && state.undistributed_yield != 0)
            || state.unreserved_interest > state.balance
        {
            return Err(Error::Observation(format!(
                "inconsistent leg state for {}",
                leg.name
            )));
        }
        let liquid_yield = state.undistributed_yield.min(state.withdrawable);
        let reserved = if let Some(name) = leg.funded_by {
            let debt = strategy
                .legs
                .get(name)
                .ok_or_else(|| missing("leg", name))?;
            let accrued = snapshot.leg(*debt)?.unreserved_interest;
            let reserved = accrued.min(liquid_yield);
            if reserved != 0 {
                evaluation.reserved_interest.push(InterestReserve {
                    source: leg.name,
                    debt: debt.name,
                    asset: debt.asset.name,
                    amount: reserved,
                });
            }
            reserved
        } else {
            0
        };
        let available = liquid_yield - reserved;
        if available != 0 {
            evaluation.lots.push(Lot {
                source: leg.name,
                asset: leg.asset.name,
                receipt: None,
                available,
                remaining_if_executed: available,
            });
        }
        for reward in &state.rewards {
            if reward.status != RewardStatus::Settled || reward.amount == 0 {
                continue;
            }
            let reward_asset = find_asset(strategy, &reward.asset)?;
            if reward.receipt.is_empty() || !receipts.insert(reward.receipt.as_str()) {
                return Err(Error::Observation(
                    "missing or duplicate settled reward receipt".into(),
                ));
            }
            evaluation.lots.push(Lot {
                source: leg.name,
                asset: reward_asset.name,
                receipt: Some(&reward.receipt),
                available: reward.amount,
                remaining_if_executed: reward.amount,
            });
        }
    }
    for lot in &evaluation.lots {
        if strategy
            .allocations
            .iter()
            .any(|rule| rule.source.name == lot.source)
        {
            evaluation.eligible_value = add(
                evaluation.eligible_value,
                snapshot
                    .market(find_asset(strategy, lot.asset)?)?
                    .mark
                    .down(lot.available)?,
            )?;
        }
    }
    Ok(())
}

fn conversion<'a>(
    snapshot: &Snapshot,
    source: Asset<'a>,
    target: Asset<'a>,
    orders: &[AllocationInput<'a>],
) -> Result<Conversion<'a>> {
    let input = orders
        .iter()
        .try_fold(0, |sum, order| add(sum, order.amount))?;
    let output = if source == target {
        input
    } else {
        let marked = snapshot.market(source)?.mark.down(input)?;
        let after_fee = mul_div_floor_u64(marked, BPS - snapshot.conversion_fee_bps, BPS)?;
        snapshot.market(target)?.mark.inverse_down(after_fee)?
    };

    let weights = orders
        .iter()
        .map(|order| u128::from(order.amount))
        .collect::<Vec<_>>();
    let mut allocated = vec![0; weights.len()];
    let dust = pro_rata_allocate_u128(u128::from(output), &weights, &mut allocated)?;
    let fills = orders
        .iter()
        .zip(allocated)
        .map(|(order, output)| {
            Ok(Fill {
                allocation: order.name,
                source: order.source,
                target: order.target.name,
                action: match order.target.role {
                    Role::Collateral => AllocationAction::PostCollateral,
                    Role::Yield => AllocationAction::Deploy,
                    Role::Debt => AllocationAction::Repay,
                    Role::Reserve => AllocationAction::Reserve,
                },
                receipt: order.receipt,
                input: order.amount,
                output: u64::try_from(output).map_err(|_| Error::Overflow)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Conversion {
        from_asset: source.name,
        to_asset: target.name,
        input,
        output,
        unallocated_output: u64::try_from(dust).map_err(|_| Error::Overflow)?,
        fills,
    })
}

fn finance<'a>(
    policy: &Finance<'a>,
    state: &FinanceState,
    snapshot: &Snapshot,
    conversions: &[Conversion<'a>],
) -> Result<Option<FinancePreview<'a>>> {
    if state.liquidation_threshold_bps == 0 || state.liquidation_threshold_bps > BPS {
        return Err(Error::Observation("invalid liquidation threshold".into()));
    }
    let added_collateral = conversions
        .iter()
        .flat_map(|batch| &batch.fills)
        .filter(|fill| fill.target == policy.collateral.name)
        .try_fold(0, |sum, fill| add(sum, fill.output))?;
    let prior_debt = snapshot.leg(policy.debt)?;
    let repayment = conversions
        .iter()
        .flat_map(|batch| &batch.fills)
        .filter(|fill| fill.target == policy.debt.name)
        .try_fold(0, |sum, fill| add(sum, fill.output))?;
    let debt = prior_debt
        .balance
        .checked_sub(repayment)
        .ok_or(Error::Overflow)?;
    let collateral = add(snapshot.leg(policy.collateral)?.balance, added_collateral)?;

    let target_debt = mul_div_floor_u64(
        state.oracle_debt_per_collateral.down(collateral)?,
        policy.target_ltv,
        BPS,
    )?;
    let increment_cap = mul_div_floor_u64(
        state.oracle_debt_per_collateral.down(added_collateral)?,
        policy.target_ltv,
        BPS,
    )?;
    let stressed_horizon_debt = mul_div_floor_u64(
        state.stressed_debt_per_collateral.down(collateral)?,
        state.liquidation_threshold_bps,
        policy.min_health,
    )?;
    let stressed_initial_debt = mul_div_floor_u64(
        stressed_horizon_debt,
        BPS,
        add(BPS, prior_debt.horizon_return_bps)?,
    )?;
    let amount = increment_cap
        .min(target_debt.saturating_sub(debt))
        .min(stressed_initial_debt.saturating_sub(debt))
        .min(state.max_post_debt.saturating_sub(debt))
        .min(state.available_borrow_and_deploy)
        .min(policy.max_borrow);
    if amount == 0 {
        return Ok(None);
    }

    let market = snapshot.market(policy.debt.asset)?;
    let yield_end = horizon_amount(
        amount,
        snapshot.leg(policy.deploy)?.horizon_return_bps,
        mul_div_floor_u64,
    )?;
    let debt_end = horizon_amount(amount, prior_debt.horizon_return_bps, mul_div_ceil_u64)?;
    let additional_advantage = i128::from(market.horizon_mark.down(yield_end)?)
        - i128::from(market.horizon_mark.up(debt_end)?)
        - i128::from(state.incremental_cost);
    Ok(Some(FinancePreview {
        amount,
        debt_leg: policy.debt.name,
        deploy_leg: policy.deploy.name,
        asset: policy.debt.asset.name,
        additional_advantage,
        incremental_cost: state.incremental_cost,
        eligible: additional_advantage >= i128::from(policy.min_advantage),
    }))
}

fn horizon_amount(
    amount: u64,
    bps: u64,
    round: fn(u64, u64, u64) -> std::result::Result<u64, hpm_kernel::KernelMathError>,
) -> Result<u64> {
    Ok(round(amount, add(BPS, bps)?, BPS)?)
}

fn triggered(trigger: &Trigger, snapshot: &Snapshot, eligible_value: u64) -> bool {
    match trigger {
        Trigger::Any(children) => children
            .iter()
            .any(|rule| triggered(rule, snapshot, eligible_value)),
        Trigger::All(children) => children
            .iter()
            .all(|rule| triggered(rule, snapshot, eligible_value)),
        Trigger::Proceeds(minimum) => eligible_value >= *minimum,
        Trigger::Elapsed(seconds) => snapshot.seconds_since_settlement >= *seconds,
        Trigger::Piggyback => snapshot.piggyback,
    }
}

fn find_asset<'a>(strategy: &Strategy<'a>, asset: &str) -> Result<Asset<'a>> {
    strategy
        .assets
        .get(asset)
        .copied()
        .ok_or_else(|| missing("asset", asset))
}

fn add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right).ok_or(Error::Overflow)
}

fn missing(kind: &str, name: &str) -> Error {
    Error::Observation(format!("missing {kind} {name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::language;

    const DEFINITIONS: &str = include_str!("../strategies.hcl");
    const OBSERVATIONS: &str = include_str!("../observations.json");

    fn observations() -> Result<Vec<Case>> {
        Ok(serde_json::from_str(OBSERVATIONS)?)
    }

    fn case(name: &str) -> Result<Case> {
        observations()?
            .into_iter()
            .find(|case| case.name == name)
            .ok_or_else(|| missing("fixture", name))
    }

    #[test]
    fn decisions_follow_the_declared_policy() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let expected = [
            ("01-grow-backing-and-redeploy", Decision::AllocateAndFinance),
            ("02-grow-backing-only-negative-spread", Decision::Allocate),
            ("03-grow-backing-only-stressed-health", Decision::Allocate),
            ("04-trigger-not-due", Decision::TriggerNotMet),
            ("05-trigger-due-but-wait-wins", Decision::WaitWins),
            ("06-piggyback-reduces-cost", Decision::AllocateAndFinance),
            ("07-layered-fills-conserve-proceeds", Decision::Allocate),
            ("08-borrow-incentive-pays-debt", Decision::Allocate),
        ];
        for (name, expected) in expected {
            let case = case(name)?;
            let strategy = definitions
                .get(case.strategy.as_str())
                .ok_or_else(|| missing("strategy", &case.strategy))?;
            assert_eq!(
                evaluate(strategy, &case.snapshot)?.decision,
                expected,
                "{name}"
            );
        }
        Ok(())
    }

    #[test]
    fn finance_funds_the_sleeve_without_releasing_principal() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let strategy = definitions
            .get("grow_backing")
            .ok_or_else(|| missing("strategy", "grow_backing"))?;
        let mut snapshot = case("01-grow-backing-and-redeploy")?.snapshot;
        let compound = evaluate(strategy, &snapshot)?;
        assert_eq!(compound.denomination, "nvdac");
        assert_eq!(compound.eligible_value, 1_500_000);
        let [interest] = compound.reserved_interest.as_slice() else {
            return Err(missing("reserve", "credit"));
        };
        assert_eq!(interest.amount, 50_000_000);
        let [batch] = compound.conversions.as_slice() else {
            return Err(missing("conversion", "compounding"));
        };
        assert_eq!((batch.input, batch.output), (150_000_000, 1_498_500));
        let borrow = compound
            .finance
            .as_ref()
            .ok_or_else(|| missing("financing", "credit"))?;
        assert_eq!(
            (borrow.debt_leg, borrow.deploy_leg, borrow.amount),
            ("credit", "carry", 67_432_500),
        );
        let (converted, added_collateral, financed) = (batch.input, batch.output, borrow.amount);
        let collateral = snapshot
            .legs
            .get_mut("backing")
            .ok_or_else(|| missing("leg", "backing"))?;
        collateral.balance = add(collateral.balance, added_collateral)?;
        let debt = snapshot
            .legs
            .get_mut("credit")
            .ok_or_else(|| missing("leg", "credit"))?;
        debt.balance = add(debt.balance, financed)?;
        let sleeve = snapshot
            .legs
            .get_mut("carry")
            .ok_or_else(|| missing("leg", "carry"))?;
        sleeve.balance = add(
            sleeve
                .balance
                .checked_sub(converted)
                .ok_or(Error::Overflow)?,
            financed,
        )?;
        sleeve.undistributed_yield = sleeve
            .undistributed_yield
            .checked_sub(converted)
            .ok_or(Error::Overflow)?;
        assert_eq!(
            sleeve.balance - sleeve.undistributed_yield,
            5_000_000_000 + financed
        );
        snapshot.seconds_since_settlement = 0;
        assert_eq!(evaluate(strategy, &snapshot)?.decision, Decision::Cooldown);
        snapshot.seconds_since_settlement = 604800;
        let next = evaluate(strategy, &snapshot)?;
        // No new yield arrived. The extra borrowed principal cannot trigger the next round.
        assert_eq!(
            (next.eligible_value, next.decision),
            (0, Decision::TriggerNotMet)
        );
        Ok(())
    }

    #[test]
    fn batching_preserves_each_earning_leg_and_reward_receipt() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.lots.len(), 4);
        assert_eq!(result.conversions.len(), 2);
        for batch in result.conversions {
            assert_eq!(
                batch.input,
                batch.fills.iter().map(|fill| fill.input).sum::<u64>()
            );
            assert_eq!(
                batch.output,
                batch.unallocated_output + batch.fills.iter().map(|fill| fill.output).sum::<u64>()
            );
            assert!(batch.fills.iter().any(|fill| fill.source == "lp"));
            assert!(batch.fills.iter().any(|fill| fill.source == "tranche"));
        }
        Ok(())
    }

    #[test]
    fn editing_hcl_changes_admission_without_changing_observations() -> Result<()> {
        let body = language::parse(&DEFINITIONS.replace("604800", "1209600"))?;
        let definitions = language::compile(&body)?;
        let case = case("01-grow-backing-and-redeploy")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        assert_eq!(
            evaluate(strategy, &case.snapshot)?.decision,
            Decision::TriggerNotMet
        );
        Ok(())
    }

    #[test]
    fn rejects_mistyped_references_units_and_weights() -> Result<()> {
        for (original, invalid, diagnostic) in [
            ("leg.backing", "leg.nonexistent", "unknown leg.nonexistent"),
            (
                "units(\"0.50\", asset.nvdac)",
                "units(\"0.50\", asset.usdc)",
                "expected quantity in asset.nvdac",
            ),
            (
                "weight_bps = 7500",
                "weight_bps = 7501",
                "weights exceed 100%",
            ),
            (
                "funded_by = leg.credit",
                "funded_by = leg.backing",
                "requires a unique same-asset debt leg",
            ),
        ] {
            let body = language::parse(&DEFINITIONS.replace(original, invalid))?;
            assert!(
                matches!(language::compile(&body), Err(Error::Definition(message)) if message.contains(diagnostic)),
                "{invalid}"
            );
        }
        Ok(())
    }

    #[test]
    fn duplicated_or_stale_observations_cannot_fund_allocations() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        let snapshot = &mut case.snapshot;
        let tranche = snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.rewards.push(Reward {
            receipt: "lp#1".into(),
            asset: "reward".into(),
            amount: 1,
            status: RewardStatus::Settled,
        });
        assert!(
            matches!(evaluate(strategy, snapshot), Err(Error::Observation(message)) if message.contains("duplicate settled"))
        );
        snapshot.fresh = false;
        let stale = evaluate(strategy, snapshot)?;
        assert_eq!(stale.decision, Decision::Stale);
        assert!(stale.conversions.is_empty());
        Ok(())
    }

    #[test]
    fn leaving_already_compounding_yield_in_place_beats_redeposit() -> Result<()> {
        let hcl = DEFINITIONS
            .replace("to         = leg.staking", "to         = leg.lp")
            .replace("to         = leg.reserve", "to         = leg.lp");
        let body = language::parse(&hcl)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        for state in case.snapshot.legs.values_mut() {
            state.rewards.clear();
        }
        let tranche = case
            .snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.undistributed_yield = 0;
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.decision, Decision::WaitWins);
        assert_eq!(
            result.allocation_advantage,
            Some(-i128::from(case.snapshot.execution_cost))
        );
        Ok(())
    }

    #[test]
    fn batch_two_no_allocation_leaves_conversions_empty_and_lots_untouched() -> Result<()> {
        let body = language::parse(DEFINITIONS)?;
        let definitions = language::compile(&body)?;
        let mut case = case("07-layered-fills-conserve-proceeds")?;
        let strategy = definitions
            .get(case.strategy.as_str())
            .ok_or_else(|| missing("strategy", &case.strategy))?;
        // Force a tiny reward lot whose converted output rounds to 0 on the second conversion
        // batch (reward -> usdc) while batch 1 (base -> base) would succeed with nonzero output.
        for state in case.snapshot.legs.values_mut() {
            state.rewards.clear();
        }
        let tranche = case
            .snapshot
            .legs
            .get_mut("tranche")
            .ok_or_else(|| missing("leg", "tranche"))?;
        tranche.rewards.push(Reward {
            receipt: "tranche#dust".into(),
            asset: "reward".into(),
            amount: 1,
            status: RewardStatus::Settled,
        });
        let reward_market = case
            .snapshot
            .markets
            .get_mut("reward")
            .ok_or_else(|| missing("market", "reward"))?;
        reward_market.mark = Ratio {
            numerator: 1,
            denominator: 1000,
        };
        let result = evaluate(strategy, &case.snapshot)?;
        assert_eq!(result.decision, Decision::NoAllocation);
        assert!(
            result.conversions.is_empty(),
            "batch-2 NoAllocation MUST NOT leak batch-1 into evaluation.conversions"
        );
        for lot in &result.lots {
            assert_eq!(
                lot.remaining_if_executed, lot.available,
                "NoAllocation MUST NOT decrement lot.remaining_if_executed"
            );
        }
        Ok(())
    }
}

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use hpm_kernel::{mul_div_ceil_u64, mul_div_floor_u64, pro_rata_allocate_u128};
use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    language::{Allocation, Asset, BPS, Finance, Leg, Role, Strategy, Trigger},
};

const INDEX_THRESHOLD: usize = 8;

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
    target_name: &'a str,
    target_role: Role,
    receipt: Option<&'a str>,
    amount: u64,
    carry_bps: u64,
    target_horizon_return_bps: u64,
    target_balance: u64,
}

enum LegIndex<'a> {
    Small,
    Indexed {
        lot_assets: Vec<Asset<'a>>,
        legs: HashMap<&'a str, (&'a LegState, Range<usize>)>,
    },
}

impl<'a> LegIndex<'a> {
    fn leg_state(&self, snapshot: &'a Snapshot, leg: Leg<'a>) -> Result<&'a LegState> {
        if let Self::Indexed { legs, .. } = self
            && let Some((state, _)) = legs.get(leg.name)
        {
            return Ok(state);
        }
        snapshot.leg(leg)
    }
}

enum ReceiptDeduper<'a> {
    Small(Vec<&'a str>),
    Large(HashSet<&'a str>),
}

impl<'a> ReceiptDeduper<'a> {
    fn new() -> Self {
        Self::Small(Vec::new())
    }

    fn insert(&mut self, receipt: &'a str) -> bool {
        match self {
            Self::Small(items) => {
                if items.contains(&receipt) {
                    return false;
                }
                if items.len() < INDEX_THRESHOLD {
                    items.push(receipt);
                    return true;
                }
                let mut set = HashSet::with_capacity(64);
                for existing in items.drain(..) {
                    set.insert(existing);
                }
                set.insert(receipt);
                *self = Self::Large(set);
                true
            }
            Self::Large(set) => set.insert(receipt),
        }
    }
}

struct BatchCollector<'a> {
    batches: Vec<(Asset<'a>, Asset<'a>, Vec<AllocationInput<'a>>)>,
    index: Option<HashMap<(&'a str, &'a str), usize>>,
    initial_batch_cap: usize,
}

impl<'a> BatchCollector<'a> {
    fn new(use_index: bool) -> Self {
        Self {
            batches: Vec::new(),
            index: use_index.then(|| HashMap::with_capacity(16)),
            initial_batch_cap: if use_index { 128 } else { 4 },
        }
    }

    fn push(&mut self, source: Asset<'a>, target: Asset<'a>, input: AllocationInput<'a>) {
        if let Some(index) = self.index.as_mut() {
            let key = (source.name, target.name);
            let idx = *index.entry(key).or_insert_with(|| {
                let next = self.batches.len();
                self.batches
                    .push((source, target, Vec::with_capacity(self.initial_batch_cap)));
                next
            });
            if let Some((_, _, orders)) = self.batches.get_mut(idx) {
                orders.push(input);
            }
            return;
        }
        if let Some((_, _, orders)) = self
            .batches
            .iter_mut()
            .find(|(s, t, _)| *s == source && *t == target)
        {
            orders.push(input);
        } else {
            let mut orders = Vec::with_capacity(self.initial_batch_cap);
            orders.push(input);
            self.batches.push((source, target, orders));
        }
    }

    fn into_sorted(mut self) -> Vec<(Asset<'a>, Asset<'a>, Vec<AllocationInput<'a>>)> {
        if self.batches.len() > 1 {
            self.batches.sort_by_key(|(s, t, _)| (*s, *t));
        }
        self.batches
    }
}

#[allow(clippy::too_many_arguments)]
fn push_allocation_lot<'a>(
    allocation: &Allocation<'a>,
    lot_idx: usize,
    lot: &Lot<'a>,
    asset: Asset<'a>,
    source_horizon_return_bps: u64,
    target_state: &LegState,
    staged_remaining: &mut [u64],
    inputs: &mut BatchCollector<'a>,
) -> Result<()> {
    let amount = mul_div_floor_u64(lot.available, allocation.weight, BPS)?;
    if amount == 0 {
        return Ok(());
    }
    let rem = staged_remaining.get_mut(lot_idx).ok_or(Error::Overflow)?;
    *rem = rem.checked_sub(amount).ok_or(Error::Overflow)?;
    if asset.chain != allocation.target.asset.chain {
        return Err(Error::Observation(
            "reward asset needs cross-chain settlement".into(),
        ));
    }
    let carry_bps = if lot.receipt.is_some() {
        0
    } else {
        source_horizon_return_bps
    };
    inputs.push(
        asset,
        allocation.target.asset,
        AllocationInput {
            name: allocation.name,
            source: lot.source,
            target_name: allocation.target.name,
            target_role: allocation.target.role,
            receipt: lot.receipt,
            amount,
            carry_bps,
            target_horizon_return_bps: target_state.horizon_return_bps,
            target_balance: target_state.balance,
        },
    );
    Ok(())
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
    let leg_index = collect_lots(strategy, snapshot, &mut evaluation)?;
    if snapshot.seconds_since_settlement < strategy.cooldown {
        evaluation.decision = Decision::Cooldown;
        return Ok(evaluation);
    }
    if !triggered(&strategy.trigger, snapshot, evaluation.eligible_value) {
        evaluation.decision = Decision::TriggerNotMet;
        return Ok(evaluation);
    }

    let use_index = matches!(leg_index, LegIndex::Indexed { .. });
    let mut inputs = BatchCollector::new(use_index);
    let mut staged_remaining: Vec<u64> = evaluation
        .lots
        .iter()
        .map(|lot| lot.remaining_if_executed)
        .collect();
    for allocation in &strategy.allocations {
        let source_state = leg_index.leg_state(snapshot, allocation.source)?;
        let target_state = leg_index.leg_state(snapshot, allocation.target)?;
        match &leg_index {
            LegIndex::Indexed { lot_assets, legs } => {
                if let Some((_, range)) = legs.get(allocation.source.name) {
                    for lot_idx in range.start..range.end {
                        let lot = evaluation.lots.get(lot_idx).ok_or(Error::Overflow)?;
                        let asset = *lot_assets.get(lot_idx).ok_or(Error::Overflow)?;
                        push_allocation_lot(
                            allocation,
                            lot_idx,
                            lot,
                            asset,
                            source_state.horizon_return_bps,
                            target_state,
                            &mut staged_remaining,
                            &mut inputs,
                        )?;
                    }
                }
            }
            LegIndex::Small => {
                for (lot_idx, lot) in evaluation.lots.iter().enumerate() {
                    if lot.source != allocation.source.name {
                        continue;
                    }
                    let asset = find_asset(strategy, lot.asset)?;
                    push_allocation_lot(
                        allocation,
                        lot_idx,
                        lot,
                        asset,
                        source_state.horizon_return_bps,
                        target_state,
                        &mut staged_remaining,
                        &mut inputs,
                    )?;
                }
            }
        }
    }

    let sorted_batches = inputs.into_sorted();
    if sorted_batches.is_empty() {
        evaluation.decision = Decision::NoAllocation;
        return Ok(evaluation);
    }

    let mut advantage = -i128::from(snapshot.execution_cost);
    let mut cost = snapshot.execution_cost;
    let mut post_debt_payments = HashMap::<&'a str, u64>::new();
    let mut staged_conversions = Vec::with_capacity(sorted_batches.len());
    let mut weights_scratch = Vec::<u128>::new();
    let mut allocated_scratch = Vec::<u128>::new();
    for (source, target, orders) in sorted_batches {
        let source_market = snapshot.market(source)?;
        let target_market = if source == target {
            source_market
        } else {
            snapshot.market(target)?
        };
        let batch = conversion(
            snapshot,
            source,
            target,
            source_market,
            target_market,
            &orders,
            &mut weights_scratch,
            &mut allocated_scratch,
        )?;
        if source != target {
            let input_mark = source_market.mark.up(batch.input)?;
            let output_mark = target_market.mark.down(batch.output)?;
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
            if order.target_role == Role::Debt {
                let paid = post_debt_payments.entry(order.target_name).or_default();
                *paid = add(*paid, fill.output)?;
                if *paid > order.target_balance {
                    return Err(Error::Observation(format!(
                        "allocations exceed debt in {}",
                        order.target_name
                    )));
                }
            }
            let wait = source_market.horizon_mark.up(horizon_amount(
                fill.input,
                order.carry_bps,
                mul_div_ceil_u64,
            )?)?;
            let allocated = target_market.horizon_mark.down(horizon_amount(
                fill.output,
                order.target_horizon_return_bps,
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
) -> Result<LegIndex<'a>> {
    let use_index =
        strategy.legs.len() > INDEX_THRESHOLD || strategy.allocations.len() > INDEX_THRESHOLD;
    let mut receipts = ReceiptDeduper::new();
    let mut lot_assets = use_index.then(|| Vec::with_capacity(strategy.legs.len()));
    let mut indexed_legs = use_index.then(|| HashMap::with_capacity(strategy.legs.len()));
    if use_index {
        evaluation.lots.reserve(strategy.legs.len());
    }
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
        let lot_start = evaluation.lots.len();
        let available = liquid_yield - reserved;
        if available != 0 {
            evaluation.lots.push(Lot {
                source: leg.name,
                asset: leg.asset.name,
                receipt: None,
                available,
                remaining_if_executed: available,
            });
            if let Some(assets) = lot_assets.as_mut() {
                assets.push(leg.asset);
            }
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
            if let Some(assets) = lot_assets.as_mut() {
                assets.push(reward_asset);
            }
        }
        let lot_end = evaluation.lots.len();
        if let Some(map) = indexed_legs.as_mut() {
            map.insert(leg.name, (state, lot_start..lot_end));
        }
    }

    let allocated_sources: Option<HashSet<&'a str>> =
        (strategy.allocations.len() > INDEX_THRESHOLD).then(|| {
            let mut set = HashSet::with_capacity(strategy.allocations.len());
            for rule in &strategy.allocations {
                set.insert(rule.source.name);
            }
            set
        });
    let mut last_market: Option<(&'a str, &'a Market)> = None;
    for (idx, lot) in evaluation.lots.iter().enumerate() {
        let is_allocated = match &allocated_sources {
            Some(set) => set.contains(lot.source),
            None => strategy
                .allocations
                .iter()
                .any(|rule| rule.source.name == lot.source),
        };
        if is_allocated {
            let asset = match &lot_assets {
                Some(assets) => *assets.get(idx).ok_or(Error::Overflow)?,
                None => find_asset(strategy, lot.asset)?,
            };
            let market = match last_market {
                Some((cached_name, cached_market)) if cached_name == asset.name => cached_market,
                _ => {
                    let fetched = snapshot.market(asset)?;
                    last_market = Some((asset.name, fetched));
                    fetched
                }
            };
            evaluation.eligible_value =
                add(evaluation.eligible_value, market.mark.down(lot.available)?)?;
        }
    }
    Ok(match (lot_assets, indexed_legs) {
        (Some(lot_assets), Some(legs)) => LegIndex::Indexed { lot_assets, legs },
        _ => LegIndex::Small,
    })
}

#[allow(clippy::too_many_arguments)]
fn conversion<'a>(
    snapshot: &Snapshot,
    source: Asset<'a>,
    target: Asset<'a>,
    source_market: &Market,
    target_market: &Market,
    orders: &[AllocationInput<'a>],
    weights: &mut Vec<u128>,
    allocated: &mut Vec<u128>,
) -> Result<Conversion<'a>> {
    let input = orders
        .iter()
        .try_fold(0, |sum, order| add(sum, order.amount))?;
    let output = if source == target {
        input
    } else {
        let marked = source_market.mark.down(input)?;
        let after_fee = mul_div_floor_u64(marked, BPS - snapshot.conversion_fee_bps, BPS)?;
        target_market.mark.inverse_down(after_fee)?
    };

    weights.clear();
    weights.extend(orders.iter().map(|order| u128::from(order.amount)));
    allocated.clear();
    allocated.resize(weights.len(), 0);
    let dust = pro_rata_allocate_u128(u128::from(output), weights, allocated)?;
    let fills = orders
        .iter()
        .zip(allocated.iter().copied())
        .map(|(order, output)| {
            Ok(Fill {
                allocation: order.name,
                source: order.source,
                target: order.target_name,
                action: match order.target_role {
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
    let mut added_collateral = 0u64;
    let mut repayment = 0u64;
    for batch in conversions {
        for fill in &batch.fills {
            if fill.target == policy.collateral.name {
                added_collateral = add(added_collateral, fill.output)?;
            } else if fill.target == policy.debt.name {
                repayment = add(repayment, fill.output)?;
            }
        }
    }
    let prior_debt = snapshot.leg(policy.debt)?;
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

    #[test]
    fn large_multi_leg_multi_allocation_indexed_path_matches_reference_parity() -> Result<()> {
        use std::fmt::Write as _;

        // Build > 8 legs (24 legs), 96 allocations, 120 settled rewards, and a finance policy
        // so every indexed path (LegIndex::Indexed, allocated_sources HashSet, scratch buffer
        // reuse, pre-resolved AllocationInput, and fused finance()) is thoroughly exercised.
        let mut hcl = String::from(
            r#"
asset "base" {
  chain_id = 8453
  decimals = 6
}
asset "usdc" {
  chain_id = 8453
  decimals = 6
}
asset "weth" {
  chain_id = 8453
  decimals = 6
}
asset "rew0" {
  chain_id = 8453
  decimals = 6
}
asset "rew1" {
  chain_id = 8453
  decimals = 6
}
strategy "large_parity" {
  denomination     = asset.base
  horizon_seconds  = 2592000
  cooldown_seconds = 3600
  min_advantage    = units("0.001", asset.base)
  max_cost         = units("1000000", asset.base)
  trigger          = proceeds_at_least(units("0.001", asset.base))
  leg "backing" {
    role  = "collateral"
    asset = asset.base
  }
  leg "credit" {
    role  = "debt"
    asset = asset.usdc
  }
  leg "carry" {
    role      = "yield"
    asset     = asset.usdc
    funded_by = leg.credit
  }
"#,
        );
        for i in 0..21 {
            let (role, asset) = match i % 4 {
                0 => ("yield", "usdc"),
                1 => ("yield", "weth"),
                2 => ("reserve", "base"),
                _ => ("debt", "weth"),
            };
            let _ = writeln!(
                hcl,
                "  leg \"leg_{i:02}\" {{\n    role = \"{role}\"\n    asset = asset.{asset}\n  }}"
            );
        }
        let targets = ["backing", "credit", "carry", "leg_02"];
        let mut alloc_idx = 0usize;
        for i in 0..24 {
            let src = match i {
                0 => String::from("carry"),
                1 => String::from("backing"),
                2 => String::from("credit"),
                n => format!("leg_{:02}", n - 3),
            };
            for (t_idx, target) in targets.iter().enumerate() {
                let weight = match t_idx {
                    0 => 3000,
                    1 => 2000,
                    2 => 2500,
                    _ => 2500,
                };
                let _ = writeln!(
                    hcl,
                    "  allocate \"alloc_{alloc_idx:03}\" {{\n    from = leg.{src}\n    to = leg.{target}\n    weight_bps = {weight}\n  }}"
                );
                alloc_idx += 1;
            }
        }
        hcl.push_str(
            r#"
  finance "fin" {
    collateral     = leg.backing
    debt           = leg.credit
    deploy         = leg.carry
    target_ltv_bps = 4500
    min_health_bps = 14000
    max_borrow     = units("500000", asset.usdc)
    min_advantage  = units("0.001", asset.base)
  }
}
"#,
        );

        let mut legs_map = BTreeMap::new();
        let mut receipt_seq = 0usize;
        for i in 0..24usize {
            let (name, is_yield, is_debt) = match i {
                0 => (String::from("carry"), true, false),
                1 => (String::from("backing"), false, false),
                2 => (String::from("credit"), false, true),
                n => {
                    let k = n - 3;
                    (format!("leg_{k:02}"), k % 4 < 2, k % 4 == 3)
                }
            };
            let mut rewards = Vec::new();
            for _ in 0..5 {
                rewards.push(Reward {
                    receipt: format!("r#{receipt_seq:04}"),
                    asset: if receipt_seq.is_multiple_of(2) {
                        String::from("rew0")
                    } else {
                        String::from("rew1")
                    },
                    amount: 40_000
                        + u64::try_from(receipt_seq % 101).map_err(|_| Error::Overflow)?,
                    status: RewardStatus::Settled,
                });
                receipt_seq += 1;
            }
            let yld = if is_yield {
                120_000 + u64::try_from(i).map_err(|_| Error::Overflow)? * 1_000
            } else {
                0
            };
            legs_map.insert(
                name.clone(),
                LegState {
                    balance: if is_debt {
                        100_000_000_000
                    } else {
                        5_000_000_000
                    },
                    undistributed_yield: yld,
                    withdrawable: yld,
                    unreserved_interest: if name == "credit" { 20_000 } else { 0 },
                    horizon_return_bps: if is_debt {
                        200
                    } else if name == "backing" {
                        550
                    } else {
                        350 + u64::try_from(i % 40).map_err(|_| Error::Overflow)?
                    },
                    rewards,
                },
            );
        }

        let mut markets = BTreeMap::new();
        markets.insert(
            String::from("base"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
            },
        );
        markets.insert(
            String::from("usdc"),
            Market {
                mark: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 101,
                    denominator: 100,
                },
            },
        );
        markets.insert(
            String::from("weth"),
            Market {
                mark: Ratio {
                    numerator: 2,
                    denominator: 1,
                },
                horizon_mark: Ratio {
                    numerator: 21,
                    denominator: 10,
                },
            },
        );
        markets.insert(
            String::from("rew0"),
            Market {
                mark: Ratio {
                    numerator: 3,
                    denominator: 2,
                },
                horizon_mark: Ratio {
                    numerator: 3,
                    denominator: 2,
                },
            },
        );
        markets.insert(
            String::from("rew1"),
            Market {
                mark: Ratio {
                    numerator: 5,
                    denominator: 4,
                },
                horizon_mark: Ratio {
                    numerator: 5,
                    denominator: 4,
                },
            },
        );

        let snapshot = Snapshot {
            horizon_seconds: 2_592_000,
            fresh: true,
            seconds_since_settlement: 86_400,
            piggyback: false,
            conversion_fee_bps: 10,
            execution_cost: 250,
            markets,
            legs: legs_map,
            financing: Some(FinanceState {
                oracle_debt_per_collateral: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                stressed_debt_per_collateral: Ratio {
                    numerator: 1,
                    denominator: 1,
                },
                liquidation_threshold_bps: 8_000,
                available_borrow_and_deploy: 500_000_000,
                max_post_debt: 200_000_000_000,
                incremental_cost: 75,
            }),
        };

        let body = language::parse(&hcl)?;
        let defs = language::compile(&body)?;
        let strategy = defs
            .get("large_parity")
            .ok_or_else(|| missing("strategy", "large_parity"))?;

        let result = evaluate(strategy, &snapshot)?;

        // Independent brute-force reference check over lots, conversions, and advantage.
        assert_eq!(result.reserved_interest.len(), 1);
        assert_eq!(result.reserved_interest[0].amount, 20_000);
        // 12 yield legs + 120 settled rewards = 132 lots total
        assert_eq!(result.lots.len(), 132);
        let mut expected_eligible = 0u64;
        for lot in &result.lots {
            let asset = find_asset(strategy, lot.asset)?;
            expected_eligible = add(
                expected_eligible,
                snapshot.market(asset)?.mark.down(lot.available)?,
            )?;
            // Every source has 4 allocations totaling 10_000 bps; rounding down leaves only tiny dust.
            let expected_spent: u64 = strategy
                .allocations
                .iter()
                .filter(|rule| rule.source.name == lot.source)
                .try_fold(0u64, |acc, rule| {
                    add(acc, mul_div_floor_u64(lot.available, rule.weight, BPS)?)
                })?;
            assert_eq!(
                lot.remaining_if_executed,
                lot.available - expected_spent,
                "lot conservation failed for {}",
                lot.source
            );
        }
        assert_eq!(result.eligible_value, expected_eligible);

        let mut ref_advantage = -i128::from(snapshot.execution_cost);
        let mut ref_cost = snapshot.execution_cost;
        let mut ref_added_collateral = 0u64;
        let mut ref_repayment = 0u64;
        for batch in &result.conversions {
            let src_asset = find_asset(strategy, batch.from_asset)?;
            let dst_asset = find_asset(strategy, batch.to_asset)?;
            assert_eq!(
                batch.input,
                batch.fills.iter().map(|f| f.input).sum::<u64>()
            );
            assert_eq!(
                batch.output,
                batch.unallocated_output + batch.fills.iter().map(|f| f.output).sum::<u64>()
            );
            if src_asset != dst_asset {
                let in_m = snapshot.market(src_asset)?.mark.up(batch.input)?;
                let out_m = snapshot.market(dst_asset)?.mark.down(batch.output)?;
                ref_cost = add(ref_cost, in_m - out_m)?;
            }
            for fill in &batch.fills {
                if fill.target == "backing" {
                    ref_added_collateral = add(ref_added_collateral, fill.output)?;
                }
                if fill.target == "credit" {
                    ref_repayment = add(ref_repayment, fill.output)?;
                }
                let carry = if fill.receipt.is_some() {
                    0
                } else {
                    snapshot
                        .legs
                        .get(fill.source)
                        .ok_or_else(|| missing("leg", fill.source))?
                        .horizon_return_bps
                };
                let target_hret = snapshot
                    .legs
                    .get(fill.target)
                    .ok_or_else(|| missing("leg", fill.target))?
                    .horizon_return_bps;
                let wait = snapshot.market(src_asset)?.horizon_mark.up(horizon_amount(
                    fill.input,
                    carry,
                    mul_div_ceil_u64,
                )?)?;
                let alloc = snapshot
                    .market(dst_asset)?
                    .horizon_mark
                    .down(horizon_amount(fill.output, target_hret, mul_div_floor_u64)?)?;
                ref_advantage += i128::from(alloc) - i128::from(wait);
            }
        }
        assert_eq!(result.allocation_cost, Some(ref_cost));
        assert_eq!(result.allocation_advantage, Some(ref_advantage));
        assert!(ref_added_collateral > 0 && ref_repayment > 0);
        assert_eq!(result.decision, Decision::Allocate);
        Ok(())
    }
}

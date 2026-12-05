//! Route-fill DAG rewriter (`design §5.4.5`).
//!
//! Materializes [`RouteAnswers`] into verified `ConvexSwap` flow nodes, exact-sum ERC-20
//! `Approval` nodes (`INV-DS-06`), causal dependency edges, and checked [`BalanceCheckSpec`]
//! post-condition floors.
//!
//! Every filled route is strictly verified via [`hpm_kernel::verify_flow_rewrite`] (input and
//! output conservation + per-leg minimum floor enforcement) and post-rewrite topological
//! verification (`FlowDagArena::topo_order_verified`).
//!
//! Zero `dyn`, zero `unsafe`, zero panics, and zero non-test clones.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use hpm_domain::{
    AssetId, AssetKind, Availability, Chain, DependencyKind, ExecutionTarget, FlowNodeKind,
    GraphIdx, NodeStateDto, Stage, TokenAmountDto,
};
use hpm_execution_ir::model::{
    BalanceCheckSpec, HolderRef, LegKind, RouteAnswer, RouteAnswers, RouteQuery, RouteQueryId,
    RouteQueryKind, SwapLegSpec,
};
use hpm_kernel::verify_flow_rewrite;
use smallvec::{SmallVec, smallvec};

use crate::dag::{
    FlowDagArena, FlowGraphEdge, FlowNodePayload, FlowVertex, MakinaLockStatus, PreAsyncSafetyFlags,
};
use crate::error::FlowGraphError;
use crate::passes::MAINNET_USDT_ADDRESS;

/// Conservative default per-leg gas estimate attached to materialized `SwapLeg` vertices.
const DEFAULT_SWAP_LEG_GAS_UNITS: u64 = 140_000;

/// Pinned pricing accompanying a routed answer, in the same order as its swap legs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteFillPricing {
    /// Execution gas per routed leg, including venue and tick costs.
    pub leg_gas_units: Vec<u64>,
    /// Estimated total execution gas, including approval, funding, and dispatch.
    pub total_gas_units: u64,
    /// Total gas, DA and operator fees in the route's output token units.
    pub total_fee_in_output_units: U256,
    /// Total gas, DA and operator fees in the route's base valuation units.
    pub total_fee_in_base_units: U256,
}

/// Configuration governing how [`fill_routed_queries`] materializes swap and approval vertices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteFillConfig {
    /// Target execution backend for newly materialized swap/approval vertices.
    pub target: ExecutionTarget,
    /// Executor address (e.g. `CANONICAL_MULTICALL3` or holder EOA).
    pub executor: Address,
    /// Manifest-verified router/spender addresses keyed by `(chain, venue_name)`.
    pub venue_spenders: BTreeMap<(Chain, String), Address>,
    /// Tokens requiring an explicit `approve(spender, 0)` reset prior to non-zero approval.
    pub zero_reset_tokens: BTreeSet<(Chain, Address)>,
    /// Optional downstream consumer vertex per [`RouteQueryId`] wired with a `TokenFlow` edge
    /// from every terminal swap leg fulfilling that query.
    pub demand_consumer_nodes: BTreeMap<RouteQueryId, GraphIdx>,
    /// Observed pre-swap balances `(HolderRef, AssetId) -> balance` added onto terminal `min_out`
    /// when computing absolute post-swap [`BalanceCheckSpec`] floors.
    pub observed_balances: BTreeMap<(HolderRef, AssetId), U256>,
    /// Default slippage cap (bps) annotated onto materialized `FlowNodePayload::SwapLeg` nodes.
    pub default_max_slippage_bps: u32,
    /// Pricing carried alongside routed answers by query ID.
    pub route_pricing: BTreeMap<RouteQueryId, RouteFillPricing>,
}

impl RouteFillConfig {
    /// Constructs a [`RouteFillConfig`] with Ethereum Mainnet USDT pre-registered for zero-reset.
    #[must_use]
    pub fn new(target: ExecutionTarget, executor: Address) -> Self {
        let mut zero_reset_tokens = BTreeSet::new();
        zero_reset_tokens.insert((Chain::EthereumMainnet, MAINNET_USDT_ADDRESS));
        Self {
            target,
            executor,
            venue_spenders: BTreeMap::new(),
            zero_reset_tokens,
            demand_consumer_nodes: BTreeMap::new(),
            observed_balances: BTreeMap::new(),
            default_max_slippage_bps: 50,
            route_pricing: BTreeMap::new(),
        }
    }
}

/// Summary of nodes materialized for a single answered [`RouteQuery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilledRouteRecord {
    /// Answered route query id.
    pub query_id: RouteQueryId,
    /// Owning holder.
    pub holder: HolderRef,
    /// Materialized `FlowNodeKind::ConvexSwap` arena indices in topological execution order.
    pub swap_nodes: Vec<GraphIdx>,
    /// Exact total input spent across root legs (verified by `verify_flow_rewrite`).
    pub total_amount_in: u128,
    /// Enforced aggregate minimum output delivered across terminal legs.
    pub enforced_min_out: u128,
    /// Total estimated execution gas when pricing was provided.
    pub total_gas_units: Option<u64>,
    /// Total priced fee in the output asset's smallest units when provided.
    pub total_fee_in_output_units: Option<U256>,
    /// Total priced fee in the supplied base valuation units.
    pub total_fee_in_base_units: Option<U256>,
}

/// Output of [`fill_routed_queries`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteFillReport {
    /// Per-query materialized swap records in deterministic `RouteQueryId` order.
    pub filled: Vec<FilledRouteRecord>,
    /// Exact-sum `FlowNodeKind::Update` (`FlowNodePayload::Approval`) vertices emitted per
    /// `(HolderRef, token_addr, spender)` (`INV-DS-06`).
    pub approval_nodes: BTreeMap<(HolderRef, Address, Address), GraphIdx>,
    /// Checked post-swap balance-floor assertions ensuring terminal outputs land on `holder`.
    pub balance_checks: Vec<BalanceCheckSpec>,
}

/// Rewrites answered [`RouteQuery`] items in `answers` into verified `ConvexSwap` flow nodes,
/// exact-sum ERC-20 `Approval` nodes, causal dependency edges, and checked [`BalanceCheckSpec`]
/// floors inside `arena`.
///
/// Every query's input conservation and terminal minimum output floor are verified through
/// [`hpm_kernel::verify_flow_rewrite`], and post-rewrite acyclicity is verified via
/// [`FlowDagArena::topo_order_verified`].
///
/// # Errors
///
/// Returns [`FlowGraphError`] (fail-closed) if any query is unanswered, `Unroutable`, violates
/// conservation/floor bounds, overflows `u128`/`U256`, lacks a verified approval spender, fails
/// [`verify_flow_rewrite`], or introduces a cycle.
pub fn fill_routed_queries(
    arena: &mut FlowDagArena,
    queries: &[RouteQuery],
    answers: &RouteAnswers,
    config: &RouteFillConfig,
) -> Result<RouteFillReport, FlowGraphError> {
    if queries.is_empty() {
        return Ok(RouteFillReport::default());
    }

    // 1. Validate every `(query, answer)` up-front via `hpm_kernel::verify_flow_rewrite` and
    //    compute exact-sum approvals across all queries BEFORE mutating `arena`!
    let mut spenders_by_chain: BTreeMap<Chain, BTreeMap<&str, Address>> = BTreeMap::new();
    for ((chain, venue), &addr) in &config.venue_spenders {
        spenders_by_chain
            .entry(*chain)
            .or_default()
            .insert(venue.as_str(), addr);
    }
    let mut validated: Vec<ValidatedFill<'_>> = Vec::with_capacity(queries.len());
    let mut exact_approvals: BTreeMap<(HolderRef, Address, Address), u128> = BTreeMap::new();
    let mut terminal_min_out_by_holder_asset: BTreeMap<(HolderRef, AssetId), U256> =
        BTreeMap::new();

    for query in queries {
        let answer = answers.get(query.id).ok_or_else(|| {
            FlowGraphError::InvalidInput(format!(
                "missing RouteAnswer for RouteQueryId({})",
                query.id
            ))
        })?;
        let fill = validate_query_answer(query, answer, config, &spenders_by_chain)?;
        for &(token, spender, amt) in &fill.leg_approvals {
            let entry = exact_approvals
                .entry((query.holder, token, spender))
                .or_insert(0);
            let next = entry.checked_add(amt).ok_or_else(|| {
                FlowGraphError::InvalidInput(format!(
                    "exact-sum approval overflow for token {token:#x} spender {spender:#x}"
                ))
            })?;
            if next == u128::MAX {
                return Err(FlowGraphError::InvalidInput(format!(
                    "INV-DS-06 violation: uncapped u128::MAX approval for token {token:#x}"
                )));
            }
            *entry = next;
        }
        let out_entry = terminal_min_out_by_holder_asset
            .entry((query.holder, fill.asset_out))
            .or_insert(U256::ZERO);
        *out_entry = out_entry
            .checked_add(U256::from(fill.enforced_min_out))
            .ok_or_else(|| {
                FlowGraphError::InvalidInput("terminal min_out sum overflowed U256".to_owned())
            })?;
        validated.push(fill);
    }

    // 2. Materialize one exact-sum `Approval` vertex per `(holder, token, spender)`.
    let mut approval_nodes: BTreeMap<(HolderRef, Address, Address), GraphIdx> = BTreeMap::new();
    for ((holder, token, spender), exact_amt) in exact_approvals {
        let zero_reset = if config.zero_reset_tokens.contains(&(holder.chain, token))
            || (holder.chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS)
        {
            ApprovalZeroReset::Required
        } else {
            ApprovalZeroReset::NotRequired
        };
        let idx =
            push_approval_vertex(arena, holder, token, spender, exact_amt, zero_reset, config)?;
        approval_nodes.insert((holder, token, spender), idx);
    }

    // 3. Materialize `ConvexSwap` vertices and wire causal `Approval` & `TokenFlow` edges.
    let mut filled = Vec::with_capacity(validated.len());
    for fill in validated {
        let record = materialize_query_swaps(arena, &fill, &approval_nodes, config)?;
        filled.push(record);
    }

    // 4. Compute checked `BalanceCheckSpec` floors for every terminal `(holder, asset_out)`.
    let mut balance_checks = Vec::with_capacity(terminal_min_out_by_holder_asset.len());
    for ((holder, asset_out), added_min_out) in terminal_min_out_by_holder_asset {
        let pre_bal = config
            .observed_balances
            .get(&(holder, asset_out))
            .copied()
            .unwrap_or(U256::ZERO);
        let min_balance = pre_bal.checked_add(added_min_out).ok_or_else(|| {
            FlowGraphError::InvalidInput(format!(
                "checked BalanceCheckSpec overflow for {asset_out} on {}",
                holder.holder
            ))
        })?;
        balance_checks.push(BalanceCheckSpec {
            asset: asset_out,
            owner: holder.holder,
            min_balance,
        });
    }

    // 5. Verify post-rewrite DAG acyclicity via `hpm_kernel::verify_topo_order`.
    let _topo = arena.topo_order_verified()?;

    Ok(RouteFillReport {
        filled,
        approval_nodes,
        balance_checks,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalZeroReset {
    NotRequired,
    Required,
}

struct ValidatedFill<'a> {
    query: &'a RouteQuery,
    venue: &'a str,
    legs: &'a [SwapLegSpec],
    asset_out: AssetId,
    total_amount_in: u128,
    enforced_min_out: u128,
    leg_approvals: Vec<(Address, Address, u128)>,
    leg_spenders: Vec<Option<(Address, Address)>>,
}

struct CheckedLegs {
    root_leg_ins: Vec<u128>,
    terminal_leg_outs: Vec<u128>,
    leg_approvals: Vec<(Address, Address, u128)>,
    leg_spenders: Vec<Option<(Address, Address)>>,
}

const fn asset_ledger_key(asset: AssetId) -> Address {
    match asset.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(addr) => addr,
    }
}

fn validate_query_legs(
    query: &RouteQuery,
    venue: &str,
    legs: &[SwapLegSpec],
    asset_in: AssetId,
    asset_out: AssetId,
    spenders_by_chain: &BTreeMap<Chain, BTreeMap<&str, Address>>,
) -> Result<CheckedLegs, FlowGraphError> {
    let mut root_leg_ins: Vec<u128> = Vec::new();
    let mut terminal_leg_outs: Vec<u128> = Vec::new();
    let mut available_intermediate: BTreeMap<Address, U256> = BTreeMap::new();
    let mut leg_approvals: Vec<(Address, Address, u128)> = Vec::new();
    let mut leg_spenders: Vec<Option<(Address, Address)>> = Vec::with_capacity(legs.len());

    for (idx, leg) in legs.iter().enumerate() {
        if leg.token_in.chain != query.holder.chain || leg.token_out.chain != query.holder.chain {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} chain mismatch",
                query.id
            )));
        }
        if leg.token_in == leg.token_out {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} self-swap forbidden",
                query.id
            )));
        }
        let leg_in = u128::try_from(leg.amount_in).map_err(|_| {
            FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} amount_in overflows u128",
                query.id
            ))
        })?;
        let leg_min_out = u128::try_from(leg.min_out).map_err(|_| {
            FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} min_out overflows u128",
                query.id
            ))
        })?;
        if leg_in == 0 || leg_min_out == 0 {
            return Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) leg #{idx} must have non-zero amount_in and min_out",
                query.id
            )));
        }
        if leg.token_in == asset_in {
            root_leg_ins.push(leg_in);
        } else {
            let in_key = asset_ledger_key(leg.token_in);
            let observed = available_intermediate
                .get(&in_key)
                .copied()
                .unwrap_or(U256::ZERO);
            let Some(remaining) = observed.checked_sub(leg.amount_in) else {
                return Err(FlowGraphError::RewriteWitnessRejected {
                    asset: leg.token_in,
                    reason: format!(
                        "RouteQueryId({}) leg #{idx} consumes {} of intermediate token {}, exceeding available quantity {observed} produced by earlier legs",
                        query.id, leg.amount_in, leg.token_in
                    ),
                });
            };
            if let Some(slot) = available_intermediate.get_mut(&in_key) {
                *slot = remaining;
            }
        }

        if leg.token_out == asset_in {
            return Err(FlowGraphError::RewriteWitnessRejected {
                asset: leg.token_out,
                reason: format!(
                    "RouteQueryId({}) leg #{idx} cycles output back into root input asset {}",
                    query.id, asset_in
                ),
            });
        }
        if leg.token_out == asset_out {
            terminal_leg_outs.push(leg_min_out);
        } else {
            let out_key = asset_ledger_key(leg.token_out);
            let entry = available_intermediate.entry(out_key).or_insert(U256::ZERO);
            *entry = entry.checked_add(leg.min_out).ok_or_else(|| {
                FlowGraphError::InvalidInput(format!(
                    "RouteQueryId({}) leg #{idx} intermediate output sum overflowed U256",
                    query.id
                ))
            })?;
        }

        let spender_opt = resolve_leg_approval(query, venue, leg, spenders_by_chain)?;
        if let Some((token_addr, spender)) = spender_opt {
            leg_approvals.push((token_addr, spender, leg_in));
        }
        leg_spenders.push(spender_opt);
    }

    Ok(CheckedLegs {
        root_leg_ins,
        terminal_leg_outs,
        leg_approvals,
        leg_spenders,
    })
}

fn verify_fill_conservation_kernel(
    query_id: RouteQueryId,
    asset_in: AssetId,
    asset_out: AssetId,
    total_amount_in: u128,
    answer_min_out: u128,
    root_leg_ins: &[u128],
    terminal_leg_outs: &[u128],
) -> Result<u128, FlowGraphError> {
    let ext_in_total = [total_amount_in];
    verify_flow_rewrite(
        &ext_in_total,
        &[],
        root_leg_ins,
        &[],
        root_leg_ins,
        root_leg_ins,
    )
    .map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: asset_in,
        reason: format!(
            "RouteQueryId({query_id}) root input conservation failed hpm_kernel::verify_flow_rewrite: {err}"
        ),
    })?;

    let mut sum_terminal_min_out: u128 = 0;
    for &out_v in terminal_leg_outs {
        sum_terminal_min_out = sum_terminal_min_out.checked_add(out_v).ok_or_else(|| {
            FlowGraphError::RewriteWitnessRejected {
                asset: asset_out,
                reason: "terminal min_out sum overflow".to_owned(),
            }
        })?;
    }
    if sum_terminal_min_out < answer_min_out {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_out,
            reason: format!(
                "RouteQueryId({query_id}) sum of terminal leg min_out ({sum_terminal_min_out}) < route min_out ({answer_min_out})"
            ),
        });
    }
    let enforced_out_total = [sum_terminal_min_out];
    let min_required_slice = [answer_min_out];
    verify_flow_rewrite(
        &[],
        &enforced_out_total,
        &[],
        terminal_leg_outs,
        &enforced_out_total,
        &min_required_slice,
    )
    .map_err(|err| FlowGraphError::RewriteWitnessRejected {
        asset: asset_out,
        reason: format!(
            "RouteQueryId({query_id}) output floor failed hpm_kernel::verify_flow_rewrite: {err}"
        ),
    })?;
    Ok(sum_terminal_min_out)
}

fn validate_query_answer<'a>(
    query: &'a RouteQuery,
    answer: &'a RouteAnswer,
    config: &RouteFillConfig,
    spenders_by_chain: &BTreeMap<Chain, BTreeMap<&str, Address>>,
) -> Result<ValidatedFill<'a>, FlowGraphError> {
    let RouteAnswer::Routed {
        venue,
        legs,
        amount_in,
        min_out,
    } = answer
    else {
        let reason = match answer {
            RouteAnswer::Unroutable { reason } => reason.as_str(),
            RouteAnswer::Routed { .. } => "",
        };
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) is unroutable: {reason}",
            query.id
        )));
    };

    validate_route_pricing(query.id, legs.len(), config.route_pricing.get(&query.id))?;

    if legs.is_empty() {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) answered with zero swap legs",
            query.id
        )));
    }
    if amount_in.is_zero() || min_out.is_zero() {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) must have strictly positive amount_in and min_out",
            query.id
        )));
    }

    let (asset_in, asset_out, required_exact_in, required_min_out) = match query.kind {
        RouteQueryKind::SpendBucket {
            asset_in,
            amount_in: q_in,
            asset_out,
            ..
        } => (asset_in, asset_out, Some(q_in), U256::from(1u64)),
        RouteQueryKind::CoverDeficit {
            asset_in,
            asset_out,
            amount_out: q_out,
        } => (asset_in, asset_out, None, q_out),
    };

    if let Some(expected_in) = required_exact_in
        && *amount_in != expected_in
    {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_in,
            reason: format!(
                "RouteQueryId({}) SpendBucket amount_in ({amount_in}) != query amount_in ({expected_in})",
                query.id
            ),
        });
    }
    if *min_out < required_min_out {
        return Err(FlowGraphError::RewriteWitnessRejected {
            asset: asset_out,
            reason: format!(
                "RouteQueryId({}) routed min_out ({min_out}) falls below required deficit ({required_min_out})",
                query.id
            ),
        });
    }

    let total_amount_in = u128::try_from(*amount_in).map_err(|_| {
        FlowGraphError::InvalidInput(format!(
            "RouteQueryId({}) amount_in overflows u128",
            query.id
        ))
    })?;
    let answer_min_out = u128::try_from(*min_out).map_err(|_| {
        FlowGraphError::InvalidInput(format!("RouteQueryId({}) min_out overflows u128", query.id))
    })?;

    let checked = validate_query_legs(query, venue, legs, asset_in, asset_out, spenders_by_chain)?;
    let enforced_min_out = verify_fill_conservation_kernel(
        query.id,
        asset_in,
        asset_out,
        total_amount_in,
        answer_min_out,
        &checked.root_leg_ins,
        &checked.terminal_leg_outs,
    )?;

    Ok(ValidatedFill {
        query,
        venue: venue.as_str(),
        legs,
        asset_out,
        total_amount_in,
        enforced_min_out,
        leg_approvals: checked.leg_approvals,
        leg_spenders: checked.leg_spenders,
    })
}

fn validate_route_pricing(
    query_id: RouteQueryId,
    leg_count: usize,
    pricing: Option<&RouteFillPricing>,
) -> Result<(), FlowGraphError> {
    if pricing.is_some_and(|pricing| {
        pricing.leg_gas_units.len() != leg_count
            || pricing
                .leg_gas_units
                .iter()
                .copied()
                .fold(0_u64, u64::saturating_add)
                > pricing.total_gas_units
    }) {
        return Err(FlowGraphError::InvalidInput(format!(
            "RouteQueryId({query_id}) pricing does not match its swap legs"
        )));
    }

    Ok(())
}

fn resolve_leg_approval(
    query: &RouteQuery,
    venue: &str,
    leg: &SwapLegSpec,
    spenders_by_chain: &BTreeMap<Chain, BTreeMap<&str, Address>>,
) -> Result<Option<(Address, Address)>, FlowGraphError> {
    let AssetKind::Erc20(token_addr) = leg.token_in.kind else {
        return Ok(None);
    };
    match &leg.kind {
        LegKind::WrapNative => Ok(None),
        LegKind::Pool { pools, .. } => {
            if let Some(&spender) = spenders_by_chain
                .get(&query.holder.chain)
                .and_then(|by_venue| by_venue.get(venue))
            {
                if spender.is_zero() {
                    return Err(FlowGraphError::InvalidInput(format!(
                        "venue `{venue}` mapped to address(0) spender"
                    )));
                }
                return Ok(Some((token_addr, spender)));
            }
            if let Some(&pool_addr) = pools.first()
                && !pool_addr.is_zero()
            {
                return Ok(Some((token_addr, pool_addr)));
            }
            Err(FlowGraphError::InvalidInput(format!(
                "RouteQueryId({}) venue `{venue}` has no verified approval spender or pool address",
                query.id
            )))
        }
    }
}

fn push_approval_vertex(
    arena: &mut FlowDagArena,
    holder: HolderRef,
    token: Address,
    spender: Address,
    amount: u128,
    zero_reset: ApprovalZeroReset,
    config: &RouteFillConfig,
) -> Result<GraphIdx, FlowGraphError> {
    let token_asset = AssetId::erc20(holder.chain, token);
    let vertex = FlowVertex {
        idx: GraphIdx(0),
        label: format!("approve:{token:#x}->{spender:#x}:{amount}"),
        kind: FlowNodeKind::Update,
        chain: holder.chain,
        position_id: None,
        pool_id: None,
        target: config.target,
        sender: holder.holder,
        executor: config.executor,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: SmallVec::new(),
        stage: Stage::Transaction,
        availability: Availability::Const,
        state: NodeStateDto::Ready,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: token_asset,
            amount_raw: amount.to_string(),
            display: format!("approve {amount}"),
        }],
        token_out: SmallVec::new(),
        min_amount_out: None,
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload: FlowNodePayload::Approval {
            token,
            spender,
            amount,
            requires_zero_reset: zero_reset == ApprovalZeroReset::Required,
        },
        source_span: None,
    };
    arena.push_vertex(vertex)
}

fn build_swap_leg_vertex(
    fill: &ValidatedFill<'_>,
    idx: usize,
    leg: &SwapLegSpec,
    leg_in: u128,
    leg_min_out: u128,
    config: &RouteFillConfig,
) -> FlowVertex {
    FlowVertex {
        idx: GraphIdx(0),
        label: format!("route_fill:q{}:leg{}:{}", fill.query.id.0, idx, fill.venue),
        kind: FlowNodeKind::ConvexSwap,
        chain: fill.query.holder.chain,
        position_id: None,
        pool_id: None,
        target: config.target,
        sender: fill.query.holder.holder,
        executor: config.executor,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: SmallVec::new(),
        stage: Stage::Transaction,
        availability: Availability::Const,
        state: NodeStateDto::Ready,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        token_in: smallvec![TokenAmountDto {
            asset: leg.token_in,
            amount_raw: leg_in.to_string(),
            display: format!("in {leg_in}"),
        }],
        token_out: SmallVec::new(),
        min_amount_out: Some(TokenAmountDto {
            asset: leg.token_out,
            amount_raw: format!("{leg_min_out}"),
            display: format!("min_out {leg_min_out}"),
        }),
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload: FlowNodePayload::SwapLeg {
            asset_in: leg.token_in,
            asset_out: leg.token_out,
            amount_in: leg_in,
            expected_out: leg_min_out,
            min_amount_out: leg_min_out,
            exact_min_amount_out: Some(U256::from(leg_min_out)),
            max_slippage_bps: config.default_max_slippage_bps,
            isolated_gas_units: config
                .route_pricing
                .get(&fill.query.id)
                .and_then(|pricing| pricing.leg_gas_units.get(idx))
                .copied()
                .unwrap_or(DEFAULT_SWAP_LEG_GAS_UNITS),
        },
        source_span: None,
    }
}

fn materialize_query_swaps(
    arena: &mut FlowDagArena,
    fill: &ValidatedFill<'_>,
    approval_nodes: &BTreeMap<(HolderRef, Address, Address), GraphIdx>,
    config: &RouteFillConfig,
) -> Result<FilledRouteRecord, FlowGraphError> {
    let mut swap_nodes = Vec::with_capacity(fill.legs.len());
    let mut producers_by_asset: BTreeMap<AssetId, Vec<GraphIdx>> = BTreeMap::new();
    let consumer_opt = config.demand_consumer_nodes.get(&fill.query.id).copied();

    for (idx, leg) in fill.legs.iter().enumerate() {
        let leg_in = u128::try_from(leg.amount_in)
            .map_err(|_| FlowGraphError::InvalidInput("leg amount_in overflows u128".to_owned()))?;
        let leg_min_out = u128::try_from(leg.min_out)
            .map_err(|_| FlowGraphError::InvalidInput("leg min_out overflows u128".to_owned()))?;

        let swap_idx = arena.push_vertex(build_swap_leg_vertex(
            fill,
            idx,
            leg,
            leg_in,
            leg_min_out,
            config,
        ))?;

        if let Some(Some((token_addr, spender))) = fill.leg_spenders.get(idx)
            && let Some(&appr_idx) = approval_nodes.get(&(fill.query.holder, *token_addr, *spender))
        {
            arena.push_edge(FlowGraphEdge {
                from: appr_idx,
                to: swap_idx,
                kind: DependencyKind::ResourceOrder,
                asset: Some(leg.token_in),
                amount_raw: Some(leg_in),
                base_value_raw: None,
            })?;
        }

        if let Some(upstream_nodes) = producers_by_asset.get(&leg.token_in) {
            for &up_idx in upstream_nodes {
                arena.push_edge(FlowGraphEdge {
                    from: up_idx,
                    to: swap_idx,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(leg.token_in),
                    amount_raw: Some(leg_in),
                    base_value_raw: None,
                })?;
            }
        }

        if leg.token_out == fill.asset_out {
            if let Some(consumer_idx) = consumer_opt {
                arena.push_edge(FlowGraphEdge {
                    from: swap_idx,
                    to: consumer_idx,
                    kind: DependencyKind::TokenFlow,
                    asset: Some(leg.token_out),
                    amount_raw: Some(leg_min_out),
                    base_value_raw: None,
                })?;
            }
        } else {
            producers_by_asset
                .entry(leg.token_out)
                .or_default()
                .push(swap_idx);
        }

        swap_nodes.push(swap_idx);
    }

    Ok(FilledRouteRecord {
        query_id: fill.query.id,
        holder: fill.query.holder,
        swap_nodes,
        total_amount_in: fill.total_amount_in,
        enforced_min_out: fill.enforced_min_out,
        total_gas_units: config
            .route_pricing
            .get(&fill.query.id)
            .map(|price| price.total_gas_units),
        total_fee_in_output_units: config
            .route_pricing
            .get(&fill.query.id)
            .map(|price| price.total_fee_in_output_units),
        total_fee_in_base_units: config
            .route_pricing
            .get(&fill.query.id)
            .map(|price| price.total_fee_in_base_units),
    })
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, address};
    use hpm_domain::Chain;
    use hpm_execution_ir::model::{BucketId, IntentIndex, PoolKindSlug};

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    const EXECUTOR: Address = address!("cA11bde05977b3631167028862bE2a173976CA11");
    const ROUTER_V3: Address = address!("2626664c2603336E57B271c5C0b26F421741e481");
    const POOL_A: Address = address!("2222222222222222222222222222222222222222");
    const POOL_B: Address = address!("3333333333333333333333333333333333333333");
    const WETH: Address = address!("4200000000000000000000000000000000000006");
    const USDC: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    const WSTETH: Address = address!("c1CBa3fCea344f92D9239c08C0568f6F2F0ee452");

    fn v3_slug() -> Result<PoolKindSlug, FlowGraphError> {
        PoolKindSlug::new("uni_v3")
            .map_err(|e| FlowGraphError::InvalidInput(format!("pool kind slug: {e}")))
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end multi-hop + split route_fill test verifying approvals, balance checks, and kernel conservation"
    )]
    fn route_fill_materializes_multihop_and_split_swaps_exact_approvals_and_balance_floors()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let wsteth = AssetId::erc20(chain, WSTETH);

        let queries = [
            RouteQuery {
                id: RouteQueryId(0),
                holder,
                kind: RouteQueryKind::SpendBucket {
                    bucket: BucketId(B256::repeat_byte(0x01)),
                    asset_in: weth,
                    amount_in: U256::from(1_000u64),
                    asset_out: wsteth,
                },
                demand: IntentIndex(0),
            },
            RouteQuery {
                id: RouteQueryId(1),
                holder,
                kind: RouteQueryKind::CoverDeficit {
                    asset_in: weth,
                    asset_out: usdc,
                    amount_out: U256::from(1_500u64),
                },
                demand: IntentIndex(1),
            },
        ];

        let mut answers = RouteAnswers::default();
        // Query 0: multi-hop WETH -> USDC -> wstETH via uniswap_v3
        answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_900u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(2_900u64),
                        min_out: U256::from(880u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(880u64),
            },
        );
        // Query 1: 2-leg split WETH -> USDC via uniswap_v3 (exact sum of WETH approvals across Q0+Q1 = 1500!)
        answers.answers.insert(
            RouteQueryId(1),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(300u64),
                        min_out: U256::from(900u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(200u64),
                        min_out: U256::from(600u64),
                    },
                ],
                amount_in: U256::from(500u64),
                min_out: U256::from(1_500u64),
            },
        );

        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);
        cfg.route_pricing.insert(
            RouteQueryId(0),
            RouteFillPricing {
                leg_gas_units: vec![88_000, 107_000],
                total_gas_units: 249_000,
                total_fee_in_output_units: U256::from(17),
                total_fee_in_base_units: U256::from(42),
            },
        );
        cfg.observed_balances
            .insert((holder, usdc), U256::from(500u64));

        let mut arena = FlowDagArena::new();
        let report = fill_routed_queries(&mut arena, &queries, &answers, &cfg)?;

        assert_eq!(report.filled.len(), 2);
        // Coalesced exact-sum approvals: (WETH, ROUTER_V3) = 1000 + 300 + 200 = 1500; (USDC, ROUTER_V3) = 2900
        let weth_appr_idx = report
            .approval_nodes
            .get(&(holder, WETH, ROUTER_V3))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing WETH approval".to_owned()))?;
        let Some(weth_appr_v) = arena.get(weth_appr_idx) else {
            return Err(FlowGraphError::InvalidNode(
                weth_appr_idx,
                arena.node_count(),
            ));
        };
        assert_eq!(
            weth_appr_v.payload,
            FlowNodePayload::Approval {
                token: WETH,
                spender: ROUTER_V3,
                amount: 1_500,
                requires_zero_reset: false,
            }
        );

        // SwapLegSpec carries only `min_out` (no distinct expected output): `token_out` MUST stay
        // empty and `min_amount_out` MUST carry the floor without duplicating into `token_out`.
        let first_swap_idx = report
            .filled
            .first()
            .and_then(|r| r.swap_nodes.first())
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing first swap node".to_owned()))?;
        let Some(first_swap_v) = arena.get(first_swap_idx) else {
            return Err(FlowGraphError::InvalidNode(
                first_swap_idx,
                arena.node_count(),
            ));
        };
        assert!(
            matches!(
                first_swap_v.payload,
                FlowNodePayload::SwapLeg {
                    isolated_gas_units: 88_000,
                    ..
                }
            ),
            "the first hop keeps its routed gas"
        );
        let first_fill = report
            .filled
            .first()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing priced fill".to_owned()))?;
        assert_eq!(
            first_fill.total_gas_units,
            Some(249_000),
            "total execution gas"
        );
        assert_eq!(
            first_fill.total_fee_in_output_units,
            Some(U256::from(17)),
            "total priced fee"
        );
        assert!(first_swap_v.token_out.is_empty());
        assert_eq!(
            first_fill.total_fee_in_base_units,
            Some(U256::from(42)),
            "base valuation fee"
        );
        assert_eq!(
            first_swap_v.min_amount_out,
            Some(TokenAmountDto {
                asset: usdc,
                amount_raw: "2900".to_owned(),
                display: "min_out 2900".to_owned(),
            })
        );

        // Balance checks: USDC = 500 pre + 1500 min_out = 2000; wstETH = 0 pre + 880 = 880
        assert!(report.balance_checks.contains(&BalanceCheckSpec {
            asset: usdc,
            owner: HOLDER,
            min_balance: U256::from(2_000u64),
        }));
        assert!(report.balance_checks.contains(&BalanceCheckSpec {
            asset: wsteth,
            owner: HOLDER,
            min_balance: U256::from(880u64),
        }));

        // Acyclic topological ordering must succeed!
        let topo = arena.topo_order_verified()?;
        assert_eq!(topo.len(), arena.node_count());
        Ok(())
    }

    #[test]
    fn route_fill_fails_closed_on_unroutable_or_insufficient_deficit_cover()
    -> Result<(), FlowGraphError> {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::CoverDeficit {
                asset_in: weth,
                asset_out: usdc,
                amount_out: U256::from(2_000u64),
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // 1. Unroutable answer -> fail closed without mutating arena
        let mut unroutable = RouteAnswers::default();
        unroutable.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Unroutable {
                reason: "insufficient depth".to_owned(),
            },
        );
        let mut arena = FlowDagArena::new();
        let err =
            fill_routed_queries(&mut arena, std::slice::from_ref(&query), &unroutable, &cfg).err();
        assert!(matches!(err, Some(FlowGraphError::InvalidInput(_))));
        assert_eq!(arena.node_count(), 0);

        // 2. Routed min_out (1500) < CoverDeficit required (2000) -> rejected via RewriteWitnessRejected
        let mut under_covered = RouteAnswers::default();
        under_covered.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: weth,
                    token_out: usdc,
                    amount_in: U256::from(500u64),
                    min_out: U256::from(1_500u64),
                }],
                amount_in: U256::from(500u64),
                min_out: U256::from(1_500u64),
            },
        );
        let err2 = fill_routed_queries(&mut arena, &[query], &under_covered, &cfg).err();
        assert!(matches!(
            err2,
            Some(FlowGraphError::RewriteWitnessRejected { .. })
        ));
        assert_eq!(arena.node_count(), 0);
        Ok(())
    }

    #[test]
    fn route_fill_flags_mainnet_usdt_zero_reset_and_rejects_broken_root_conservation()
    -> Result<(), FlowGraphError> {
        let chain = Chain::EthereumMainnet;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let usdt = AssetId::erc20(chain, MAINNET_USDT_ADDRESS);
        let target_usdc = AssetId::erc20(chain, USDC);
        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x09)),
                asset_in: usdt,
                amount_in: U256::from(1_000u64),
                asset_out: target_usdc,
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::Multicall3, EXECUTOR);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // Broken root-leg conservation: leg spends 900 != answer 1000 -> kernel verify_flow_rewrite rejects!
        let mut bad_answers = RouteAnswers::default();
        bad_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: usdt,
                    token_out: target_usdc,
                    amount_in: U256::from(900u64),
                    min_out: U256::from(895u64),
                }],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(895u64),
            },
        );
        let mut arena = FlowDagArena::new();
        let err =
            fill_routed_queries(&mut arena, std::slice::from_ref(&query), &bad_answers, &cfg).err();
        assert!(matches!(
            err,
            Some(FlowGraphError::RewriteWitnessRejected { .. })
        ));

        // Valid Mainnet USDT fill -> approval node MUST carry `requires_zero_reset = true`
        let mut good_answers = RouteAnswers::default();
        good_answers.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![SwapLegSpec {
                    kind: LegKind::Pool {
                        pool_kind: v3_slug()?,
                        pools: vec![POOL_A],
                    },
                    token_in: usdt,
                    token_out: target_usdc,
                    amount_in: U256::from(1_000u64),
                    min_out: U256::from(995u64),
                }],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(995u64),
            },
        );
        let report = fill_routed_queries(&mut arena, &[query], &good_answers, &cfg)?;
        let appr_idx = report
            .approval_nodes
            .get(&(holder, MAINNET_USDT_ADDRESS, ROUTER_V3))
            .copied()
            .ok_or_else(|| FlowGraphError::InvalidInput("missing USDT approval".to_owned()))?;
        assert_eq!(
            arena.get(appr_idx).map(|v| &v.payload),
            Some(&FlowNodePayload::Approval {
                token: MAINNET_USDT_ADDRESS,
                spender: ROUTER_V3,
                amount: 1_000,
                requires_zero_reset: true,
            })
        );
        Ok(())
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "P1 regression testing intermediate double-spend rejection and conserved split acceptance"
    )]
    fn route_fill_rejects_intermediate_token_double_spend_fail_closed() -> Result<(), FlowGraphError>
    {
        let chain = Chain::Base;
        let holder = HolderRef {
            chain,
            holder: HOLDER,
        };
        let weth = AssetId::erc20(chain, WETH);
        let usdc = AssetId::erc20(chain, USDC);
        let wsteth = AssetId::erc20(chain, WSTETH);

        let query = RouteQuery {
            id: RouteQueryId(0),
            holder,
            kind: RouteQueryKind::SpendBucket {
                bucket: BucketId(B256::repeat_byte(0x07)),
                asset_in: weth,
                amount_in: U256::from(1_000u64),
                asset_out: wsteth,
            },
            demand: IntentIndex(0),
        };
        let mut cfg = RouteFillConfig::new(ExecutionTarget::RawCalldata, HOLDER);
        cfg.venue_spenders
            .insert((chain, "uniswap_v3".to_owned()), ROUTER_V3);

        // Leg 0 produces min_out = 2_000 USDC, but Legs 1 and 2 attempt to spend 1_200 + 1_200 = 2_400 USDC!
        let mut double_spend = RouteAnswers::default();
        double_spend.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_000u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(700u64),
            },
        );
        let mut arena = FlowDagArena::new();
        let err = fill_routed_queries(
            &mut arena,
            std::slice::from_ref(&query),
            &double_spend,
            &cfg,
        )
        .err();
        assert!(
            matches!(
                err,
                Some(FlowGraphError::RewriteWitnessRejected { asset, .. }) if asset == usdc
            ),
            "intermediate token double-spend must be rejected fail-closed, got {err:?}"
        );
        assert_eq!(arena.node_count(), 0);

        // Conserved split consuming 1_200 + 800 == 2_000 USDC succeeds cleanly!
        let mut conserved = RouteAnswers::default();
        conserved.answers.insert(
            RouteQueryId(0),
            RouteAnswer::Routed {
                venue: "uniswap_v3".to_owned(),
                legs: vec![
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: weth,
                        token_out: usdc,
                        amount_in: U256::from(1_000u64),
                        min_out: U256::from(2_000u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_B],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(1_200u64),
                        min_out: U256::from(350u64),
                    },
                    SwapLegSpec {
                        kind: LegKind::Pool {
                            pool_kind: v3_slug()?,
                            pools: vec![POOL_A],
                        },
                        token_in: usdc,
                        token_out: wsteth,
                        amount_in: U256::from(800u64),
                        min_out: U256::from(230u64),
                    },
                ],
                amount_in: U256::from(1_000u64),
                min_out: U256::from(580u64),
            },
        );
        let report = fill_routed_queries(&mut arena, &[query], &conserved, &cfg)?;
        assert_eq!(report.filled.len(), 1);
        assert_eq!(report.filled.first().map(|r| r.enforced_min_out), Some(580));
        Ok(())
    }
}

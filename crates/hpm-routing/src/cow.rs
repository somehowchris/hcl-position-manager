//! Stage 0 — Internal Portfolio `CoW` Netting (`SPEC-06 §5.1`, `FC-06`).
//!
//! Nets opposing multi-position demands within the same authenticated custody domain and
//! reward-checkpoint policy at zero AMM fee BEFORE calling external CFMM solvers, verifying
//! exact integer conservation via [`hpm_kernel::verify_netting_rewrite`] and deterministically
//! allocating realized `U256` proceeds back to individual positions.

use alloy_primitives::{U256, U512};
use hpm_domain::{AssetId, AssetKind};
use hpm_kernel::{
    CheckpointAttestation, NettingResult, RewriteProofInput, net_opposing_flows,
    verify_netting_rewrite,
};
use hpm_pool_state::{PoolId, PoolKindTag, PoolSnapshot, TokenId};
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::{pow10_u256, u256_mul_div_floor};
use crate::types::{
    CowNettingRecord, NettingMode, PositionAllocation, SwapDemandKind, TokenDemand,
};

/// Aggregated residual external trade sent to Stages 1–4 after Stage-0 `CoW` netting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetExternalTrade {
    /// Dense input token handle in the pinned snapshot.
    pub token_in_id: TokenId,
    /// Dense output token handle in the pinned snapshot.
    pub token_out_id: TokenId,
    /// Typed input asset.
    pub token_in: AssetId,
    /// Typed output asset.
    pub token_out: AssetId,
    /// Total residual external input quantity in native token units (the spend ceiling of an
    /// exact-output trade).
    pub amount_in: U256,
    /// Contributing demand indices and their exact external input shares.
    pub contributors: SmallVec<[(usize, U256); 8]>,
    /// Exact input (merged spend buckets of one pair) or exact output (one demand, never merged).
    pub kind: SwapDemandKind,
}

/// Complete Stage-0 output: verified `CoW` matches + aggregated net external trades.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CowNettingOutcome {
    /// Verified zero-fee internal `CoW` netting records.
    pub records: Vec<CowNettingRecord>,
    /// Per-demand input amount already netted internally.
    pub cow_netted_in: Vec<U256>,
    /// Per-demand output amount already received internally from `CoW` counterparties.
    pub cow_received_out: Vec<U256>,
    /// Aggregated residual external trades (`sum` of net external flow vector `Psi`).
    pub external_trades: Vec<NetExternalTrade>,
}

/// Residual trades of a flow-only request, as [`crate::ConvexRouter::route_v2`] routes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowOnlyResiduals {
    /// Residual trades in `(token_in_id, token_out_id)` order: the spend buckets of one pair are
    /// merged into one trade, each exact-output demand is a trade of its own.
    pub trades: Vec<NetExternalTrade>,
    /// Demands whose input or output token the snapshot lacks, in demand order.
    pub absent: SmallVec<[usize; 4]>,
}

/// Result of direct single-token opposing supply/demand netting verified by `hpm-kernel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedTokenNetting {
    /// Kernel conservation summary (`netted == min(supply, demand)`).
    pub summary: NettingResult,
    /// Residual supply remaining after netting (`sum(pre_supply) - netted`).
    pub remaining_supply: u128,
    /// Residual demand remaining after netting (`sum(pre_demand) - netted`).
    pub remaining_demand: u128,
}

/// Directly nets opposing same-token supply and demand slices inside one custody domain,
/// validating the rewrite witness with [`hpm_kernel::verify_netting_rewrite`].
///
/// # Errors
///
/// Returns [`RoutingError::NettingViolation`] if `custody_domain` is zero, `checkpoint` is
/// unpreserved, sums overflow `u128`, or the rewrite witness fails `hpm-kernel` conservation.
pub fn net_same_token_flows(
    pre_supply: &[u128],
    pre_demand: &[u128],
    custody_domain: [u8; 32],
    checkpoint: CheckpointAttestation,
) -> Result<VerifiedTokenNetting, RoutingError> {
    let mut total_supply = 0u128;
    for &s in pre_supply {
        total_supply = total_supply
            .checked_add(s)
            .ok_or(RoutingError::MathOverflow)?;
    }
    let mut total_demand = 0u128;
    for &d in pre_demand {
        total_demand = total_demand
            .checked_add(d)
            .ok_or(RoutingError::MathOverflow)?;
    }

    let summary = net_opposing_flows(total_supply, total_demand);
    if summary.netted == 0 {
        return Ok(VerifiedTokenNetting {
            summary,
            remaining_supply: total_supply,
            remaining_demand: total_demand,
        });
    }

    let post_out_buf = [summary.remaining_supply];
    let post_in_buf = [summary.remaining_demand];
    let post_out: &[u128] = if summary.remaining_supply > 0 {
        &post_out_buf
    } else {
        &[]
    };
    let post_in: &[u128] = if summary.remaining_demand > 0 {
        &post_in_buf
    } else {
        &[]
    };
    let child_outputs = [summary.netted];
    let child_mins = [summary.netted];

    let proof = RewriteProofInput {
        netted_amount: summary.netted,
        pre_supply,
        pre_demand,
        post_external_out: post_out,
        post_external_in: post_in,
        child_outputs: &child_outputs,
        child_mins: &child_mins,
        entitlement_commitment: custody_domain,
        checkpoint,
    };
    verify_netting_rewrite(&proof)
        .map_err(|_| RoutingError::NettingViolation("FC-06 same-token netting proof rejected"))?;

    Ok(VerifiedTokenNetting {
        summary,
        remaining_supply: summary.remaining_supply,
        remaining_demand: summary.remaining_demand,
    })
}

/// Resolves an [`AssetId`] to its dense [`TokenId`] in `snapshot`.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if the asset is not present in `snapshot`.
pub fn resolve_asset_token_id(
    snapshot: &PoolSnapshot,
    asset: AssetId,
) -> Result<TokenId, RoutingError> {
    let addr = match asset.kind {
        AssetKind::Native => alloy_primitives::Address::ZERO,
        AssetKind::Erc20(a) => a,
    };
    snapshot.token_id(addr).ok_or(RoutingError::InvalidRequest(
        "token not present in snapshot",
    ))
}

/// Runs Stage-0 internal `CoW` netting across `demands` and aggregates residual external trades.
///
/// Under [`NettingMode::FlowOnly`] the opposite-pair matching is skipped (the flow pass already
/// netted): every demand's full input becomes residual, and same-pair demands are still merged
/// into one trade whose proceeds [`allocate_proceeds_to_demands`] splits pro rata. A demand whose
/// token the snapshot lacks fails the request here, as schema 1.x always has; `route_v2` reports
/// it per demand instead ([`flow_only_residuals`]).
///
/// Enforces:
/// - Distinct token units: never nets across mismatched token pairs.
/// - `FC-06` custody & checkpoint isolation: pairs with zero `custody_domain`, differing
///   `custody_domain`, or `CheckpointAttestation::Unpreserved` are NEVER netted internally.
/// - Per-position fairness: every `CoW` match must satisfy BOTH demands' `min_amount_out` ratio
///   and pass [`hpm_kernel::verify_netting_rewrite`] on both sides of the match.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] on malformed demands, or
/// [`RoutingError::NettingViolation`] if an internal rewrite fails `hpm-kernel` verification.
pub fn run_cow_netting(
    snapshot: &PoolSnapshot,
    demands: &[TokenDemand],
    netting: NettingMode,
) -> Result<CowNettingOutcome, RoutingError> {
    if demands.is_empty() {
        return Err(RoutingError::InvalidRequest("demands list is empty"));
    }

    let n = demands.len();
    let mut token_pairs: Vec<Option<(TokenId, TokenId)>> = Vec::with_capacity(n);
    let mut remaining_in: Vec<U256> = Vec::with_capacity(n);
    let mut cow_netted_in: Vec<U256> = vec![U256::ZERO; n];
    let mut cow_received_out: Vec<U256> = vec![U256::ZERO; n];

    for demand in demands {
        validate_demand(demand)?;
        let tid_in = resolve_asset_token_id(snapshot, demand.token_in)?;
        let tid_out = resolve_asset_token_id(snapshot, demand.token_out)?;
        token_pairs.push(Some((tid_in, tid_out)));
        remaining_in.push(demand.amount_in);
    }

    let mut records: Vec<CowNettingRecord> = Vec::new();
    match netting {
        NettingMode::FlowOnly => {}
        NettingMode::RouterCow => match_opposing_demands(
            snapshot,
            demands,
            &token_pairs,
            &mut remaining_in,
            &mut cow_netted_in,
            &mut cow_received_out,
            &mut records,
        )?,
    }

    let external_trades = aggregate_residual_trades(demands, &token_pairs, &remaining_in)?;

    Ok(CowNettingOutcome {
        records,
        cow_netted_in,
        cow_received_out,
        external_trades,
    })
}

/// Residual trades of a flow-only request (design §5.5): no Stage-0 matching, spend buckets of
/// one pair merged, and demands whose tokens the snapshot lacks reported instead of failing.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] on a malformed demand (empty list, identical tokens,
/// zero input or zero exact output) or when merged spend buckets of one pair overflow `U256`.
pub fn flow_only_residuals(
    snapshot: &PoolSnapshot,
    demands: &[TokenDemand],
) -> Result<FlowOnlyResiduals, RoutingError> {
    if demands.is_empty() {
        return Err(RoutingError::InvalidRequest("demands list is empty"));
    }
    let mut token_pairs: Vec<Option<(TokenId, TokenId)>> = Vec::with_capacity(demands.len());
    let mut absent = SmallVec::new();
    for (idx, demand) in demands.iter().enumerate() {
        validate_demand(demand)?;
        let pair = resolve_asset_token_id(snapshot, demand.token_in)
            .and_then(|tid_in| Ok((tid_in, resolve_asset_token_id(snapshot, demand.token_out)?)))
            .ok();
        if pair.is_none() {
            absent.push(idx);
        }
        token_pairs.push(pair);
    }
    let remaining_in: Vec<U256> = demands.iter().map(|demand| demand.amount_in).collect();
    // Merging is the only arithmetic here: an overflow is a fault of the request, not of a trade.
    let trades = aggregate_residual_trades(demands, &token_pairs, &remaining_in).map_err(|_| {
        RoutingError::InvalidRequest("merged spend buckets of one pair overflow U256")
    })?;
    Ok(FlowOnlyResiduals { trades, absent })
}

fn validate_demand(demand: &TokenDemand) -> Result<(), RoutingError> {
    if demand.token_in == demand.token_out {
        return Err(RoutingError::InvalidRequest(
            "demand token_in must differ from token_out",
        ));
    }
    if demand.amount_in.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "demand amount_in must be non-zero",
        ));
    }
    match demand.kind {
        SwapDemandKind::CoverDeficit { amount_out } if amount_out.is_zero() => Err(
            RoutingError::InvalidRequest("exact-output demand amount_out must be non-zero"),
        ),
        SwapDemandKind::SpendBucket | SwapDemandKind::CoverDeficit { .. } => Ok(()),
    }
}

fn match_opposing_demands(
    snapshot: &PoolSnapshot,
    demands: &[TokenDemand],
    token_pairs: &[Option<(TokenId, TokenId)>],
    remaining_in: &mut [U256],
    cow_netted_in: &mut [U256],
    cow_received_out: &mut [U256],
    records: &mut Vec<CowNettingRecord>,
) -> Result<(), RoutingError> {
    let n = demands.len();
    for i in 0..n {
        let Some(dem_i) = demands.get(i) else {
            continue;
        };
        let Some(&Some((tok_a, tok_b))) = token_pairs.get(i) else {
            continue;
        };
        if dem_i.custody_domain == [0u8; 32]
            || !checkpoint_is_nettable(dem_i.checkpoint)
            || dem_i.kind != SwapDemandKind::SpendBucket
        {
            continue;
        }
        if remaining_in.get(i).copied().unwrap_or(U256::ZERO).is_zero() {
            continue;
        }

        for j in i.saturating_add(1)..n {
            let rem_a = remaining_in.get(i).copied().unwrap_or(U256::ZERO);
            if rem_a.is_zero() {
                break;
            }
            let Some(dem_j) = demands.get(j) else {
                continue;
            };
            let Some(&Some((j_in, j_out))) = token_pairs.get(j) else {
                continue;
            };
            if j_in != tok_b
                || j_out != tok_a
                || dem_j.custody_domain != dem_i.custody_domain
                || !checkpoint_is_nettable(dem_j.checkpoint)
                || dem_j.kind != SwapDemandKind::SpendBucket
            {
                continue;
            }
            let rem_b = remaining_in.get(j).copied().unwrap_or(U256::ZERO);
            if rem_b.is_zero() {
                continue;
            }
            let Some((net_a, net_b)) =
                compute_verified_cow_match(snapshot, tok_a, tok_b, dem_i, dem_j, rem_a, rem_b)
            else {
                continue;
            };
            commit_cow_match(
                i,
                j,
                dem_i,
                net_a,
                net_b,
                remaining_in,
                cow_netted_in,
                cow_received_out,
                records,
            )?;
        }
    }
    Ok(())
}

fn compute_verified_cow_match(
    snapshot: &PoolSnapshot,
    tok_a: TokenId,
    tok_b: TokenId,
    dem_i: &TokenDemand,
    dem_j: &TokenDemand,
    rem_a: U256,
    rem_b: U256,
) -> Option<(U256, U256)> {
    let (rate_num_b, rate_den_a) = reference_clearing_ratio(snapshot, tok_a, tok_b)?;
    if rate_num_b.is_zero() || rate_den_a.is_zero() {
        return None;
    }

    let max_a_from_b = u256_mul_div_floor(rem_b, rate_den_a, rate_num_b).ok()?;
    let net_a = rem_a.min(max_a_from_b);
    if net_a.is_zero() {
        return None;
    }
    let net_b = u256_mul_div_floor(net_a, rate_num_b, rate_den_a).ok()?;
    if net_b.is_zero() || net_b > rem_b {
        return None;
    }

    let min_b_for_i =
        crate::num::u256_mul_div_ceil(dem_i.min_amount_out, net_a, dem_i.amount_in).ok()?;
    let min_a_for_j =
        crate::num::u256_mul_div_ceil(dem_j.min_amount_out, net_b, dem_j.amount_in).ok()?;
    if net_b < min_b_for_i || net_a < min_a_for_j {
        return None;
    }

    let combined_chk = combine_checkpoints(dem_i.checkpoint, dem_j.checkpoint);
    verify_pair_rewrite_in_kernel(
        rem_a,
        net_a,
        min_a_for_j,
        dem_i.custody_domain,
        combined_chk,
    )
    .ok()?;
    verify_pair_rewrite_in_kernel(
        rem_b,
        net_b,
        min_b_for_i,
        dem_i.custody_domain,
        combined_chk,
    )
    .ok()?;

    Some((net_a, net_b))
}

#[expect(
    clippy::too_many_arguments,
    reason = "in-place Stage-0 slice update avoids extra temporary allocations"
)]
fn commit_cow_match(
    i: usize,
    j: usize,
    dem_i: &TokenDemand,
    net_a: U256,
    net_b: U256,
    remaining_in: &mut [U256],
    cow_netted_in: &mut [U256],
    cow_received_out: &mut [U256],
    records: &mut Vec<CowNettingRecord>,
) -> Result<(), RoutingError> {
    if let Some(slot) = remaining_in.get_mut(i) {
        *slot = slot.checked_sub(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = remaining_in.get_mut(j) {
        *slot = slot.checked_sub(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = cow_netted_in.get_mut(i) {
        *slot = slot.checked_add(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = cow_netted_in.get_mut(j) {
        *slot = slot.checked_add(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = cow_received_out.get_mut(i) {
        *slot = slot.checked_add(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = cow_received_out.get_mut(j) {
        *slot = slot.checked_add(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    records.push(CowNettingRecord {
        demand_a_index: i,
        demand_b_index: j,
        token_a: dem_i.token_in,
        amount_a_netted: net_a,
        token_b: dem_i.token_out,
        amount_b_netted: net_b,
        custody_domain: dem_i.custody_domain,
    });
    Ok(())
}

/// Merges residual inputs into external trades: spend buckets of one pair share a trade, every
/// exact-output demand gets its own, and demands without a resolved pair are left out.
fn aggregate_residual_trades(
    demands: &[TokenDemand],
    token_pairs: &[Option<(TokenId, TokenId)>],
    remaining_in: &[U256],
) -> Result<Vec<NetExternalTrade>, RoutingError> {
    let mut external_trades: Vec<NetExternalTrade> = Vec::new();
    for (idx, demand) in demands.iter().enumerate() {
        let rem = remaining_in.get(idx).copied().unwrap_or(U256::ZERO);
        if rem.is_zero() {
            continue;
        }
        let Some(&Some((tid_in, tid_out))) = token_pairs.get(idx) else {
            continue;
        };
        let merges = demand.kind == SwapDemandKind::SpendBucket;
        if merges
            && let Some(existing) = external_trades.iter_mut().find(|t| {
                t.kind == SwapDemandKind::SpendBucket
                    && t.token_in_id == tid_in
                    && t.token_out_id == tid_out
            })
        {
            existing.amount_in = existing
                .amount_in
                .checked_add(rem)
                .ok_or(RoutingError::MathOverflow)?;
            existing.contributors.push((idx, rem));
        } else {
            let mut contributors = SmallVec::new();
            contributors.push((idx, rem));
            external_trades.push(NetExternalTrade {
                token_in_id: tid_in,
                token_out_id: tid_out,
                token_in: demand.token_in,
                token_out: demand.token_out,
                amount_in: rem,
                contributors,
                kind: demand.kind,
            });
        }
    }
    external_trades.sort_by_key(|t| (t.token_in_id, t.token_out_id));
    Ok(external_trades)
}

/// Deterministically allocates exact `U256` external AMM proceeds back to contributing demands.
///
/// Enforces every position's `min_amount_out` strictly against the **post-slippage enforceable
/// leg floor** (`cow_received_out + floor(external_min_outputs * weight / total_in)`), while
/// preserving exact conservation (`sum(allocated_ext) == total_ext_out`).
///
/// # Errors
///
/// Returns [`RoutingError::InsufficientOutput`] if any demand's enforceable post-slippage floor
/// falls below `demand.min_amount_out`, [`RoutingError::InvalidRequest`] on mismatched slice
/// lengths or `external_min_outputs[i] > external_outputs[i]`, or [`RoutingError::MathOverflow`]
/// on arithmetic overflow.
pub fn allocate_proceeds_to_demands(
    demands: &[TokenDemand],
    cow: &CowNettingOutcome,
    external_outputs: &[U256],
    external_min_outputs: &[U256],
) -> Result<Vec<PositionAllocation>, RoutingError> {
    if external_outputs.len() != cow.external_trades.len()
        || external_min_outputs.len() != cow.external_trades.len()
    {
        return Err(RoutingError::InvalidRequest(
            "external outputs and min_outputs counts must match external trades count",
        ));
    }

    let n = demands.len();
    let mut ext_in_per_demand = vec![U256::ZERO; n];
    let mut ext_out_per_demand = vec![U256::ZERO; n];
    let mut ext_min_out_per_demand = vec![U256::ZERO; n];

    for ((trade, &total_out), &total_min_out) in cow
        .external_trades
        .iter()
        .zip(external_outputs.iter())
        .zip(external_min_outputs.iter())
    {
        distribute_external_trade_proceeds(
            trade,
            total_out,
            total_min_out,
            &mut ext_in_per_demand,
            &mut ext_out_per_demand,
            &mut ext_min_out_per_demand,
        )?;
    }

    let mut allocations = Vec::with_capacity(n);
    for (idx, demand) in demands.iter().enumerate() {
        let cow_in = cow.cow_netted_in.get(idx).copied().unwrap_or(U256::ZERO);
        let ext_in = ext_in_per_demand.get(idx).copied().unwrap_or(U256::ZERO);
        let cow_out = cow.cow_received_out.get(idx).copied().unwrap_or(U256::ZERO);
        let ext_out = ext_out_per_demand.get(idx).copied().unwrap_or(U256::ZERO);
        let ext_min_out = ext_min_out_per_demand
            .get(idx)
            .copied()
            .unwrap_or(U256::ZERO);

        let total_in = cow_in
            .checked_add(ext_in)
            .ok_or(RoutingError::MathOverflow)?;
        if total_in != demand.amount_in {
            return Err(RoutingError::NettingViolation(
                "input conservation violated between CoW and external legs",
            ));
        }
        let total_out = cow_out
            .checked_add(ext_out)
            .ok_or(RoutingError::MathOverflow)?;
        let enforceable_min_out = cow_out
            .checked_add(ext_min_out)
            .ok_or(RoutingError::MathOverflow)?;
        if enforceable_min_out < demand.min_amount_out {
            return Err(RoutingError::InsufficientOutput {
                demand_index: idx,
                enforceable_out: enforceable_min_out,
                min_required: demand.min_amount_out,
            });
        }

        allocations.push(PositionAllocation {
            demand_index: idx,
            position_id: demand.position_id.clone(),
            token_in: demand.token_in,
            token_out: demand.token_out,
            total_amount_in: total_in,
            cow_netted_in: cow_in,
            external_routed_in: ext_in,
            allocated_amount_out: total_out,
            enforceable_min_amount_out: enforceable_min_out,
            min_amount_out: demand.min_amount_out,
        });
    }

    Ok(allocations)
}

/// Splits one routed residual trade among its contributors pro rata to their input.
///
/// Used by [`crate::ConvexRouter::route_v2`] instead of [`allocate_proceeds_to_demands`], whose
/// input check needs every demand's whole `amount_in` spent: an exact-output trade spends only
/// part of its ceiling. The shares of `amount_in` and `amount_out` are exact (the remainder goes
/// one unit at a time in contributor order); the floor shares of `min_amount_out` round down, so
/// no contributor is promised more than the legs enforce. Each allocation's `min_amount_out` is
/// the demand's reference floor scaled to the input it spent,
/// `floor(demand.min_amount_out · share_in / demand.amount_in)`: unchanged for a spend bucket,
/// which spends all of its `amount_in`, and proportional for an exact-output demand.
///
/// # Errors
///
/// Returns [`RoutingError::InvalidRequest`] if `min_amount_out > amount_out` or a contributor
/// index is out of range, or [`RoutingError::MathOverflow`] on arithmetic overflow.
pub fn allocate_trade_proceeds(
    demands: &[TokenDemand],
    trade: &NetExternalTrade,
    amount_in: U256,
    amount_out: U256,
    min_amount_out: U256,
) -> Result<Vec<PositionAllocation>, RoutingError> {
    if min_amount_out > amount_out {
        return Err(RoutingError::InvalidRequest(
            "trade min_amount_out cannot exceed amount_out",
        ));
    }
    let weights = &trade.contributors;
    let ins = pro_rata_shares(amount_in, weights, trade.amount_in, Remainder::Repaired)?;
    let outs = pro_rata_shares(amount_out, weights, trade.amount_in, Remainder::Repaired)?;
    let floors = pro_rata_shares(min_amount_out, weights, trade.amount_in, Remainder::Dropped)?;

    let mut allocations = Vec::with_capacity(weights.len());
    for (((&(demand_index, _), share_in), share_out), floor) in
        weights.iter().zip(ins).zip(outs).zip(floors)
    {
        let demand = demands
            .get(demand_index)
            .ok_or(RoutingError::InvalidRequest(
                "trade contributor index out of range",
            ))?;
        let reference_floor =
            u256_mul_div_floor(demand.min_amount_out, share_in, demand.amount_in)?;
        allocations.push(PositionAllocation {
            demand_index,
            position_id: demand.position_id.clone(),
            token_in: demand.token_in,
            token_out: demand.token_out,
            total_amount_in: share_in,
            cow_netted_in: U256::ZERO,
            external_routed_in: share_in,
            allocated_amount_out: share_out,
            enforceable_min_amount_out: floor,
            min_amount_out: reference_floor,
        });
    }
    Ok(allocations)
}

/// What happens to the units that floor rounding leaves over in [`pro_rata_shares`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Remainder {
    /// Handed out one unit at a time in weight order, so the shares sum to the total.
    Repaired,
    /// Left unassigned (conservative floors).
    Dropped,
}

/// Splits `total` pro rata to the weights of `contributors` (summing to `weight_sum`).
fn pro_rata_shares(
    total: U256,
    contributors: &[(usize, U256)],
    weight_sum: U256,
    remainder: Remainder,
) -> Result<SmallVec<[U256; 8]>, RoutingError> {
    let mut shares: SmallVec<[U256; 8]> = SmallVec::with_capacity(contributors.len());
    let mut assigned = U256::ZERO;
    for &(_, weight) in contributors {
        let share = u256_mul_div_floor(total, weight, weight_sum)?;
        assigned = assigned
            .checked_add(share)
            .ok_or(RoutingError::MathOverflow)?;
        shares.push(share);
    }
    if remainder == Remainder::Repaired {
        let mut left = total
            .checked_sub(assigned)
            .ok_or(RoutingError::MathOverflow)?;
        for share in &mut shares {
            if left.is_zero() {
                break;
            }
            *share = share
                .checked_add(U256::from(1u64))
                .ok_or(RoutingError::MathOverflow)?;
            left = left.saturating_sub(U256::from(1u64));
        }
    }
    Ok(shares)
}

fn distribute_external_trade_proceeds(
    trade: &NetExternalTrade,
    total_out: U256,
    total_min_out: U256,
    ext_in_per_demand: &mut [U256],
    ext_out_per_demand: &mut [U256],
    ext_min_out_per_demand: &mut [U256],
) -> Result<(), RoutingError> {
    if total_min_out > total_out {
        return Err(RoutingError::InvalidRequest(
            "external_min_outputs cannot exceed external_outputs",
        ));
    }
    if trade.amount_in.is_zero() || trade.contributors.is_empty() {
        return Ok(());
    }

    // Exact output shares (the 1-wei remainder repaired in contributor order, so no wei is lost)
    // and conservative floor shares (never an optimistic rounding wei in a safety floor).
    let contributors = &trade.contributors;
    let outs = pro_rata_shares(
        total_out,
        contributors,
        trade.amount_in,
        Remainder::Repaired,
    )?;
    let floors = pro_rata_shares(
        total_min_out,
        contributors,
        trade.amount_in,
        Remainder::Dropped,
    )?;
    for ((&(demand_idx, weight_in), share), floor) in contributors.iter().zip(outs).zip(floors) {
        add_at(ext_in_per_demand, demand_idx, weight_in)?;
        add_at(ext_out_per_demand, demand_idx, share)?;
        add_at(ext_min_out_per_demand, demand_idx, floor)?;
    }
    Ok(())
}

/// Adds `amount` to `slots[idx]` when that slot exists.
fn add_at(slots: &mut [U256], idx: usize, amount: U256) -> Result<(), RoutingError> {
    if let Some(slot) = slots.get_mut(idx) {
        *slot = slot.checked_add(amount).ok_or(RoutingError::MathOverflow)?;
    }
    Ok(())
}

fn checkpoint_is_nettable(checkpoint: CheckpointAttestation) -> bool {
    match checkpoint {
        CheckpointAttestation::NotSensitive => true,
        CheckpointAttestation::PreservedWithCommitment { proof_commitment } => {
            proof_commitment != [0u8; 32]
        }
        CheckpointAttestation::Unpreserved => false,
    }
}

fn combine_checkpoints(
    a: CheckpointAttestation,
    b: CheckpointAttestation,
) -> CheckpointAttestation {
    match (a, b) {
        (CheckpointAttestation::NotSensitive, other)
        | (other, CheckpointAttestation::NotSensitive) => other,
        (
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: pa,
            },
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: pb,
            },
        ) => {
            let mut combined = [0u8; 32];
            for ((dst, &lhs), &rhs) in combined.iter_mut().zip(pa.iter()).zip(pb.iter()) {
                *dst = lhs ^ rhs;
            }
            if combined == [0u8; 32] {
                CheckpointAttestation::PreservedWithCommitment {
                    proof_commitment: pa,
                }
            } else {
                CheckpointAttestation::PreservedWithCommitment {
                    proof_commitment: combined,
                }
            }
        }
        _ => CheckpointAttestation::Unpreserved,
    }
}

/// Validates a single token's `CoW` reduction against [`hpm_kernel::verify_netting_rewrite`].
fn verify_pair_rewrite_in_kernel(
    pre_supply: U256,
    netted: U256,
    min_child_out: U256,
    custody_domain: [u8; 32],
    checkpoint: CheckpointAttestation,
) -> Result<(), RoutingError> {
    if min_child_out > netted {
        return Err(RoutingError::NettingViolation(
            "CoW netted output falls below child min_amount_out",
        ));
    }
    let post_out = pre_supply
        .checked_sub(netted)
        .ok_or(RoutingError::NettingViolation(
            "CoW netted amount exceeded pre_supply",
        ))?;

    // Scale down uniformly by power of 2 ONLY if values exceed u128::MAX:
    // floor-shift `netted` and CEILING-shift `min_child_out` so fairness is strictly strengthened
    // and NEVER silently clamped!
    let shift = required_right_shift_for_u128(pre_supply);
    let pre_s_u128 =
        u128::try_from(pre_supply.wrapping_shr(shift)).map_err(|_| RoutingError::MathOverflow)?;
    let net_u128 =
        u128::try_from(netted.wrapping_shr(shift)).map_err(|_| RoutingError::MathOverflow)?;
    let post_u128 = pre_s_u128
        .checked_sub(net_u128)
        .ok_or(RoutingError::NettingViolation(
            "scaled post_external_out underflow",
        ))?;
    let min_shifted = if shift == 0 {
        min_child_out
    } else {
        let mask = U256::from(1u64)
            .wrapping_shl(shift)
            .saturating_sub(U256::from(1u64));
        let rem_bump = if (min_child_out & mask).is_zero() {
            U256::ZERO
        } else {
            U256::from(1u64)
        };
        min_child_out
            .wrapping_shr(shift)
            .checked_add(rem_bump)
            .ok_or(RoutingError::MathOverflow)?
    };
    let min_u128 = u128::try_from(min_shifted).map_err(|_| RoutingError::MathOverflow)?;

    if net_u128 == 0 {
        return Err(RoutingError::NettingViolation(
            "CoW match collapsed to zero under u128 witness scaling",
        ));
    }

    let pre_sup_arr = [pre_s_u128];
    let pre_dem_arr = [net_u128];
    let post_out_arr = [post_u128];
    let post_out_slice: &[u128] = if post_u128 > 0 { &post_out_arr } else { &[] };
    let child_out_arr = [net_u128];
    let child_min_arr = [min_u128];

    let proof = RewriteProofInput {
        netted_amount: net_u128,
        pre_supply: &pre_sup_arr,
        pre_demand: &pre_dem_arr,
        post_external_out: post_out_slice,
        post_external_in: &[],
        child_outputs: &child_out_arr,
        child_mins: &child_min_arr,
        entitlement_commitment: custody_domain,
        checkpoint,
    };
    verify_netting_rewrite(&proof)
        .map_err(|_| RoutingError::NettingViolation("hpm-kernel verify_netting_rewrite failed"))?;

    // Exact unscaled U256 conservation assertion.
    if post_out
        .checked_add(netted)
        .is_none_or(|sum| sum != pre_supply)
    {
        return Err(RoutingError::NettingViolation(
            "exact U256 CoW conservation failed",
        ));
    }
    Ok(())
}

const fn required_right_shift_for_u128(value: U256) -> usize {
    let bits = value.bit_len();
    if bits <= 128 {
        0
    } else {
        // Reserve 1 bit of headroom so `ceil(min_child_out / 2^shift)` always fits in `u128`.
        bits.saturating_sub(127)
    }
}

/// Computes an exact integer reference clearing ratio `(num_b, den_a)` (units of `tok_b` per unit
/// of `tok_a`) from active snapshot pool reserves or `TokenMeta::base_price_hint_e18` (ZERO floats).
fn reference_clearing_ratio(
    snapshot: &PoolSnapshot,
    tok_a: TokenId,
    tok_b: TokenId,
) -> Option<(U256, U256)> {
    // Prefer deepest active direct pool between tok_a and tok_b for fair marginal spot price.
    if let Some(pools) = snapshot.pools_for_token(tok_a) {
        let mut best_ratio: Option<(U256, U256, U256)> = None; // (depth_a, num_b, den_a)
        for &pid in pools {
            if !snapshot.bitmaps.active_pools.contains(pid.0) {
                continue;
            }
            if let Some((depth_a, num_b, den_a)) =
                direct_pool_spot_ratio(snapshot, pid, tok_a, tok_b)
                && !depth_a.is_zero()
                && !num_b.is_zero()
                && !den_a.is_zero()
                && best_ratio.is_none_or(|(best_depth, _, _)| depth_a > best_depth)
            {
                best_ratio = Some((depth_a, num_b, den_a));
            }
        }
        if let Some((_, num_b, den_a)) = best_ratio {
            return Some((num_b, den_a));
        }
    }

    // Fallback to integer base_price_hint_e18 ratio scaled by exact token decimals:
    // 1 raw unit of A = (hint_a / 10^dec_a) base; 1 raw unit of B = (hint_b / 10^dec_b) base
    // => B_raw per A_raw = (hint_a * 10^dec_b) / (hint_b * 10^dec_a).
    let meta_a = snapshot.token_meta(tok_a)?;
    let meta_b = snapshot.token_meta(tok_b)?;
    if meta_a.base_price_hint_e18 == 0 || meta_b.base_price_hint_e18 == 0 {
        return None;
    }
    let scale_a = pow10_u256(meta_a.decimals)?;
    let scale_b = pow10_u256(meta_b.decimals)?;
    let num = U256::from(meta_a.base_price_hint_e18).checked_mul(scale_b)?;
    let den = U256::from(meta_b.base_price_hint_e18).checked_mul(scale_a)?;
    Some((num, den))
}

const fn narrow_u512_to_u256(value: U512) -> Option<U256> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = value.into_limbs();
    if (l4 | l5 | l6 | l7) != 0 {
        None
    } else {
        Some(U256::from_limbs([l0, l1, l2, l3]))
    }
}

/// Estimates a symmetric zero-fee mid-price ratio `(depth_a, num_b, den_a)` via a tiny round-trip
/// probe (`A -> B` then `B -> A`) using exact integer `U512` geometric-mean cancellation of the
/// pool's swap fee: `num_b / den_a = q_ab / isqrt(probe * q_ba)`.
fn probe_spot_ratio_for_depth(
    snapshot: &PoolSnapshot,
    pid: PoolId,
    tok_a: TokenId,
    tok_b: TokenId,
    depth_a: U256,
) -> Option<(U256, U256, U256)> {
    if depth_a.is_zero() {
        return None;
    }
    let probe = depth_a
        .checked_div(U256::from(10_000u64))
        .unwrap_or(U256::ZERO)
        .max(U256::from(1_000u64));
    if probe >= depth_a {
        return None;
    }
    let q_ab = hpm_protocols::math::quote_pool_swap(snapshot, pid, tok_a, tok_b, probe).ok()?;
    if q_ab.amount_out.is_zero() {
        return None;
    }
    let den_a = hpm_protocols::math::quote_pool_swap(snapshot, pid, tok_b, tok_a, q_ab.amount_out)
        .ok()
        .filter(|q_ba| !q_ba.amount_out.is_zero())
        .and_then(|q_ba| {
            let prod = U512::from(probe).saturating_mul(U512::from(q_ba.amount_out));
            narrow_u512_to_u256(prod.root(2))
        })
        .filter(|d| !d.is_zero())
        .unwrap_or(probe);
    Some((depth_a, q_ab.amount_out, den_a))
}

/// Computes the exact zero-fee CLMM spot ratio `(depth_a, num_b, den_a)` directly from
/// `sqrt_price_x96` (`token1 / token0 = sqrt_price_x96^2 / 2^192`, zero floats).
fn direct_clmm_spot_ratio(
    clmm: &hpm_pool_state::ClmmSoA,
    row: usize,
    idx_a: usize,
    idx_b: usize,
) -> Option<(U256, U256, U256)> {
    let liq = *clmm.liquidity.get(row)?;
    let sqrt_p = clmm.sqrt_price_x96.get(row)?.to_u256();
    if liq == 0 || sqrt_p.is_zero() {
        return None;
    }
    let p_sq = U512::from(sqrt_p).saturating_mul(U512::from(sqrt_p));
    let q192 = U512::from_limbs([0, 0, 0, 1, 0, 0, 0, 0]);
    let shift = p_sq.bit_len().saturating_sub(256);
    let num_1_per_0 = narrow_u512_to_u256(p_sq.wrapping_shr(shift))?;
    let den_1_per_0 = narrow_u512_to_u256(q192.wrapping_shr(shift))?;
    if num_1_per_0.is_zero() || den_1_per_0.is_zero() {
        return None;
    }
    let depth_a = U256::from(liq);
    if idx_a == 0 && idx_b == 1 {
        Some((depth_a, num_1_per_0, den_1_per_0))
    } else if idx_a == 1 && idx_b == 0 {
        Some((depth_a, den_1_per_0, num_1_per_0))
    } else {
        None
    }
}

/// Returns `(depth_a, rate_num_b, rate_den_a)` for a direct active pool between `(tok_a, tok_b)`
/// across all 14 protocol families.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 14-family PoolKindTag direct spot-rate dispatch"
)]
fn direct_pool_spot_ratio(
    snapshot: &PoolSnapshot,
    pid: PoolId,
    tok_a: TokenId,
    tok_b: TokenId,
) -> Option<(U256, U256, U256)> {
    let tokens = snapshot.csr.tokens_for_pool(pid)?;
    let idx_a = tokens.iter().position(|&t| t == tok_a)?;
    let idx_b = tokens.iter().position(|&t| t == tok_b)?;
    let loc = snapshot.csr.locator(pid)?;
    let row = usize::try_from(loc.row_index).ok()?;
    match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let r0 = U256::from(*snapshot.uni_v2.reserve0.get(row)?);
            let r1 = U256::from(*snapshot.uni_v2.reserve1.get(row)?);
            if idx_a == 0 && idx_b == 1 {
                Some((r0, r1, r0))
            } else if idx_a == 1 && idx_b == 0 {
                Some((r1, r0, r1))
            } else {
                None
            }
        }
        PoolKindTag::AeroV2 => {
            let kind = *snapshot.aero_v2.curve_kind.get(row)?;
            let r0 = snapshot.aero_v2.reserve0.get(row)?.to_u256();
            let r1 = snapshot.aero_v2.reserve1.get(row)?.to_u256();
            let (r_a, r_b) = if idx_a == 0 && idx_b == 1 {
                (r0, r1)
            } else if idx_a == 1 && idx_b == 0 {
                (r1, r0)
            } else {
                return None;
            };
            match kind {
                hpm_pool_state::SolidlyCurveKind::Volatile => Some((r_a, r_b, r_a)),
                hpm_pool_state::SolidlyCurveKind::Stable => {
                    probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, r_a)
                }
            }
        }
        PoolKindTag::UniV3 => direct_clmm_spot_ratio(&snapshot.uni_v3, row, idx_a, idx_b),
        PoolKindTag::AeroCl => direct_clmm_spot_ratio(&snapshot.aero_cl, row, idx_a, idx_b),
        PoolKindTag::UniV4 => {
            if matches!(
                snapshot.uni_v4.hook_policy.get(row).copied(),
                Some(hpm_pool_state::HookPolicy::Denied) | None
            ) {
                return None;
            }
            direct_clmm_spot_ratio(&snapshot.uni_v4.clmm, row, idx_a, idx_b)
        }
        PoolKindTag::CurveNg => {
            let range = *snapshot.curve_ng.coin_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.curve_ng.balances.get(slot)?.to_u256();
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, bal_a)
        }
        PoolKindTag::Balancer => {
            let range = *snapshot.balancer.token_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.balancer.balances.get(slot)?.to_u256();
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, bal_a)
        }
        PoolKindTag::Pendle => {
            let expiry = *snapshot.pendle.expiry.get(row)?;
            if snapshot.header.timestamp >= expiry {
                return None;
            }
            let raw = if idx_a == 0 {
                *snapshot.pendle.total_pt.get(row)?
            } else {
                *snapshot.pendle.total_sy.get(row)?
            };
            if raw <= 0 {
                return None;
            }
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, U256::from(raw.unsigned_abs()))
        }
        PoolKindTag::Erc4626 => {
            let asset_tok = *snapshot.erc4626.asset_token.get(row)?;
            let share_tok = *snapshot.erc4626.share_token.get(row)?;
            let assets = snapshot.erc4626.total_assets.get(row)?.to_u256();
            let supply = snapshot.erc4626.total_supply.get(row)?.to_u256();
            if tok_a == asset_tok && tok_b == share_tok {
                Some((assets, supply, assets))
            } else if tok_a == share_tok && tok_b == asset_tok {
                Some((supply, assets, supply))
            } else {
                None
            }
        }
        PoolKindTag::CurveCrypto => {
            let range = *snapshot.curve_crypto.coin_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.curve_crypto.balances.get(slot)?.to_u256();
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, bal_a)
        }
        PoolKindTag::GyroElliptic => {
            let range = *snapshot.gyro.token_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.gyro.balances.get(slot)?.to_u256();
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, bal_a)
        }
        PoolKindTag::DiscreteBin => {
            let range = *snapshot.discrete_bin.bin_page_range.get(row)?;
            let (_, bins_x, bins_y) = snapshot.discrete_bin.bins.page(range)?;
            let sum_x: u128 = bins_x.iter().copied().fold(0u128, u128::saturating_add);
            let sum_y: u128 = bins_y.iter().copied().fold(0u128, u128::saturating_add);
            let (side_in, side_out) = if idx_a == 0 && idx_b == 1 {
                (sum_x, sum_y)
            } else if idx_a == 1 && idx_b == 0 {
                (sum_y, sum_x)
            } else {
                return None;
            };
            if side_out == 0 {
                return None;
            }
            let depth_a = if side_in > 0 {
                U256::from(side_in)
            } else {
                let dec_a = snapshot.token_meta(tok_a).map_or(18u8, |m| m.decimals);
                pow10_u256(dec_a).unwrap_or_else(|| U256::from(1_000_000u64))
            };
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, depth_a)
        }
        PoolKindTag::ProactivePmm => {
            let r0 = snapshot.proactive_pmm.reserve0.get(row)?.to_u256();
            let r1 = snapshot.proactive_pmm.reserve1.get(row)?.to_u256();
            let (r_in, r_out) = if idx_a == 0 && idx_b == 1 {
                (r0, r1)
            } else if idx_a == 1 && idx_b == 0 {
                (r1, r0)
            } else {
                return None;
            };
            if r_out.is_zero() {
                return None;
            }
            let depth_a = if r_in.is_zero() {
                let dec_a = snapshot.token_meta(tok_a).map_or(18u8, |m| m.decimals);
                pow10_u256(dec_a).unwrap_or_else(|| U256::from(1_000_000u64))
            } else {
                r_in
            };
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, depth_a)
        }
        PoolKindTag::ShiftedCp => {
            let real0 = snapshot.shifted_cp.real_r0.get(row)?.to_u256();
            let real1 = snapshot.shifted_cp.real_r1.get(row)?.to_u256();
            let eff0 = real0.checked_add(snapshot.shifted_cp.virtual_r0.get(row)?.to_u256())?;
            let eff1 = real1.checked_add(snapshot.shifted_cp.virtual_r1.get(row)?.to_u256())?;
            if eff0.is_zero() || eff1.is_zero() {
                return None;
            }
            if idx_a == 0 && idx_b == 1 && !real1.is_zero() {
                Some((real0.max(U256::from(1u64)), eff1, eff0))
            } else if idx_a == 1 && idx_b == 0 && !real0.is_zero() {
                Some((real1.max(U256::from(1u64)), eff0, eff1))
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hpm_domain::Chain;

    use super::*;

    #[test]
    fn pro_rata_shares_repair_the_remainder_or_round_floors_down() {
        let weights = [
            (0, U256::from(3u64)),
            (1, U256::from(5u64)),
            (2, U256::from(7u64)),
        ];
        let sum = U256::from(15u64);
        let total = U256::from(1_000_003u64);
        let exact = pro_rata_shares(total, &weights, sum, Remainder::Repaired).expect("shares");
        let floors = pro_rata_shares(total, &weights, sum, Remainder::Dropped).expect("shares");
        let added = |shares: &[U256]| shares.iter().fold(U256::ZERO, |acc, &v| acc + v);
        assert_eq!(added(&exact), total, "repaired shares sum to the total");
        assert!(added(&floors) <= total, "floors never exceed the total");
        for (repaired, floor) in exact.iter().zip(&floors) {
            assert!(repaired >= floor && repaired.saturating_sub(*floor) <= U256::from(1u64));
        }
    }

    #[test]
    fn allocate_trade_proceeds_splits_exactly_and_refuses_a_floor_above_output() {
        let a = AssetId::erc20(Chain::Base, alloy_primitives::Address::repeat_byte(1));
        let b = AssetId::erc20(Chain::Base, alloy_primitives::Address::repeat_byte(2));
        let demands = [
            TokenDemand::simple(a, b, U256::from(10u64), U256::from(1u64)),
            TokenDemand::simple(a, b, U256::from(20u64), U256::from(2u64)),
        ];
        let trade = NetExternalTrade {
            token_in_id: TokenId(0),
            token_out_id: TokenId(1),
            token_in: a,
            token_out: b,
            amount_in: U256::from(30u64),
            contributors: [(0, U256::from(10u64)), (1, U256::from(20u64))]
                .into_iter()
                .collect(),
            kind: SwapDemandKind::SpendBucket,
        };
        let allocs = allocate_trade_proceeds(
            &demands,
            &trade,
            U256::from(30u64),
            U256::from(100u64),
            U256::from(98u64),
        )
        .expect("allocations");
        let ins: Vec<U256> = allocs.iter().map(|x| x.external_routed_in).collect();
        let outs: Vec<U256> = allocs.iter().map(|x| x.allocated_amount_out).collect();
        let floors: Vec<U256> = allocs
            .iter()
            .map(|x| x.enforceable_min_amount_out)
            .collect();
        assert_eq!(ins, [U256::from(10u64), U256::from(20u64)]);
        assert_eq!(
            outs,
            [U256::from(34u64), U256::from(66u64)],
            "remainder to the first"
        );
        assert_eq!(
            floors,
            [U256::from(32u64), U256::from(65u64)],
            "floors round down"
        );

        let err = allocate_trade_proceeds(
            &demands,
            &trade,
            U256::from(30u64),
            U256::from(10u64),
            U256::from(11u64),
        )
        .expect_err("a floor above the output is malformed");
        assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
    }

    #[test]
    fn kernel_rewrite_u256_scaling_never_clamps_min_child_out() {
        let domain = [0xABu8; 32];
        let chk = CheckpointAttestation::NotSensitive;
        // Values strictly exceeding `u128::MAX` (bit_len = 131 -> shift = 4).
        let pre_supply = U256::from(1u64).wrapping_shl(130);
        let netted = U256::from(1u64)
            .wrapping_shl(129)
            .saturating_add(U256::from(5u64));

        // 1. Direct violation (`min_child_out > netted`) fails closed immediately.
        let err_gt = verify_pair_rewrite_in_kernel(
            pre_supply,
            netted,
            netted.saturating_add(U256::from(1u64)),
            domain,
            chk,
        );
        assert!(matches!(err_gt, Err(RoutingError::NettingViolation(_))));

        // 2. Boundary with non-zero low bits (`min_child_out == netted`, `ceil(min >> shift) > floor(net >> shift)`):
        //    MUST fail closed inside `verify_netting_rewrite` (proving `min_u128` is NOT clamped to `net_u128`!).
        let err_boundary = verify_pair_rewrite_in_kernel(pre_supply, netted, netted, domain, chk);
        assert!(matches!(
            err_boundary,
            Err(RoutingError::NettingViolation(_))
        ));

        // 3. Margin above the 2^shift quantization quantum passes kernel verification cleanly.
        let safe_min = netted.saturating_sub(U256::from(32u64));
        assert!(verify_pair_rewrite_in_kernel(pre_supply, netted, safe_min, domain, chk).is_ok());
    }
}

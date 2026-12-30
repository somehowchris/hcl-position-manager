//! Stage 0 — Internal Portfolio `CoW` Netting (`SPEC-06 §5.1`, `FC-06`).
//!
//! Nets opposing multi-position demands within the same authenticated custody domain and
//! reward-checkpoint policy at zero AMM fee BEFORE calling external CFMM solvers, verifying
//! exact integer conservation via [`hpm_kernel::verify_netting_rewrite`] and deterministically
//! allocating realized `U256` proceeds back to individual positions.

use alloy_primitives::{U256, U512};
use hashbrown::HashMap;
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

/// Demand count above which Stage-0 `CoW` matching builds `(custody_domain, tok_in, tok_out)`
/// buckets instead of running a flat pairwise scan.
const COW_BUCKET_THRESHOLD: usize = 32;

/// Inline slot capacity for [`ClearingRatioCache`] before spilling into a `HashMap`.
const SMALL_RATIO_CACHE_CAP: usize = 16;

/// Demand count above which [`aggregate_residual_trades`] maintains a `HashMap` index over
/// merged `SpendBucket` trades instead of scanning `external_trades` linearly.
const RESIDUAL_INDEX_THRESHOLD: usize = 24;

/// Sentinel index marking the end of an intrusive bucket list in Stage-0 `CoW` bucketing.
const NO_NEXT: usize = usize::MAX;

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

    let external_trades = aggregate_residual_trades(demands, &token_pairs, Some(&remaining_in))?;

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
    // Merging is the only arithmetic here: an overflow is a fault of the request, not of a trade.
    let trades = aggregate_residual_trades(demands, &token_pairs, None).map_err(|_| {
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

/// Bucket key grouping nettable `SpendBucket` demands by custody domain and directed token pair.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct NettingBucketKey {
    custody_domain: [u8; 32],
    token_in: TokenId,
    token_out: TokenId,
}

/// Intrusive singly-linked list of ascending demand indices for one [`NettingBucketKey`].
///
/// Counterparties whose `min_amount_out` strictly exceeds the clearing spot rate but can still
/// clear via floor-rounding windfalls when `rem_a <= a_max` are parked lazily into
/// `rounding_head..=rounding_tail` (in strictly ascending demand index order) with
/// `max_rounding_a = max(a_max)`, letting normal `rem_a > max_rounding_a` demands skip them in
/// `O(1)` while preserving exact ascending match order whenever `rem_a <= max_rounding_a`.
#[derive(Clone, Copy)]
struct NettingBucket {
    head: usize,
    tail: usize,
    rounding_head: usize,
    rounding_tail: usize,
    max_rounding_a: U256,
}

/// Exact algebraic limit classification of a bucket counterparty `dem_j` against the bucket's
/// immutable clearing ratio `(rate_num_b, rate_den_a)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CounterpartyLimitClass {
    /// Limit is at or below the clearing spot rate, or `rem_b` is already inside the rounding
    /// window so this counterparty may clear against arbitrarily large `rem_a`.
    Active,
    /// Strictly above the clearing spot rate, and cannot clear even at the smallest possible
    /// `net_b = max(1, floor(rate_num_b / rate_den_a))`.
    PermanentlyUnmatchable,
    /// Strictly above the clearing spot rate, and can only clear via floor-rounding windfall when
    /// `rem_a <= a_max` (since `max_a_from_b > a_max`, any `rem_a > a_max` forces `net_a > a_max`).
    RoundingOnly { a_max: U256 },
}

/// Mutable Stage-0 matching slices threaded through matching helpers without wide argument lists.
struct CowMatchState<'a> {
    demands: &'a [TokenDemand],
    remaining_in: &'a mut [U256],
    cow_netted_in: &'a mut [U256],
    cow_received_out: &'a mut [U256],
    records: &'a mut Vec<CowNettingRecord>,
}

/// Cached exact integer clearing ratio `(rate_num_b, rate_den_a)`, or `None` when unavailable.
type ClearingRatio = Option<(U256, U256)>;

/// Per-call cache of ordered `(tok_a, tok_b) -> Option<(rate_num_b, rate_den_a)>` clearing ratios.
///
/// Ordered keying is required because deepest-pool selection (`depth_a`), probed spot quotes, and
/// one-sided liquidity checks are directional and not exact inverses between `(a, b)` and `(b, a)`.
/// Stores up to [`SMALL_RATIO_CACHE_CAP`] pairs inline with zero heap allocation before spilling
/// into a `HashMap`.
struct ClearingRatioCache {
    keys: SmallVec<[(TokenId, TokenId); SMALL_RATIO_CACHE_CAP]>,
    values: SmallVec<[ClearingRatio; SMALL_RATIO_CACHE_CAP]>,
    overflow: Option<HashMap<(TokenId, TokenId), ClearingRatio>>,
}

impl ClearingRatioCache {
    fn new() -> Self {
        Self {
            keys: SmallVec::new(),
            values: SmallVec::new(),
            overflow: None,
        }
    }

    fn get_or_compute(
        &mut self,
        snapshot: &PoolSnapshot,
        tok_a: TokenId,
        tok_b: TokenId,
    ) -> Option<(U256, U256)> {
        let key = (tok_a, tok_b);
        if let Some(pos) = self.keys.iter().position(|&existing| existing == key)
            && let Some(&cached) = self.values.get(pos)
        {
            return cached;
        }
        if let Some(overflow) = self.overflow.as_ref()
            && let Some(&cached) = overflow.get(&key)
        {
            return cached;
        }

        let computed = reference_clearing_ratio(snapshot, tok_a, tok_b);
        if self.keys.len() < SMALL_RATIO_CACHE_CAP {
            self.keys.push(key);
            self.values.push(computed);
        } else {
            self.overflow
                .get_or_insert_with(|| HashMap::with_capacity(32))
                .insert(key, computed);
        }
        computed
    }
}

fn demand_is_nettable(demand: &TokenDemand) -> bool {
    demand.custody_domain != [0u8; 32]
        && checkpoint_is_nettable(demand.checkpoint)
        && demand.kind == SwapDemandKind::SpendBucket
}

/// Returns `false` when `dem_i`'s minimum rate strictly exceeds `rate_num_b / rate_den_a`.
///
/// Since `net_b = floor(net_a * rate_num_b / rate_den_a)` and
/// `min_b_for_i = ceil(net_a * dem_i.min_amount_out / dem_i.amount_in)`, strict inequality in
/// exact `U512` guarantees `net_b < min_b_for_i` for every `net_a > 0` and every counterparty.
fn demand_i_can_clear_at_ratio(dem_i: &TokenDemand, rate_num_b: U256, rate_den_a: U256) -> bool {
    let lhs = U512::from(rate_num_b).saturating_mul(U512::from(dem_i.amount_in));
    let rhs = U512::from(dem_i.min_amount_out).saturating_mul(U512::from(rate_den_a));
    lhs >= rhs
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
    let mut state = CowMatchState {
        demands,
        remaining_in,
        cow_netted_in,
        cow_received_out,
        records,
    };
    if demands.len() <= COW_BUCKET_THRESHOLD {
        match_opposing_demands_small(snapshot, token_pairs, &mut state)
    } else {
        match_opposing_demands_bucketed(snapshot, token_pairs, &mut state)
    }
}

fn match_opposing_demands_small(
    snapshot: &PoolSnapshot,
    token_pairs: &[Option<(TokenId, TokenId)>],
    state: &mut CowMatchState<'_>,
) -> Result<(), RoutingError> {
    let n = state.demands.len();
    let mut ratio_cache = ClearingRatioCache::new();

    for i in 0..n {
        let Some(dem_i) = state.demands.get(i) else {
            continue;
        };
        let Some(&Some((tok_a, tok_b))) = token_pairs.get(i) else {
            continue;
        };
        if !demand_is_nettable(dem_i)
            || state
                .remaining_in
                .get(i)
                .copied()
                .unwrap_or(U256::ZERO)
                .is_zero()
        {
            continue;
        }

        let mut resolved_ratio: Option<(U256, U256)> = None;
        for j in i.saturating_add(1)..n {
            let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
            if rem_a.is_zero() {
                break;
            }
            let Some(dem_j) = state.demands.get(j) else {
                continue;
            };
            let Some(&Some((j_in, j_out))) = token_pairs.get(j) else {
                continue;
            };
            if j_in != tok_b
                || j_out != tok_a
                || dem_j.custody_domain != dem_i.custody_domain
                || !demand_is_nettable(dem_j)
            {
                continue;
            }
            let rem_b = state.remaining_in.get(j).copied().unwrap_or(U256::ZERO);
            if rem_b.is_zero() {
                continue;
            }
            let (rate_num_b, rate_den_a) = if let Some(ratio) = resolved_ratio {
                ratio
            } else {
                let Some(ratio) = ratio_cache.get_or_compute(snapshot, tok_a, tok_b) else {
                    break;
                };
                if ratio.0.is_zero()
                    || ratio.1.is_zero()
                    || !demand_i_can_clear_at_ratio(dem_i, ratio.0, ratio.1)
                {
                    break;
                }
                resolved_ratio = Some(ratio);
                ratio
            };
            let Some((net_a, net_b)) = compute_verified_cow_match_with_ratio(
                rate_num_b, rate_den_a, dem_i, dem_j, rem_a, rem_b,
            ) else {
                continue;
            };
            commit_cow_match(i, j, dem_i, net_a, net_b, state)?;
        }
    }
    Ok(())
}

/// Returns `true` when `rem_a > 0` is dust that floors to zero output (`net_b == 0`) at
/// `(rate_num_b, rate_den_a)`. Uses exact `U512` multiplication with zero divisions and returns
/// `false` on huge products because a smaller `net_a = max_a_from_b` can still clear cleanly.
#[inline]
fn demand_rem_a_is_dust(rem_a: U256, rate_num_b: U256, rate_den_a: U256) -> bool {
    if rate_num_b >= rate_den_a || rem_a >= rate_den_a {
        return false;
    }
    let prod: U512 = rem_a.widening_mul(rate_num_b);
    prod < U512::from(rate_den_a)
}

/// Returns `true` when `rem_b` can never match any outer demand at `(rate_num_b, rate_den_a)`:
/// either `rem_b == 0`, `max_a_from_b` overflows `U256` (so `compute_verified_cow_match_with_ratio`
/// unconditionally returns `None`), `max_a_from_b == 0`, or `floor(max_a_from_b * rate_num_b /
/// rate_den_a) == 0`. Since `rem_b` is monotonically non-increasing, this condition is permanent.
#[inline]
fn demand_rem_b_is_unmatchable_dust(rem_b: U256, rate_num_b: U256, rate_den_a: U256) -> bool {
    if rem_b.is_zero() {
        return true;
    }
    if rate_den_a < rate_num_b {
        if rem_b >= rate_num_b {
            return false;
        }
        let prod: U512 = rem_b.widening_mul(rate_den_a);
        return prod < U512::from(rate_num_b);
    }
    if rem_b > U256::from(1u64) {
        let prod: U512 = rem_b.widening_mul(rate_den_a);
        let limbs = prod.as_limbs();
        let hi = U256::from_limbs([limbs[4], limbs[5], limbs[6], limbs[7]]);
        return hi >= rate_num_b;
    }
    let Ok(max_a_from_b) = u256_mul_div_floor(rem_b, rate_den_a, rate_num_b) else {
        return true;
    };
    max_a_from_b.is_zero() || demand_rem_a_is_dust(max_a_from_b, rate_num_b, rate_den_a)
}

/// Classifies `dem_j`'s `min_amount_out` constraint against the bucket's immutable clearing ratio
/// `(rate_num_b, rate_den_a)` using exact `U512` integer arithmetic.
///
/// Any clearing pair `(net_a, net_b)` with `net_b = floor(net_a * N / D) >= 1` satisfies
/// `net_a * N <= (net_b + 1) * D - 1` and `net_a * A_j >= M_j * net_b`, which yields the exact
/// necessary condition `(M_j * N - A_j * D) * net_b <= A_j * (D - 1)`.
fn classify_counterparty_limit(
    dem_j: &TokenDemand,
    rate_num_b: U256,
    rate_den_a: U256,
    rem_b: U256,
    max_a_from_b: U256,
) -> CounterpartyLimitClass {
    if dem_j.min_amount_out.is_zero() {
        return CounterpartyLimitClass::Active;
    }
    let lhs = U512::from(dem_j.min_amount_out).wrapping_mul(U512::from(rate_num_b));
    let rhs = U512::from(dem_j.amount_in).wrapping_mul(U512::from(rate_den_a));
    if lhs <= rhs {
        return CounterpartyLimitClass::Active;
    }
    let gap = lhs.wrapping_sub(rhs);
    // `rate_den_a >= 1`, so `rhs >= amount_in` and `bound = amount_in * (rate_den_a - 1)`.
    let bound = rhs.wrapping_sub(U512::from(dem_j.amount_in));
    let b_max = bound.checked_div(gap).unwrap_or(U512::ZERO);
    let b_min = U512::from(
        rate_num_b
            .checked_div(rate_den_a)
            .unwrap_or(U256::ZERO)
            .max(U256::from(1u64)),
    );
    if b_max < b_min {
        return CounterpartyLimitClass::PermanentlyUnmatchable;
    }
    if U512::from(rem_b) <= b_max {
        return CounterpartyLimitClass::Active;
    }
    // `b_max < rem_b <= U256::MAX` guarantees `b_max + 1 <= U256::MAX`, so
    // `(b_max + 1) * rate_den_a <= (2^256 - 1)^2 < 2^512` never overflows `U512`.
    let b_max_plus_1 = b_max.wrapping_add(U512::from(1u64));
    let num = b_max_plus_1
        .wrapping_mul(U512::from(rate_den_a))
        .wrapping_sub(U512::from(1u64));
    let a_max_512 = num.checked_div(U512::from(rate_num_b)).unwrap_or(U512::MAX);
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *a_max_512.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        let a_max = U256::from_limbs([l0, l1, l2, l3]);
        if max_a_from_b > a_max {
            return CounterpartyLimitClass::RoundingOnly { a_max };
        }
    }
    CounterpartyLimitClass::Active
}

fn match_opposing_demands_bucketed(
    snapshot: &PoolSnapshot,
    token_pairs: &[Option<(TokenId, TokenId)>],
    state: &mut CowMatchState<'_>,
) -> Result<(), RoutingError> {
    let n = state.demands.len();
    let mut buckets: HashMap<NettingBucketKey, NettingBucket> = HashMap::new();
    let mut next: Vec<usize> = Vec::new();

    for idx in 0..n {
        let Some(dem) = state.demands.get(idx) else {
            continue;
        };
        let Some(&Some((tok_in, tok_out))) = token_pairs.get(idx) else {
            continue;
        };
        if !demand_is_nettable(dem)
            || state
                .remaining_in
                .get(idx)
                .copied()
                .unwrap_or(U256::ZERO)
                .is_zero()
        {
            continue;
        }
        if next.is_empty() {
            next.resize(n, NO_NEXT);
        }
        let key = NettingBucketKey {
            custody_domain: dem.custody_domain,
            token_in: tok_in,
            token_out: tok_out,
        };
        match buckets.get_mut(&key) {
            Some(bucket) => {
                if let Some(slot) = next.get_mut(bucket.tail) {
                    *slot = idx;
                }
                bucket.tail = idx;
            }
            None => {
                buckets.insert(
                    key,
                    NettingBucket {
                        head: idx,
                        tail: idx,
                        rounding_head: NO_NEXT,
                        rounding_tail: NO_NEXT,
                        max_rounding_a: U256::ZERO,
                    },
                );
            }
        }
    }

    if buckets.is_empty() {
        return Ok(());
    }

    let mut ratio_cache = ClearingRatioCache::new();

    for i in 0..n {
        let Some(dem_i) = state.demands.get(i) else {
            continue;
        };
        let Some(&Some((tok_a, tok_b))) = token_pairs.get(i) else {
            continue;
        };
        let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
        if !demand_is_nettable(dem_i) || rem_a.is_zero() {
            continue;
        }

        let opp_key = NettingBucketKey {
            custody_domain: dem_i.custody_domain,
            token_in: tok_b,
            token_out: tok_a,
        };
        let Some(bucket) = buckets.get_mut(&opp_key) else {
            continue;
        };

        advance_bucket_list_head(
            &mut bucket.head,
            &mut bucket.tail,
            &next,
            i,
            state.remaining_in,
        );
        if bucket.head == NO_NEXT
            && (bucket.rounding_head == NO_NEXT || rem_a > bucket.max_rounding_a)
        {
            continue;
        }

        let Some((rate_num_b, rate_den_a)) = ratio_cache.get_or_compute(snapshot, tok_a, tok_b)
        else {
            continue;
        };
        if rate_num_b.is_zero()
            || rate_den_a.is_zero()
            || !demand_i_can_clear_at_ratio(dem_i, rate_num_b, rate_den_a)
            || demand_rem_a_is_dust(rem_a, rate_num_b, rate_den_a)
        {
            continue;
        }

        match_demand_against_bucket(i, dem_i, (rate_num_b, rate_den_a), bucket, &mut next, state)?;
    }

    Ok(())
}

fn advance_bucket_list_head(
    head: &mut usize,
    tail: &mut usize,
    next: &[usize],
    i: usize,
    remaining_in: &[U256],
) {
    while *head != NO_NEXT {
        let j = *head;
        if j <= i || remaining_in.get(j).copied().unwrap_or(U256::ZERO).is_zero() {
            *head = next.get(j).copied().unwrap_or(NO_NEXT);
        } else {
            break;
        }
    }
    if *head == NO_NEXT {
        *tail = NO_NEXT;
    }
}

fn unlink_bucket_node_with_tail(
    head: &mut usize,
    tail: &mut usize,
    next: &mut [usize],
    prev: Option<usize>,
    cur: usize,
    next_node: usize,
) {
    match prev {
        None => *head = next_node,
        Some(prev_idx) => {
            if let Some(slot) = next.get_mut(prev_idx) {
                *slot = next_node;
            }
        }
    }
    if *tail == cur {
        *tail = prev.unwrap_or(NO_NEXT);
    }
}

fn push_rounding_node(bucket: &mut NettingBucket, next: &mut [usize], idx: usize, a_max: U256) {
    if let Some(slot) = next.get_mut(idx) {
        *slot = NO_NEXT;
    }
    if bucket.rounding_head == NO_NEXT {
        bucket.rounding_head = idx;
    } else if let Some(slot) = next.get_mut(bucket.rounding_tail) {
        *slot = idx;
    }
    bucket.rounding_tail = idx;
    if a_max > bucket.max_rounding_a {
        bucket.max_rounding_a = a_max;
    }
}

/// Controls whether a newly classified rounding-only counterparty may be parked into
/// `bucket.rounding_head` during the current pass.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RoundingParkPolicy {
    /// Safe to append to `bucket.rounding_tail` when strict ascending order holds.
    Allow,
    /// Active rounding cursor is still ahead; leave node in `bucket.head`.
    Defer,
}

/// Processes a single node `cur` from `bucket.head`, unlinking permanently unmatchable or
/// dust-exhausted counterparties and lazily parking rounding-only counterparties into
/// `bucket.rounding_head` when `park_policy == RoundingParkPolicy::Allow` and ascending order
/// holds.
///
/// Returns `Ok(true)` if `cur` stayed in `bucket.head` (`prev` should advance to `Some(cur)`), or
/// `Ok(false)` if `cur` was removed from `bucket.head` (`prev` remains unchanged).
#[expect(
    clippy::too_many_arguments,
    reason = "in-place intrusive list step keeps bucket/next/state mutations explicit with zero allocations"
)]
fn step_main_bucket_node(
    i: usize,
    dem_i: &TokenDemand,
    rem_a: U256,
    ratio: (U256, U256),
    bucket: &mut NettingBucket,
    next: &mut [usize],
    prev_m: Option<usize>,
    cur_m: usize,
    next_m: usize,
    park_policy: RoundingParkPolicy,
    state: &mut CowMatchState<'_>,
) -> Result<bool, RoutingError> {
    let (rate_num_b, rate_den_a) = ratio;
    let rem_b = state.remaining_in.get(cur_m).copied().unwrap_or(U256::ZERO);
    let max_a_from_b = if rem_b.is_zero() {
        U256::ZERO
    } else {
        u256_mul_div_floor(rem_b, rate_den_a, rate_num_b).unwrap_or(U256::ZERO)
    };
    if max_a_from_b.is_zero() {
        unlink_bucket_node_with_tail(
            &mut bucket.head,
            &mut bucket.tail,
            next,
            prev_m,
            cur_m,
            next_m,
        );
        return Ok(false);
    }
    let Some(dem_j) = state.demands.get(cur_m) else {
        return Ok(true);
    };
    if let Some((net_a, net_b)) = compute_verified_cow_match_with_max_a(
        rate_num_b,
        rate_den_a,
        dem_i,
        dem_j,
        rem_a,
        rem_b,
        max_a_from_b,
    ) {
        commit_cow_match(i, cur_m, dem_i, net_a, net_b, state)?;
        let rem_b_after = state.remaining_in.get(cur_m).copied().unwrap_or(U256::ZERO);
        if demand_rem_b_is_unmatchable_dust(rem_b_after, rate_num_b, rate_den_a) {
            unlink_bucket_node_with_tail(
                &mut bucket.head,
                &mut bucket.tail,
                next,
                prev_m,
                cur_m,
                next_m,
            );
            return Ok(false);
        }
        return Ok(true);
    }

    if demand_rem_a_is_dust(max_a_from_b, rate_num_b, rate_den_a) {
        unlink_bucket_node_with_tail(
            &mut bucket.head,
            &mut bucket.tail,
            next,
            prev_m,
            cur_m,
            next_m,
        );
        return Ok(false);
    }

    match classify_counterparty_limit(dem_j, rate_num_b, rate_den_a, rem_b, max_a_from_b) {
        CounterpartyLimitClass::PermanentlyUnmatchable => {
            unlink_bucket_node_with_tail(
                &mut bucket.head,
                &mut bucket.tail,
                next,
                prev_m,
                cur_m,
                next_m,
            );
            Ok(false)
        }
        CounterpartyLimitClass::RoundingOnly { a_max }
            if park_policy == RoundingParkPolicy::Allow
                && (bucket.rounding_tail == NO_NEXT || cur_m > bucket.rounding_tail) =>
        {
            unlink_bucket_node_with_tail(
                &mut bucket.head,
                &mut bucket.tail,
                next,
                prev_m,
                cur_m,
                next_m,
            );
            push_rounding_node(bucket, next, cur_m, a_max);
            Ok(false)
        }
        CounterpartyLimitClass::Active | CounterpartyLimitClass::RoundingOnly { .. } => Ok(true),
    }
}

/// Processes a single node `cur_r` from `bucket.rounding_head`.
///
/// Returns `Ok(true)` if `cur_r` remains in `bucket.rounding_head`, or `Ok(false)` if unlinked.
#[expect(
    clippy::too_many_arguments,
    reason = "in-place intrusive list step keeps bucket/next/state mutations explicit with zero allocations"
)]
fn step_rounding_bucket_node(
    i: usize,
    dem_i: &TokenDemand,
    rem_a: U256,
    ratio: (U256, U256),
    bucket: &mut NettingBucket,
    next: &mut [usize],
    prev_r: Option<usize>,
    cur_r: usize,
    next_r: usize,
    state: &mut CowMatchState<'_>,
) -> Result<bool, RoutingError> {
    let (rate_num_b, rate_den_a) = ratio;
    let rem_b = state.remaining_in.get(cur_r).copied().unwrap_or(U256::ZERO);
    if rem_b.is_zero() {
        unlink_bucket_node_with_tail(
            &mut bucket.rounding_head,
            &mut bucket.rounding_tail,
            next,
            prev_r,
            cur_r,
            next_r,
        );
        return Ok(false);
    }
    let Ok(max_a_from_b) = u256_mul_div_floor(rem_b, rate_den_a, rate_num_b) else {
        unlink_bucket_node_with_tail(
            &mut bucket.rounding_head,
            &mut bucket.rounding_tail,
            next,
            prev_r,
            cur_r,
            next_r,
        );
        return Ok(false);
    };
    if max_a_from_b.is_zero() {
        unlink_bucket_node_with_tail(
            &mut bucket.rounding_head,
            &mut bucket.rounding_tail,
            next,
            prev_r,
            cur_r,
            next_r,
        );
        return Ok(false);
    }
    let Some(dem_j) = state.demands.get(cur_r) else {
        return Ok(true);
    };
    if let Some((net_a, net_b)) = compute_verified_cow_match_with_max_a(
        rate_num_b,
        rate_den_a,
        dem_i,
        dem_j,
        rem_a,
        rem_b,
        max_a_from_b,
    ) {
        commit_cow_match(i, cur_r, dem_i, net_a, net_b, state)?;
        let rem_b_after = state.remaining_in.get(cur_r).copied().unwrap_or(U256::ZERO);
        if demand_rem_b_is_unmatchable_dust(rem_b_after, rate_num_b, rate_den_a) {
            unlink_bucket_node_with_tail(
                &mut bucket.rounding_head,
                &mut bucket.rounding_tail,
                next,
                prev_r,
                cur_r,
                next_r,
            );
            return Ok(false);
        }
        if let Ok(new_max_a) = u256_mul_div_floor(rem_b_after, rate_den_a, rate_num_b) {
            match classify_counterparty_limit(dem_j, rate_num_b, rate_den_a, rem_b_after, new_max_a)
            {
                CounterpartyLimitClass::PermanentlyUnmatchable => {
                    unlink_bucket_node_with_tail(
                        &mut bucket.rounding_head,
                        &mut bucket.rounding_tail,
                        next,
                        prev_r,
                        cur_r,
                        next_r,
                    );
                    return Ok(false);
                }
                CounterpartyLimitClass::Active => {
                    // Partial fill shrunk `rem_b` inside `b_max`, so future large `rem_a` demands
                    // can now clamp to `max_a_from_b <= a_max` and match this counterparty.
                    bucket.max_rounding_a = U256::MAX;
                }
                CounterpartyLimitClass::RoundingOnly { a_max } => {
                    if a_max > bucket.max_rounding_a {
                        bucket.max_rounding_a = a_max;
                    }
                }
            }
        }
    }
    Ok(true)
}

fn match_demand_against_bucket(
    i: usize,
    dem_i: &TokenDemand,
    ratio: (U256, U256),
    bucket: &mut NettingBucket,
    next: &mut [usize],
    state: &mut CowMatchState<'_>,
) -> Result<(), RoutingError> {
    let (rate_num_b, rate_den_a) = ratio;
    let mut prev_m: Option<usize> = None;
    let mut cur_m = bucket.head;
    let mut last_checked = i;

    // Fast path: scan only `bucket.head` while `rem_a > bucket.max_rounding_a` (or no rounding
    // counterparties are parked), skipping the entire parked rounding list in O(1).
    while cur_m != NO_NEXT {
        let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
        if rem_a.is_zero() || demand_rem_a_is_dust(rem_a, rate_num_b, rate_den_a) {
            return Ok(());
        }
        if bucket.rounding_head != NO_NEXT && rem_a <= bucket.max_rounding_a {
            break;
        }
        let next_m = next.get(cur_m).copied().unwrap_or(NO_NEXT);
        last_checked = cur_m;
        if step_main_bucket_node(
            i,
            dem_i,
            rem_a,
            ratio,
            bucket,
            next,
            prev_m,
            cur_m,
            next_m,
            RoundingParkPolicy::Allow,
            state,
        )? {
            prev_m = Some(cur_m);
        }
        cur_m = next_m;
    }

    let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
    if rem_a.is_zero()
        || demand_rem_a_is_dust(rem_a, rate_num_b, rate_den_a)
        || bucket.rounding_head == NO_NEXT
        || rem_a > bucket.max_rounding_a
    {
        return Ok(());
    }

    match_demand_against_bucket_merged(
        i,
        dem_i,
        ratio,
        bucket,
        next,
        prev_m,
        cur_m,
        last_checked,
        state,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "merged ascending two-list cursor avoids extra heap allocations"
)]
fn match_demand_against_bucket_merged(
    i: usize,
    dem_i: &TokenDemand,
    ratio: (U256, U256),
    bucket: &mut NettingBucket,
    next: &mut [usize],
    mut prev_m: Option<usize>,
    mut cur_m: usize,
    last_checked: usize,
    state: &mut CowMatchState<'_>,
) -> Result<(), RoutingError> {
    let (rate_num_b, rate_den_a) = ratio;
    // Position the rounding cursor at the first live counterparty strictly after `last_checked`.
    let mut prev_r: Option<usize> = None;
    let mut cur_r = bucket.rounding_head;
    while cur_r != NO_NEXT {
        let next_r = next.get(cur_r).copied().unwrap_or(NO_NEXT);
        let rem_b = state.remaining_in.get(cur_r).copied().unwrap_or(U256::ZERO);
        if cur_r <= i || rem_b.is_zero() {
            unlink_bucket_node_with_tail(
                &mut bucket.rounding_head,
                &mut bucket.rounding_tail,
                next,
                prev_r,
                cur_r,
                next_r,
            );
            cur_r = next_r;
            continue;
        }
        if cur_r > last_checked {
            break;
        }
        prev_r = Some(cur_r);
        cur_r = next_r;
    }

    while cur_m != NO_NEXT || cur_r != NO_NEXT {
        let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
        if rem_a.is_zero() || demand_rem_a_is_dust(rem_a, rate_num_b, rate_den_a) {
            break;
        }
        if cur_m < cur_r {
            let next_m = next.get(cur_m).copied().unwrap_or(NO_NEXT);
            let park_policy = if cur_r == NO_NEXT {
                RoundingParkPolicy::Allow
            } else {
                RoundingParkPolicy::Defer
            };
            if step_main_bucket_node(
                i,
                dem_i,
                rem_a,
                ratio,
                bucket,
                next,
                prev_m,
                cur_m,
                next_m,
                park_policy,
                state,
            )? {
                prev_m = Some(cur_m);
            }
            cur_m = next_m;
        } else {
            let next_r = next.get(cur_r).copied().unwrap_or(NO_NEXT);
            if step_rounding_bucket_node(
                i, dem_i, rem_a, ratio, bucket, next, prev_r, cur_r, next_r, state,
            )? {
                prev_r = Some(cur_r);
            }
            cur_r = next_r;
        }
    }

    if bucket.rounding_head == NO_NEXT {
        bucket.max_rounding_a = U256::ZERO;
    }
    Ok(())
}

fn compute_verified_cow_match_with_ratio(
    rate_num_b: U256,
    rate_den_a: U256,
    dem_i: &TokenDemand,
    dem_j: &TokenDemand,
    rem_a: U256,
    rem_b: U256,
) -> Option<(U256, U256)> {
    if rate_num_b.is_zero() || rate_den_a.is_zero() {
        return None;
    }
    let max_a_from_b = u256_mul_div_floor(rem_b, rate_den_a, rate_num_b).ok()?;
    compute_verified_cow_match_with_max_a(
        rate_num_b,
        rate_den_a,
        dem_i,
        dem_j,
        rem_a,
        rem_b,
        max_a_from_b,
    )
}

fn compute_verified_cow_match_with_max_a(
    rate_num_b: U256,
    rate_den_a: U256,
    dem_i: &TokenDemand,
    dem_j: &TokenDemand,
    rem_a: U256,
    rem_b: U256,
    max_a_from_b: U256,
) -> Option<(U256, U256)> {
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
    if net_b < min_b_for_i {
        return None;
    }
    let min_a_for_j =
        crate::num::u256_mul_div_ceil(dem_j.min_amount_out, net_b, dem_j.amount_in).ok()?;
    if net_a < min_a_for_j {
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

fn commit_cow_match(
    i: usize,
    j: usize,
    dem_i: &TokenDemand,
    net_a: U256,
    net_b: U256,
    state: &mut CowMatchState<'_>,
) -> Result<(), RoutingError> {
    if let Some(slot) = state.remaining_in.get_mut(i) {
        *slot = slot.checked_sub(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = state.remaining_in.get_mut(j) {
        *slot = slot.checked_sub(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = state.cow_netted_in.get_mut(i) {
        *slot = slot.checked_add(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = state.cow_netted_in.get_mut(j) {
        *slot = slot.checked_add(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = state.cow_received_out.get_mut(i) {
        *slot = slot.checked_add(net_b).ok_or(RoutingError::MathOverflow)?;
    }
    if let Some(slot) = state.cow_received_out.get_mut(j) {
        *slot = slot.checked_add(net_a).ok_or(RoutingError::MathOverflow)?;
    }
    state.records.push(CowNettingRecord {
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
    remaining_in: Option<&[U256]>,
) -> Result<Vec<NetExternalTrade>, RoutingError> {
    let mut external_trades: Vec<NetExternalTrade> = Vec::new();
    let mut spend_index: Option<HashMap<(TokenId, TokenId), usize>> =
        (demands.len() > RESIDUAL_INDEX_THRESHOLD).then(HashMap::new);

    for (idx, demand) in demands.iter().enumerate() {
        let rem = remaining_in.map_or(demand.amount_in, |rem_slice| {
            rem_slice.get(idx).copied().unwrap_or(U256::ZERO)
        });
        if rem.is_zero() {
            continue;
        }
        let Some(&Some((tid_in, tid_out))) = token_pairs.get(idx) else {
            continue;
        };
        if demand.kind == SwapDemandKind::SpendBucket {
            let existing_pos = spend_index.as_ref().map_or_else(
                || {
                    external_trades.iter().position(|t| {
                        t.kind == SwapDemandKind::SpendBucket
                            && t.token_in_id == tid_in
                            && t.token_out_id == tid_out
                    })
                },
                |index| index.get(&(tid_in, tid_out)).copied(),
            );
            if let Some(pos) = existing_pos
                && let Some(existing) = external_trades.get_mut(pos)
            {
                existing.amount_in = existing
                    .amount_in
                    .checked_add(rem)
                    .ok_or(RoutingError::MathOverflow)?;
                existing.contributors.push((idx, rem));
                continue;
            }
            let new_pos = external_trades.len();
            if let Some(index) = spend_index.as_mut() {
                index.insert((tid_in, tid_out), new_pos);
            }
        }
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

/// Which endpoint of `(tok_a, tok_b)` supplied the CSR pool adjacency slice being scanned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AdjacencySide {
    /// Iterating `pools_for_token(tok_a)`: check `tok_b` first to reject unrelated pools fast.
    TokenA,
    /// Iterating `pools_for_token(tok_b)`: check `tok_a` first to reject unrelated pools fast.
    TokenB,
}

/// Result of inspecting one active direct pool between `(tok_a, tok_b)` before running any
/// expensive AMM round-trip quote probe.
enum DirectPoolSpot {
    /// Closed-form zero-fee spot ratio `(depth_a, rate_num_b, rate_den_a)` ready immediately.
    Immediate(U256, U256, U256),
    /// Non-CP pool requiring [`probe_spot_ratio_for_depth`] with pre-computed `depth_a`.
    NeedsProbe(U256),
}

/// Minimum degree on BOTH sides before [`reference_clearing_ratio`] switches from scanning the
/// shorter adjacency list directly to intersecting both sorted CSR adjacency slices.
const SORTED_INTERSECT_MIN_DEGREE: usize = 16;

/// Lookahead distance for exponential galloping past non-overlapping clustered runs.
const GALLOP_LOOKAHEAD: usize = 16;

/// Advances `idx` in a sorted slice `slice` to the first position `>= target` using exponential
/// galloping followed by binary search (`O(log(distance))`, zero panics).
#[inline]
fn gallop_lower_bound(slice: &[PoolId], idx: usize, target: PoolId) -> usize {
    let len = slice.len();
    if idx >= len || slice.get(idx).is_none_or(|&v| v >= target) {
        return idx;
    }
    let mut step = 1usize;
    let mut lo = idx;
    loop {
        let probe = lo.saturating_add(step);
        if probe >= len {
            let hi = len;
            let rel = slice
                .get(lo..hi)
                .map_or(0, |sub| sub.partition_point(|&v| v < target));
            return lo.saturating_add(rel);
        }
        if slice.get(probe).is_some_and(|&v| v < target) {
            lo = probe;
            step = step.saturating_mul(2);
        } else {
            let rel = slice
                .get(lo..probe)
                .map_or(0, |sub| sub.partition_point(|&v| v < target));
            return lo.saturating_add(rel);
        }
    }
}

/// Outcome of intersecting two CSR per-token `PoolId` adjacency slices.
enum PoolIntersection {
    /// Sorted intersection completed cleanly; `shared` holds every common `PoolId` in strictly
    /// ascending order.
    Sorted(SmallVec<[PoolId; 16]>),
    /// An out-of-order `PoolId` was observed in a hand-mutated CSR slice; fall back to linear scan.
    Unsorted,
}

fn intersect_skewed_sorted(small: &[PoolId], large: &[PoolId]) -> PoolIntersection {
    let mut shared: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut l_idx = 0usize;
    let mut prev_s: Option<PoolId> = None;
    for &s in small {
        if let Some(prev) = prev_s {
            if s < prev {
                return PoolIntersection::Unsorted;
            }
            if s == prev {
                continue;
            }
        }
        prev_s = Some(s);
        l_idx = gallop_lower_bound(large, l_idx, s);
        let Some(&lv) = large.get(l_idx) else {
            break;
        };
        if lv == s {
            shared.push(s);
            l_idx = l_idx.saturating_add(1);
        }
    }
    PoolIntersection::Sorted(shared)
}

#[inline]
fn extract_block_matches(a_blk: [u32; 4], b_blk: [u32; 4], shared: &mut SmallVec<[PoolId; 16]>) {
    for &av in &a_blk {
        if av == b_blk[0] || av == b_blk[1] || av == b_blk[2] || av == b_blk[3] {
            let pid = PoolId(av);
            if shared.last().copied() != Some(pid) {
                shared.push(pid);
            }
        }
    }
}

#[inline]
fn any_4x4_eq(a: [u32; 4], b: [u32; 4]) -> bool {
    let mut mask = 0u8;
    for &av in &a {
        mask |= u8::from(av == b[0])
            | u8::from(av == b[1])
            | u8::from(av == b[2])
            | u8::from(av == b[3]);
    }
    mask != 0
}

fn intersect_balanced_sorted(sub_a: &[PoolId], sub_b: &[PoolId]) -> PoolIntersection {
    let mut shared: SmallVec<[PoolId; 16]> = SmallVec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    let mut prev_a = 0u32;
    let mut prev_b = 0u32;

    // 4x4 branchless SIMD-vectorizable block intersection with galloping for clustered runs.
    while let (Some(&[pa0, pa1, pa2, pa3]), Some(&[pb0, pb1, pb2, pb3])) = (
        sub_a.get(i..i.saturating_add(4)),
        sub_b.get(j..j.saturating_add(4)),
    ) {
        let (a0, a1, a2, a3) = (pa0.0, pa1.0, pa2.0, pa3.0);
        let (b0, b1, b2, b3) = (pb0.0, pb1.0, pb2.0, pb3.0);

        let ordered_mask = u8::from(prev_a <= a0)
            & u8::from(a0 <= a1)
            & u8::from(a1 <= a2)
            & u8::from(a2 <= a3)
            & u8::from(prev_b <= b0)
            & u8::from(b0 <= b1)
            & u8::from(b1 <= b2)
            & u8::from(b2 <= b3);
        if ordered_mask == 0 {
            return PoolIntersection::Unsorted;
        }

        if a3 < b0 {
            if let Some(&a_far) = sub_a.get(i.saturating_add(GALLOP_LOOKAHEAD))
                && a_far.0 < b0
            {
                if a_far.0 < a3 {
                    return PoolIntersection::Unsorted;
                }
                i = gallop_lower_bound(sub_a, i.saturating_add(GALLOP_LOOKAHEAD), pb0);
                if let Some(&last) = i.checked_sub(1).and_then(|idx| sub_a.get(idx)) {
                    prev_a = last.0;
                }
            } else {
                prev_a = a3;
                i = i.saturating_add(4);
            }
            continue;
        }
        if b3 < a0 {
            if let Some(&b_far) = sub_b.get(j.saturating_add(GALLOP_LOOKAHEAD))
                && b_far.0 < a0
            {
                if b_far.0 < b3 {
                    return PoolIntersection::Unsorted;
                }
                j = gallop_lower_bound(sub_b, j.saturating_add(GALLOP_LOOKAHEAD), pa0);
                if let Some(&last) = j.checked_sub(1).and_then(|idx| sub_b.get(idx)) {
                    prev_b = last.0;
                }
            } else {
                prev_b = b3;
                j = j.saturating_add(4);
            }
            continue;
        }

        let a_blk = [a0, a1, a2, a3];
        let b_blk = [b0, b1, b2, b3];
        if any_4x4_eq(a_blk, b_blk) {
            extract_block_matches(a_blk, b_blk, &mut shared);
        }

        let adv_a = a3 <= b3;
        let adv_b = b3 <= a3;
        prev_a = if adv_a { a3 } else { prev_a };
        prev_b = if adv_b { b3 } else { prev_b };
        i = i.saturating_add(if adv_a { 4 } else { 0 });
        j = j.saturating_add(if adv_b { 4 } else { 0 });
    }

    // Scalar tail (< 4 elements remaining on at least one side).
    while let (Some(&av), Some(&bv)) = (sub_a.get(i), sub_b.get(j)) {
        if av.0 < prev_a || bv.0 < prev_b {
            return PoolIntersection::Unsorted;
        }
        if av == bv && shared.last().copied() != Some(av) {
            shared.push(av);
        }
        let adv_a = av <= bv;
        let adv_b = bv <= av;
        if adv_a {
            prev_a = av.0;
            i = i.saturating_add(1);
        }
        if adv_b {
            prev_b = bv.0;
            j = j.saturating_add(1);
        }
    }
    PoolIntersection::Sorted(shared)
}

/// Intersects two non-decreasing CSR `PoolId` adjacency slices into a deduplicated ascending list
/// without touching `RoaringBitmap::contains` or `tokens_for_pool` on non-matching pools.
///
/// Uses boundary range clipping (`[max(a[0], b[0]) ..= min(a[last], b[last])]`), exponential
/// galloping for skewed degrees or clustered factory runs, and a tight linear two-pointer scan
/// for interleaved hub slices. Falls back cleanly to [`PoolIntersection::Unsorted`] if an
/// inversion is observed.
fn intersect_sorted_pools(pools_a: &[PoolId], pools_b: &[PoolId]) -> PoolIntersection {
    let (Some(&a_first), Some(&a_last), Some(&b_first), Some(&b_last)) = (
        pools_a.first(),
        pools_a.last(),
        pools_b.first(),
        pools_b.last(),
    ) else {
        return PoolIntersection::Sorted(SmallVec::new());
    };
    if a_first > a_last || b_first > b_last {
        return PoolIntersection::Unsorted;
    }

    let lo = if a_first >= b_first { a_first } else { b_first };
    let hi = if a_last <= b_last { a_last } else { b_last };
    if lo > hi {
        return PoolIntersection::Sorted(SmallVec::new());
    }

    let a_start = if a_first < lo {
        pools_a.partition_point(|&p| p < lo)
    } else {
        0
    };
    let b_start = if b_first < lo {
        pools_b.partition_point(|&p| p < lo)
    } else {
        0
    };
    let a_end = if a_last > hi {
        pools_a.partition_point(|&p| p <= hi)
    } else {
        pools_a.len()
    };
    let b_end = if b_last > hi {
        pools_b.partition_point(|&p| p <= hi)
    } else {
        pools_b.len()
    };

    let Some(sub_a) = pools_a.get(a_start..a_end) else {
        return PoolIntersection::Sorted(SmallVec::new());
    };
    let Some(sub_b) = pools_b.get(b_start..b_end) else {
        return PoolIntersection::Sorted(SmallVec::new());
    };
    if sub_a.is_empty() || sub_b.is_empty() {
        return PoolIntersection::Sorted(SmallVec::new());
    }

    let (small, large) = if sub_a.len() <= sub_b.len() {
        (sub_a, sub_b)
    } else {
        (sub_b, sub_a)
    };
    if small.len().saturating_mul(8) <= large.len() {
        intersect_skewed_sorted(small, large)
    } else {
        intersect_balanced_sorted(sub_a, sub_b)
    }
}

/// Evaluates candidate direct pools in canonical ascending order to determine the deepest active
/// direct spot ratio between `(tok_a, tok_b)`.
fn best_direct_spot_from_pools(
    snapshot: &PoolSnapshot,
    pools: &[PoolId],
    tok_a: TokenId,
    tok_b: TokenId,
    side: AdjacencySide,
) -> Option<(U256, U256)> {
    let mut best_instant: Option<(U256, usize, U256, U256)> = None;
    let mut probed_candidates: SmallVec<[(U256, usize, PoolId); 16]> = SmallVec::new();

    for (scan_idx, &pid) in pools.iter().enumerate() {
        if !snapshot.bitmaps.active_pools.contains(pid.0) {
            continue;
        }
        let min_instant = best_instant.map_or(U256::ZERO, |(d, _, _, _)| d);
        match inspect_direct_pool_spot(snapshot, pid, tok_a, tok_b, side, min_instant) {
            Some(DirectPoolSpot::Immediate(depth_a, num_b, den_a))
                if !depth_a.is_zero()
                    && !num_b.is_zero()
                    && !den_a.is_zero()
                    && depth_a > min_instant =>
            {
                best_instant = Some((depth_a, scan_idx, num_b, den_a));
            }
            Some(DirectPoolSpot::NeedsProbe(depth_a)) if depth_a > min_instant => {
                probed_candidates.push((depth_a, scan_idx, pid));
            }
            _ => {}
        }
    }

    if probed_candidates.len() > 1 {
        probed_candidates.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    }

    for (depth_a, scan_idx, pid) in probed_candidates {
        if let Some((best_depth, best_idx, _, _)) = best_instant
            && (depth_a < best_depth || (depth_a == best_depth && scan_idx >= best_idx))
        {
            break;
        }
        if let Some((_, num_b, den_a)) =
            probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, depth_a)
            && !num_b.is_zero()
            && !den_a.is_zero()
        {
            return Some((num_b, den_a));
        }
    }

    best_instant.map(|(_, _, num_b, den_a)| (num_b, den_a))
}

/// Computes an exact integer reference clearing ratio `(num_b, den_a)` (units of `tok_b` per unit
/// of `tok_a`) from active snapshot pool reserves or `TokenMeta::base_price_hint_e18` (ZERO floats).
fn reference_clearing_ratio(
    snapshot: &PoolSnapshot,
    tok_a: TokenId,
    tok_b: TokenId,
) -> Option<(U256, U256)> {
    // Prefer deepest active direct pool between tok_a and tok_b for fair marginal spot price.
    // Both CSR adjacency slices enumerate incident pools in ascending PoolId order; when both
    // tokens are high-degree hubs, intersecting the two flat sorted `PoolId` slices isolates the
    // shared direct pools without touching `active_pools` or `tokens_for_pool` on thousands of
    // unrelated hub pools.
    if let (Some(pools_a), Some(pools_b)) = (
        snapshot.pools_for_token(tok_a),
        snapshot.pools_for_token(tok_b),
    ) {
        let direct = if pools_a.len() >= SORTED_INTERSECT_MIN_DEGREE
            && pools_b.len() >= SORTED_INTERSECT_MIN_DEGREE
        {
            match intersect_sorted_pools(pools_a, pools_b) {
                PoolIntersection::Sorted(shared) => best_direct_spot_from_pools(
                    snapshot,
                    &shared,
                    tok_a,
                    tok_b,
                    AdjacencySide::TokenA,
                ),
                PoolIntersection::Unsorted => {
                    let (pools, side) = if pools_b.len() < pools_a.len() {
                        (pools_b, AdjacencySide::TokenB)
                    } else {
                        (pools_a, AdjacencySide::TokenA)
                    };
                    best_direct_spot_from_pools(snapshot, pools, tok_a, tok_b, side)
                }
            }
        } else {
            let (pools, side) = if pools_b.len() < pools_a.len() {
                (pools_b, AdjacencySide::TokenB)
            } else {
                (pools_a, AdjacencySide::TokenA)
            };
            best_direct_spot_from_pools(snapshot, pools, tok_a, tok_b, side)
        };
        if direct.is_some() {
            return direct;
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
    min_depth_exclusive: U256,
) -> Option<DirectPoolSpot> {
    let liq = *clmm.liquidity.get(row)?;
    let depth_a = U256::from(liq);
    if depth_a <= min_depth_exclusive {
        return None;
    }
    let sqrt_p = clmm.sqrt_price_x96.get(row)?.to_u256();
    if sqrt_p.is_zero() {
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
    if idx_a == 0 && idx_b == 1 {
        Some(DirectPoolSpot::Immediate(depth_a, num_1_per_0, den_1_per_0))
    } else if idx_a == 1 && idx_b == 0 {
        Some(DirectPoolSpot::Immediate(depth_a, den_1_per_0, num_1_per_0))
    } else {
        None
    }
}

/// Inspects one direct active pool between `(tok_a, tok_b)` across all 14 protocol families,
/// returning closed-form spot ratios immediately and deferring expensive AMM round-trip probes
/// until candidates are ordered deepest-first.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive 14-family PoolKindTag direct spot-rate dispatch"
)]
fn inspect_direct_pool_spot(
    snapshot: &PoolSnapshot,
    pid: PoolId,
    tok_a: TokenId,
    tok_b: TokenId,
    side: AdjacencySide,
    min_instant_depth: U256,
) -> Option<DirectPoolSpot> {
    let tokens = snapshot.csr.tokens_for_pool(pid)?;
    let (idx_a, idx_b) = match side {
        AdjacencySide::TokenA => {
            let idx_b = tokens.iter().position(|&t| t == tok_b)?;
            let idx_a = tokens.iter().position(|&t| t == tok_a)?;
            (idx_a, idx_b)
        }
        AdjacencySide::TokenB => {
            let idx_a = tokens.iter().position(|&t| t == tok_a)?;
            let idx_b = tokens.iter().position(|&t| t == tok_b)?;
            (idx_a, idx_b)
        }
    };
    let loc = snapshot.csr.locator(pid)?;
    let row = usize::try_from(loc.row_index).ok()?;
    match loc.protocol_tag {
        PoolKindTag::UniV2 => {
            let r0 = U256::from(*snapshot.uni_v2.reserve0.get(row)?);
            let r1 = U256::from(*snapshot.uni_v2.reserve1.get(row)?);
            if idx_a == 0 && idx_b == 1 {
                Some(DirectPoolSpot::Immediate(r0, r1, r0))
            } else if idx_a == 1 && idx_b == 0 {
                Some(DirectPoolSpot::Immediate(r1, r0, r1))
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
                hpm_pool_state::SolidlyCurveKind::Volatile => {
                    Some(DirectPoolSpot::Immediate(r_a, r_b, r_a))
                }
                hpm_pool_state::SolidlyCurveKind::Stable => Some(DirectPoolSpot::NeedsProbe(r_a)),
            }
        }
        PoolKindTag::UniV3 => {
            direct_clmm_spot_ratio(&snapshot.uni_v3, row, idx_a, idx_b, min_instant_depth)
        }
        PoolKindTag::AeroCl => {
            direct_clmm_spot_ratio(&snapshot.aero_cl, row, idx_a, idx_b, min_instant_depth)
        }
        PoolKindTag::UniV4 => {
            if matches!(
                snapshot.uni_v4.hook_policy.get(row).copied(),
                Some(hpm_pool_state::HookPolicy::Denied) | None
            ) {
                return None;
            }
            direct_clmm_spot_ratio(&snapshot.uni_v4.clmm, row, idx_a, idx_b, min_instant_depth)
        }
        PoolKindTag::CurveNg => {
            let range = *snapshot.curve_ng.coin_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.curve_ng.balances.get(slot)?.to_u256();
            Some(DirectPoolSpot::NeedsProbe(bal_a))
        }
        PoolKindTag::Balancer => {
            let range = *snapshot.balancer.token_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.balancer.balances.get(slot)?.to_u256();
            Some(DirectPoolSpot::NeedsProbe(bal_a))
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
            Some(DirectPoolSpot::NeedsProbe(U256::from(raw.unsigned_abs())))
        }
        PoolKindTag::Erc4626 => {
            let asset_tok = *snapshot.erc4626.asset_token.get(row)?;
            let share_tok = *snapshot.erc4626.share_token.get(row)?;
            let assets = snapshot.erc4626.total_assets.get(row)?.to_u256();
            let supply = snapshot.erc4626.total_supply.get(row)?.to_u256();
            if tok_a == asset_tok && tok_b == share_tok {
                Some(DirectPoolSpot::Immediate(assets, supply, assets))
            } else if tok_a == share_tok && tok_b == asset_tok {
                Some(DirectPoolSpot::Immediate(supply, assets, supply))
            } else {
                None
            }
        }
        PoolKindTag::CurveCrypto => {
            let range = *snapshot.curve_crypto.coin_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.curve_crypto.balances.get(slot)?.to_u256();
            Some(DirectPoolSpot::NeedsProbe(bal_a))
        }
        PoolKindTag::GyroElliptic => {
            let range = *snapshot.gyro.token_range.get(row)?;
            let slot = usize::try_from(range.start).ok()?.checked_add(idx_a)?;
            let bal_a = snapshot.gyro.balances.get(slot)?.to_u256();
            Some(DirectPoolSpot::NeedsProbe(bal_a))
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
            Some(DirectPoolSpot::NeedsProbe(depth_a))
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
            Some(DirectPoolSpot::NeedsProbe(depth_a))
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
                Some(DirectPoolSpot::Immediate(
                    real0.max(U256::from(1u64)),
                    eff1,
                    eff0,
                ))
            } else if idx_a == 1 && idx_b == 0 && !real0.is_zero() {
                Some(DirectPoolSpot::Immediate(
                    real1.max(U256::from(1u64)),
                    eff0,
                    eff1,
                ))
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

    const TEST_WAD: u128 = 1_000_000_000_000_000_000;

    fn test_addr(tag: u32) -> alloy_primitives::Address {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x33;
        let be = tag.to_be_bytes();
        bytes[16] = be[0];
        bytes[17] = be[1];
        bytes[18] = be[2];
        bytes[19] = be[3];
        alloy_primitives::Address::new(bytes)
    }

    fn test_block() -> hpm_domain::BlockRef {
        hpm_domain::BlockRef {
            chain: Chain::Base,
            number: 63_456_538,
            hash: alloy_primitives::B256::repeat_byte(0xAA),
            parent_hash: alloy_primitives::B256::repeat_byte(0x99),
            state_root: alloy_primitives::B256::repeat_byte(0x88),
            timestamp: 1_795_000_000,
        }
    }

    fn test_pool_flags() -> hpm_pool_state::PoolFlags {
        hpm_pool_state::PoolFlags::new(
            hpm_pool_state::PoolFlags::ACTIVE
                | hpm_pool_state::PoolFlags::VERIFIED_CODEHASH
                | hpm_pool_state::PoolFlags::HOOK_SAFE,
        )
    }

    fn test_token_meta(
        addr: alloy_primitives::Address,
        decimals: u8,
        base_price_hint_e18: u128,
        custody_kind: hpm_pool_state::CustodyKind,
    ) -> hpm_pool_state::TokenMeta {
        hpm_pool_state::TokenMeta {
            address: hpm_pool_state::AddressBytes::from(addr),
            decimals,
            flags: hpm_pool_state::TokenFlags::NONE,
            custody_kind,
            base_price_hint_e18,
        }
    }

    /// Deterministic `SplitMix64` PRNG for reproducible differential tests without external crates.
    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        const fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        const fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            if bound == 0 {
                return 0;
            }
            let bound_u64 = u64::try_from(bound).unwrap_or(u64::MAX);
            usize::try_from(self.next_u64().checked_rem(bound_u64).unwrap_or(0)).unwrap_or(0)
        }
    }

    /// Inline naive reference for `reference_clearing_ratio`: uncached `pools_for_token(tok_a)`
    /// linear scan with eager probing and strict `depth_a > best_depth` tie-breaking.
    fn naive_reference_clearing_ratio(
        snapshot: &PoolSnapshot,
        tok_a: TokenId,
        tok_b: TokenId,
    ) -> Option<(U256, U256)> {
        if let Some(pools) = snapshot.pools_for_token(tok_a) {
            let mut best_ratio: Option<(U256, U256, U256)> = None;
            for &pid in pools {
                if !snapshot.bitmaps.active_pools.contains(pid.0) {
                    continue;
                }
                let spot = match inspect_direct_pool_spot(
                    snapshot,
                    pid,
                    tok_a,
                    tok_b,
                    AdjacencySide::TokenA,
                    U256::ZERO,
                ) {
                    Some(DirectPoolSpot::Immediate(d, n, den)) => Some((d, n, den)),
                    Some(DirectPoolSpot::NeedsProbe(d)) => {
                        probe_spot_ratio_for_depth(snapshot, pid, tok_a, tok_b, d)
                    }
                    None => None,
                };
                if let Some((depth_a, num_b, den_a)) = spot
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

    /// Inline naive `O(N * T)` residual trade aggregator without `HashMap` indexing.
    fn naive_aggregate_residual_trades(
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

    /// Inline naive `O(N^2)` reference for `run_cow_netting`: no bucketing, no ratio cache,
    /// no pre-filter, no indexed residual aggregation.
    fn naive_run_cow_netting(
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
        if netting == NettingMode::RouterCow {
            let mut state = CowMatchState {
                demands,
                remaining_in: &mut remaining_in,
                cow_netted_in: &mut cow_netted_in,
                cow_received_out: &mut cow_received_out,
                records: &mut records,
            };
            for i in 0..n {
                let Some(dem_i) = state.demands.get(i) else {
                    continue;
                };
                let Some(&Some((tok_a, tok_b))) = token_pairs.get(i) else {
                    continue;
                };
                if !demand_is_nettable(dem_i)
                    || state
                        .remaining_in
                        .get(i)
                        .copied()
                        .unwrap_or(U256::ZERO)
                        .is_zero()
                {
                    continue;
                }
                for j in i.saturating_add(1)..n {
                    let rem_a = state.remaining_in.get(i).copied().unwrap_or(U256::ZERO);
                    if rem_a.is_zero() {
                        break;
                    }
                    let Some(dem_j) = state.demands.get(j) else {
                        continue;
                    };
                    let Some(&Some((j_in, j_out))) = token_pairs.get(j) else {
                        continue;
                    };
                    if j_in != tok_b
                        || j_out != tok_a
                        || dem_j.custody_domain != dem_i.custody_domain
                        || !demand_is_nettable(dem_j)
                    {
                        continue;
                    }
                    let rem_b = state.remaining_in.get(j).copied().unwrap_or(U256::ZERO);
                    if rem_b.is_zero() {
                        continue;
                    }
                    let Some((rate_num_b, rate_den_a)) =
                        naive_reference_clearing_ratio(snapshot, tok_a, tok_b)
                    else {
                        continue;
                    };
                    let Some((net_a, net_b)) = compute_verified_cow_match_with_ratio(
                        rate_num_b, rate_den_a, dem_i, dem_j, rem_a, rem_b,
                    ) else {
                        continue;
                    };
                    commit_cow_match(i, j, dem_i, net_a, net_b, &mut state)?;
                }
            }
        }
        let external_trades =
            naive_aggregate_residual_trades(demands, &token_pairs, &remaining_in)?;
        Ok(CowNettingOutcome {
            records,
            cow_netted_in,
            cow_received_out,
            external_trades,
        })
    }

    /// Inline naive reference for `flow_only_residuals`.
    fn naive_flow_only_residuals(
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
                .and_then(|tid_in| {
                    Ok((tid_in, resolve_asset_token_id(snapshot, demand.token_out)?))
                })
                .ok();
            if pair.is_none() {
                absent.push(idx);
            }
            token_pairs.push(pair);
        }
        let remaining_in: Vec<U256> = demands.iter().map(|d| d.amount_in).collect();
        let trades = naive_aggregate_residual_trades(demands, &token_pairs, &remaining_in)
            .map_err(|_| {
                RoutingError::InvalidRequest("merged spend buckets of one pair overflow U256")
            })?;
        Ok(FlowOnlyResiduals { trades, absent })
    }

    enum PoolSpec {
        UniV2 {
            t0: TokenId,
            t1: TokenId,
            r0: u128,
            r1: u128,
            active: bool,
        },
        AeroV2 {
            t0: TokenId,
            t1: TokenId,
            r0: U256,
            r1: U256,
            kind: hpm_pool_state::SolidlyCurveKind,
            dec0: u8,
            dec1: u8,
            active: bool,
        },
        UniV3 {
            t0: TokenId,
            t1: TokenId,
            liquidity: u128,
            sqrt_price_x96: U256,
            active: bool,
        },
        Erc4626 {
            asset: TokenId,
            share: TokenId,
            total_assets: U256,
            total_supply: U256,
            active: bool,
        },
    }

    #[expect(
        clippy::too_many_lines,
        reason = "test helper populates multi-family PoolSnapshot SoA tables inline"
    )]
    fn build_test_snapshot(
        tokens: Vec<hpm_pool_state::TokenMeta>,
        specs: &[PoolSpec],
    ) -> PoolSnapshot {
        let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(specs.len());
        let mut locators: Vec<hpm_pool_state::PoolLocator> = Vec::with_capacity(specs.len());
        let mut uni_v2_rows = 0u32;
        let mut aero_v2_rows = 0u32;
        let mut uni_v3_rows = 0u32;
        let mut erc4626_rows = 0u32;

        for spec in specs {
            match *spec {
                PoolSpec::UniV2 { t0, t1, .. } => {
                    pairs.push([t0, t1]);
                    locators.push(hpm_pool_state::PoolLocator {
                        protocol_tag: PoolKindTag::UniV2,
                        flags: test_pool_flags(),
                        row_index: uni_v2_rows,
                    });
                    uni_v2_rows = uni_v2_rows.saturating_add(1);
                }
                PoolSpec::AeroV2 { t0, t1, .. } => {
                    pairs.push([t0, t1]);
                    locators.push(hpm_pool_state::PoolLocator {
                        protocol_tag: PoolKindTag::AeroV2,
                        flags: test_pool_flags(),
                        row_index: aero_v2_rows,
                    });
                    aero_v2_rows = aero_v2_rows.saturating_add(1);
                }
                PoolSpec::UniV3 { t0, t1, .. } => {
                    pairs.push([t0, t1]);
                    locators.push(hpm_pool_state::PoolLocator {
                        protocol_tag: PoolKindTag::UniV3,
                        flags: test_pool_flags(),
                        row_index: uni_v3_rows,
                    });
                    uni_v3_rows = uni_v3_rows.saturating_add(1);
                }
                PoolSpec::Erc4626 { asset, share, .. } => {
                    pairs.push([asset, share]);
                    locators.push(hpm_pool_state::PoolLocator {
                        protocol_tag: PoolKindTag::Erc4626,
                        flags: test_pool_flags(),
                        row_index: erc4626_rows,
                    });
                    erc4626_rows = erc4626_rows.saturating_add(1);
                }
            }
        }

        let num_tokens = u32::try_from(tokens.len()).expect("token count fits u32");
        let slices: Vec<&[TokenId]> = pairs.iter().map(AsRef::as_ref).collect();
        let csr =
            hpm_pool_state::PoolGraphCsr::build(num_tokens, &slices, locators).expect("build CSR");
        let mut bitmaps = hpm_pool_state::PoolBitmaps::from_csr(&csr);

        let mut snap = PoolSnapshot::new(
            hpm_pool_state::PoolSnapshotHeader::from_block_ref(test_block()),
            tokens,
            csr,
            hpm_pool_state::PoolBitmaps::default(),
        );

        for (pid_usize, spec) in specs.iter().enumerate() {
            let pid_u32 = u32::try_from(pid_usize).expect("pool count fits u32");
            let pid = PoolId(pid_u32);
            let addr = hpm_pool_state::AddressBytes::from(test_addr(pid_u32.saturating_add(1000)));
            let is_active = match *spec {
                PoolSpec::UniV2 { active, .. }
                | PoolSpec::AeroV2 { active, .. }
                | PoolSpec::UniV3 { active, .. }
                | PoolSpec::Erc4626 { active, .. } => active,
            };
            if !is_active {
                bitmaps.active_pools.remove(pid_u32);
            }
            match *spec {
                PoolSpec::UniV2 { r0, r1, .. } => {
                    snap.uni_v2.pool_ids.push(pid);
                    snap.uni_v2.addresses.push(addr);
                    snap.uni_v2.reserve0.push(r0);
                    snap.uni_v2.reserve1.push(r1);
                    snap.uni_v2.fee_bps.push(30);
                    snap.uni_v2.gas_overhead.push(95_000);
                }
                PoolSpec::AeroV2 {
                    r0,
                    r1,
                    kind,
                    dec0,
                    dec1,
                    ..
                } => {
                    snap.aero_v2.pool_ids.push(pid);
                    snap.aero_v2.addresses.push(addr);
                    snap.aero_v2.curve_kind.push(kind);
                    snap.aero_v2
                        .reserve0
                        .push(hpm_pool_state::U256Bytes::from(r0));
                    snap.aero_v2
                        .reserve1
                        .push(hpm_pool_state::U256Bytes::from(r1));
                    snap.aero_v2
                        .dec0_scale
                        .push(hpm_pool_state::U256Bytes::from(
                            pow10_u256(dec0).expect("dec0"),
                        ));
                    snap.aero_v2
                        .dec1_scale
                        .push(hpm_pool_state::U256Bytes::from(
                            pow10_u256(dec1).expect("dec1"),
                        ));
                    snap.aero_v2.fee_ppm.push(400);
                }
                PoolSpec::UniV3 {
                    liquidity,
                    sqrt_price_x96,
                    ..
                } => {
                    snap.uni_v3.pool_ids.push(pid);
                    snap.uni_v3.addresses.push(addr);
                    snap.uni_v3
                        .sqrt_price_x96
                        .push(hpm_pool_state::U256Bytes::from(sqrt_price_x96));
                    snap.uni_v3.tick.push(0);
                    snap.uni_v3.liquidity.push(liquidity);
                    snap.uni_v3.fee_ppm.push(3_000);
                    snap.uni_v3.tick_spacing.push(60);
                    snap.uni_v3
                        .tick_page_range
                        .push(hpm_pool_state::RangeU32 { start: 0, len: 0 });
                    snap.uni_v3
                        .hydrated_word_bounds
                        .push(hpm_pool_state::TickWordCoverage::None);
                }
                PoolSpec::Erc4626 {
                    asset,
                    share,
                    total_assets,
                    total_supply,
                    ..
                } => {
                    snap.erc4626.pool_ids.push(pid);
                    snap.erc4626.vault_addresses.push(addr);
                    snap.erc4626.asset_token.push(asset);
                    snap.erc4626.share_token.push(share);
                    snap.erc4626
                        .total_assets
                        .push(hpm_pool_state::U256Bytes::from(total_assets));
                    snap.erc4626
                        .total_supply
                        .push(hpm_pool_state::U256Bytes::from(total_supply));
                    snap.erc4626
                        .max_deposit
                        .push(hpm_pool_state::U256Bytes::from(U256::MAX));
                    snap.erc4626
                        .max_redeem
                        .push(hpm_pool_state::U256Bytes::from(U256::MAX));
                    snap.erc4626.entry_fee_bps.push(0);
                    snap.erc4626.exit_fee_bps.push(0);
                    snap.erc4626
                        .pause_state
                        .push(hpm_pool_state::VaultPauseState::Active);
                }
            }
        }

        snap.bitmaps = bitmaps;
        snap
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained multi-pool fixture covering all clearing-ratio tie-break cases"
    )]
    fn clearing_ratio_tie_breaking_and_asymmetry_match_naive_bit_for_bit() {
        use hpm_pool_state::{CustodyKind, SolidlyCurveKind};

        // 8 tokens:
        //   0: hub (18 dec, $1) with many background pools so deg(0) >> deg(k)
        //   1: instant-before-probed equal-depth tie with 0
        //   2: probed-before-instant equal-depth tie with 0
        //   3: failing-probed (depth_a = 500 <= probe=1000) before instant with 0
        //   4: two probed AeroV2-Stable pools tied on depth_a with distinct ratios
        //   5: zero-liquidity / inactive pools only -> falls back to 6-dec price hint
        //   6: zero-price-hint & no pools -> None
        //   7: asymmetric depth winner between (0, 7) and (7, 0)
        let tokens = vec![
            test_token_meta(test_addr(1), 18, TEST_WAD, CustodyKind::FungibleErc20),
            test_token_meta(test_addr(2), 18, TEST_WAD, CustodyKind::FungibleErc20),
            test_token_meta(test_addr(3), 18, TEST_WAD, CustodyKind::FungibleErc20),
            test_token_meta(test_addr(4), 18, TEST_WAD, CustodyKind::FungibleErc20),
            test_token_meta(test_addr(5), 18, TEST_WAD, CustodyKind::FungibleErc20),
            test_token_meta(
                test_addr(6),
                6,
                2u128.saturating_mul(TEST_WAD),
                CustodyKind::FungibleErc20,
            ),
            test_token_meta(test_addr(7), 18, 0, CustodyKind::FungibleErc20),
            test_token_meta(test_addr(8), 18, TEST_WAD, CustodyKind::FungibleErc20),
        ];

        let tied_depth_u128 = 500_000u128.saturating_mul(TEST_WAD);
        let tied_depth = U256::from(tied_depth_u128);
        let specs = vec![
            // Pair (0, 1): UniV2 (instant) BEFORE AeroV2-Stable (probed) at identical depth_a.
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(1),
                r0: tied_depth_u128,
                r1: 250_000u128.saturating_mul(TEST_WAD),
                active: true,
            },
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(1),
                r0: tied_depth,
                r1: U256::from(400_000u128.saturating_mul(TEST_WAD)),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
            // Pair (0, 2): AeroV2-Stable (probed) BEFORE UniV2 (instant) at identical depth_a.
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(2),
                r0: tied_depth,
                r1: U256::from(100_000u128.saturating_mul(TEST_WAD)),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(2),
                r0: tied_depth_u128,
                r1: 900_000u128.saturating_mul(TEST_WAD),
                active: true,
            },
            // Pair (0, 3): Failing probed pool (depth = 500 < min probe 1000) BEFORE instant pool
            // at equal/smaller depth, plus an inactive deeper pool.
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(3),
                r0: U256::from(500u64),
                r1: U256::from(500u64),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(3),
                r0: 400,
                r1: 1_200,
                active: true,
            },
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(3),
                r0: tied_depth_u128,
                r1: tied_depth_u128,
                active: false,
            },
            // Pair (0, 4): Two probed AeroV2-Stable pools at identical depth_a, distinct r1.
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(4),
                r0: tied_depth,
                r1: U256::from(120_000u128.saturating_mul(TEST_WAD)),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(4),
                r0: tied_depth,
                r1: U256::from(480_000u128.saturating_mul(TEST_WAD)),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
            // Pair (0, 5): Zero-reserve active pool + inactive pool -> falls back to price hint.
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(5),
                r0: 0,
                r1: 100_000,
                active: true,
            },
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(5),
                r0: 100_000,
                r1: 100_000,
                active: false,
            },
            // Pair (0, 7): Pool A deeper in tok 0, Pool B deeper in tok 7 -> directional asymmetry!
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(7),
                r0: 1_000_000u128.saturating_mul(TEST_WAD),
                r1: 200_000u128.saturating_mul(TEST_WAD),
                active: true,
            },
            PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(7),
                r0: 400_000u128.saturating_mul(TEST_WAD),
                r1: 900_000u128.saturating_mul(TEST_WAD),
                active: true,
            },
        ];

        let snap = build_test_snapshot(tokens, &specs);
        let mut cache = ClearingRatioCache::new();

        // Check every ordered pair (a, b) including reverse directions (exercises both deg(a)<deg(b)
        // and deg(a)>deg(b) plus ordered cache entries).
        for a in 0u32..8 {
            for b in 0u32..8 {
                if a == b {
                    continue;
                }
                let ta = TokenId(a);
                let tb = TokenId(b);
                let expected = naive_reference_clearing_ratio(&snap, ta, tb);
                let actual = reference_clearing_ratio(&snap, ta, tb);
                let cached = cache.get_or_compute(&snap, ta, tb);
                let cached_hit = cache.get_or_compute(&snap, ta, tb);
                assert_eq!(
                    actual, expected,
                    "reference_clearing_ratio mismatch on ({a}, {b})"
                );
                assert_eq!(
                    cached, expected,
                    "ClearingRatioCache miss mismatch on ({a}, {b})"
                );
                assert_eq!(
                    cached_hit, expected,
                    "ClearingRatioCache hit mismatch on ({a}, {b})"
                );
            }
        }

        // Verify directional asymmetry was preserved: (0, 7) picks Pool A (1:5), (7, 0) picks Pool B (4:9).
        let fwd = reference_clearing_ratio(&snap, TokenId(0), TokenId(7))
            .expect("pair (0, 7) has active pools");
        let rev = reference_clearing_ratio(&snap, TokenId(7), TokenId(0))
            .expect("pair (7, 0) has active pools");
        assert_ne!(
            (fwd.0, fwd.1),
            (rev.1, rev.0),
            "directional clearing ratios must not be assumed exact inverses"
        );
        assert!(
            reference_clearing_ratio(&snap, TokenId(0), TokenId(6)).is_none(),
            "zero-hint token without active direct pool must yield None"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained fixture covering small/bucketed thresholds, domains, and rounding"
    )]
    fn cow_netting_exact_parity_across_thresholds_domains_partial_fills_and_rounding() {
        use hpm_pool_state::{CustodyKind, SolidlyCurveKind};

        // 12 tokens including Address::ZERO (for Native vs Erc20(ZERO) same-TokenId check) and
        // a zero-hint token with no pool (for missing-ratio check).
        let mut tokens = Vec::with_capacity(12);
        let mut assets = Vec::with_capacity(12);
        tokens.push(test_token_meta(
            alloy_primitives::Address::ZERO,
            18,
            TEST_WAD,
            CustodyKind::Native,
        ));
        assets.push(AssetId::native(Chain::Base));
        for idx in 1u32..11 {
            let addr = test_addr(idx.saturating_add(10));
            let dec = if idx.checked_rem(3) == Some(0) { 6 } else { 18 };
            tokens.push(test_token_meta(
                addr,
                dec,
                u128::from(idx).saturating_mul(TEST_WAD),
                CustodyKind::FungibleErc20,
            ));
            assets.push(AssetId::erc20(Chain::Base, addr));
        }
        // Token 11: zero price hint, no pools -> None clearing ratio.
        let addr_no_ratio = test_addr(99);
        tokens.push(test_token_meta(
            addr_no_ratio,
            18,
            0,
            CustodyKind::FungibleErc20,
        ));
        assets.push(AssetId::erc20(Chain::Base, addr_no_ratio));

        // Build pools including a small-integer (rate_num_b=10, rate_den_a=3) UniV2 pool on (1, 2)
        // to exercise floor rounding where dem_j passes even though rate_den/rate_num < min_j/amt_j!
        let mut specs = vec![
            PoolSpec::UniV2 {
                t0: TokenId(1),
                t1: TokenId(2),
                r0: 3,
                r1: 10,
                active: true,
            },
            PoolSpec::AeroV2 {
                t0: TokenId(0),
                t1: TokenId(1),
                r0: U256::from(800_000u128.saturating_mul(TEST_WAD)),
                r1: U256::from(200_000u128.saturating_mul(TEST_WAD)),
                kind: SolidlyCurveKind::Stable,
                dec0: 18,
                dec1: 18,
                active: true,
            },
        ];
        // Add direct pools across 20+ ordered pairs to force ClearingRatioCache overflow (> 16),
        // keeping the small-integer 3:10 pool as the sole pool on (1, 2).
        for a in 0u32..10 {
            let b = a.saturating_add(1);
            if a != 1 {
                specs.push(PoolSpec::UniV2 {
                    t0: TokenId(a),
                    t1: TokenId(b),
                    r0: u128::from(a.saturating_add(5)).saturating_mul(10_000),
                    r1: u128::from(b.saturating_add(7)).saturating_mul(10_000),
                    active: true,
                });
            }
            if a < 8 {
                specs.push(PoolSpec::UniV2 {
                    t0: TokenId(a),
                    t1: TokenId(a.saturating_add(2)),
                    r0: 50_000,
                    r1: 75_000,
                    active: true,
                });
            }
        }
        let snap = build_test_snapshot(tokens, &specs);

        let dom_a = [0x11u8; 32];
        let dom_b = [0x22u8; 32];
        let dom_zero = [0u8; 32];
        let chk_ok = CheckpointAttestation::NotSensitive;
        let chk_comm1 = CheckpointAttestation::PreservedWithCommitment {
            proof_commitment: [0x55u8; 32],
        };
        let chk_comm2 = CheckpointAttestation::PreservedWithCommitment {
            proof_commitment: [0x66u8; 32],
        };
        let chk_zero = CheckpointAttestation::PreservedWithCommitment {
            proof_commitment: [0u8; 32],
        };
        let chk_unp = CheckpointAttestation::Unpreserved;

        let asset = |i: usize| *assets.get(i).expect("valid test asset index");

        // Targeted fixture including:
        // - Small-integer j-rounding edge case on (1, 2): rate = 10/3, net_a=1, net_b=3,
        //   dem_j has min_amount_out/amount_in = 31/100 > 3/10, yet ceil(31*3/100) = 1 <= net_a!
        // - Exact equality boundary on dem_i (`rate_num_b * amt_i == min_i * rate_den_a`).
        // - Mid-bucket unlinking: first j is tight (stays in bucket), middle j's exhaust and unlink,
        //   last j partially fills.
        // - Native vs Erc20(ZERO) resolving to identical TokenId(0).
        // - Mixed SpendBucket + CoverDeficit on the same pair.
        // - Multi-domain, zero-domain, unpreserved/zero-commitment checkpoints, missing-ratio pair.
        let erc20_zero = AssetId::erc20(Chain::Base, alloy_primitives::Address::ZERO);
        let mut demands: Vec<TokenDemand> = vec![
            // Small-integer j-rounding case:
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(2),
                amount_in: U256::from(1u64),
                min_amount_out: U256::from(3u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(2),
                token_out: asset(1),
                amount_in: U256::from(100u64),
                min_amount_out: U256::from(31u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            // Mid-bucket unlinking setup on (0, 1):
            // j0 is tight (never matches), j1 & j2 exhaust, j3 partially fills!
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: asset(1),
                amount_in: U256::from(5_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_comm1,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(2_000u64),
                min_amount_out: U256::from(9_999_999u64), // stays live in bucket head!
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_comm2,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(500u64),
                min_amount_out: U256::from(1u64), // exhausts and unlinks from middle
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_comm1,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(700u64),
                min_amount_out: U256::from(1u64), // exhausts and unlinks from middle
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_comm2,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(50_000u64),
                min_amount_out: U256::from(1u64), // partially fills and remains live
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            // Second i on (0, 1) must jump directly past unlinked j1/j2 and hit j3!
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: asset(1),
                amount_in: U256::from(2_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            // Same-TokenId pathological pair: Native vs Erc20(ZERO).
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: erc20_zero,
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_b,
                checkpoint: chk_ok,
            },
            TokenDemand {
                position_id: None,
                token_in: erc20_zero,
                token_out: asset(0),
                amount_in: U256::from(500u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_b,
                checkpoint: chk_ok,
            },
            // Non-nettable controls: zero domain, Unpreserved, zero commitment, CoverDeficit, missing ratio.
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: asset(1),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_zero,
                checkpoint: chk_ok,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_unp,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(1),
                token_out: asset(0),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_zero,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: asset(1),
                amount_in: U256::from(1_500u64),
                min_amount_out: U256::from(100u64),
                kind: SwapDemandKind::CoverDeficit {
                    amount_out: U256::from(100u64),
                },
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(0),
                token_out: asset(11),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
            TokenDemand {
                position_id: None,
                token_in: asset(11),
                token_out: asset(0),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom_a,
                checkpoint: chk_ok,
            },
        ];

        // First verify the small-N path (n = 16 <= COW_BUCKET_THRESHOLD).
        let small_actual =
            run_cow_netting(&snap, &demands, NettingMode::RouterCow).expect("small optimized");
        let small_expected =
            naive_run_cow_netting(&snap, &demands, NettingMode::RouterCow).expect("small naive");
        assert_eq!(
            small_actual, small_expected,
            "small-N CoW netting must match naive reference bit-for-bit"
        );
        assert!(
            small_actual
                .records
                .iter()
                .any(|r| r.demand_a_index == 0 && r.demand_b_index == 1),
            "small-integer j-rounding edge case (0, 1) must clear"
        );

        // Extend past COW_BUCKET_THRESHOLD (32), RESIDUAL_INDEX_THRESHOLD (24), and
        // SMALL_RATIO_CACHE_CAP (16) by adding opposing demands across 20+ ordered pairs.
        for a in 0usize..10 {
            let b = a.saturating_add(1);
            let dom = if a.checked_rem(2) == Some(0) {
                dom_a
            } else {
                dom_b
            };
            demands.push(TokenDemand {
                position_id: None,
                token_in: asset(a),
                token_out: asset(b),
                amount_in: U256::from(4_000u64.saturating_add(u64::try_from(a).unwrap_or(0))),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom,
                checkpoint: chk_ok,
            });
            demands.push(TokenDemand {
                position_id: None,
                token_in: asset(b),
                token_out: asset(a),
                amount_in: U256::from(2_500u64.saturating_add(u64::try_from(b).unwrap_or(0))),
                min_amount_out: U256::from(1u64),
                kind: SwapDemandKind::SpendBucket,
                custody_domain: dom,
                checkpoint: chk_ok,
            });
            if a < 8 {
                let c = a.saturating_add(2);
                demands.push(TokenDemand {
                    position_id: None,
                    token_in: asset(a),
                    token_out: asset(c),
                    amount_in: U256::from(1_200u64),
                    min_amount_out: U256::from(99_999u64), // tight i
                    kind: SwapDemandKind::SpendBucket,
                    custody_domain: dom,
                    checkpoint: chk_ok,
                });
                demands.push(TokenDemand {
                    position_id: None,
                    token_in: asset(c),
                    token_out: asset(a),
                    amount_in: U256::from(1_200u64),
                    min_amount_out: U256::from(1u64),
                    kind: SwapDemandKind::SpendBucket,
                    custody_domain: dom,
                    checkpoint: chk_ok,
                });
                demands.push(TokenDemand {
                    position_id: None,
                    token_in: asset(a),
                    token_out: asset(c),
                    amount_in: U256::from(800u64),
                    min_amount_out: U256::from(10u64),
                    kind: SwapDemandKind::CoverDeficit {
                        amount_out: U256::from(10u64),
                    },
                    custody_domain: dom,
                    checkpoint: chk_ok,
                });
            }
        }
        assert!(
            demands.len() > COW_BUCKET_THRESHOLD,
            "extended fixture must exercise bucketed matcher and ratio cache overflow"
        );

        let large_actual =
            run_cow_netting(&snap, &demands, NettingMode::RouterCow).expect("large optimized");
        let large_expected =
            naive_run_cow_netting(&snap, &demands, NettingMode::RouterCow).expect("large naive");
        assert_eq!(
            large_actual, large_expected,
            "bucketed CoW netting must match naive reference bit-for-bit"
        );

        let flow_actual =
            run_cow_netting(&snap, &demands, NettingMode::FlowOnly).expect("flow optimized");
        let flow_expected =
            naive_run_cow_netting(&snap, &demands, NettingMode::FlowOnly).expect("flow naive");
        assert_eq!(
            flow_actual, flow_expected,
            "FlowOnly mode must match naive reference bit-for-bit"
        );

        // Append absent-token demands for flow_only_residuals parity check.
        let missing_asset = AssetId::erc20(Chain::Base, test_addr(777));
        let mut with_absent = demands;
        with_absent.push(TokenDemand::simple(
            asset(0),
            missing_asset,
            U256::from(500u64),
            U256::from(1u64),
        ));
        with_absent.push(TokenDemand::simple(
            missing_asset,
            asset(1),
            U256::from(500u64),
            U256::from(1u64),
        ));
        let res_actual = flow_only_residuals(&snap, &with_absent).expect("residuals optimized");
        let res_expected = naive_flow_only_residuals(&snap, &with_absent).expect("residuals naive");
        assert_eq!(
            res_actual, res_expected,
            "flow_only_residuals must match naive reference bit-for-bit"
        );
    }

    const MAX_TEST_WORKERS: usize = 16;

    fn run_indexed_parallel<T: Sync>(
        items: &[T],
        check: impl Fn(usize, &T) -> Result<(), String> + Sync,
    ) {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::num::NonZeroUsize;
        use std::thread;

        let workers = thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_TEST_WORKERS)
            .min(items.len().max(1));
        if workers <= 1 {
            for (idx, item) in items.iter().enumerate() {
                let res = check(idx, item);
                assert!(res.is_ok(), "{res:?}");
            }
            return;
        }
        let next = AtomicUsize::new(0);
        let check_ref = &check;
        let failures: Vec<String> = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next;
                handles.push(scope.spawn(move || {
                    let mut local_err = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(idx) else {
                            break;
                        };
                        if let Err(msg) = check_ref(idx, item) {
                            local_err.push(msg);
                            break;
                        }
                    }
                    local_err
                }));
            }
            handles
                .into_iter()
                .flat_map(|h| {
                    h.join()
                        .unwrap_or_else(|_| vec!["worker panicked".to_owned()])
                })
                .collect()
        });
        assert!(
            failures.is_empty(),
            "{}",
            failures
                .first()
                .map_or("parallel check failed", String::as_str)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "seeded 40-trial differential fuzz fixture across pool families and demand modes"
    )]
    fn randomized_differential_parity_against_naive_reference() {
        use hpm_pool_state::{CustodyKind, SolidlyCurveKind};

        struct DiffTrial {
            num_tokens: usize,
            tokens: Vec<hpm_pool_state::TokenMeta>,
            specs: Vec<PoolSpec>,
            first_asset: AssetId,
            demands: Vec<TokenDemand>,
        }

        let mut rng = SplitMix64::new(0xC0DE_5EED_2026_0001);
        let domains = [[0u8; 32], [0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
        let checkpoints = [
            CheckpointAttestation::NotSensitive,
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: [0xA1u8; 32],
            },
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: [0xB2u8; 32],
            },
            CheckpointAttestation::PreservedWithCommitment {
                proof_commitment: [0u8; 32],
            },
            CheckpointAttestation::Unpreserved,
        ];

        let mut trials = Vec::with_capacity(40);
        for trial in 0usize..40 {
            let num_tokens = 4usize.saturating_add(rng.next_usize(10)); // 4..13 tokens
            let mut tokens = Vec::with_capacity(num_tokens);
            let mut assets = Vec::with_capacity(num_tokens);
            for t in 0..num_tokens {
                let tag = u32::try_from(
                    trial
                        .saturating_mul(100)
                        .saturating_add(t)
                        .saturating_add(1),
                )
                .unwrap_or(1);
                let addr = test_addr(tag);
                let decimals = match rng.next_usize(3) {
                    0 => 6,
                    1 => 8,
                    _ => 18,
                };
                // 20% chance of zero price hint to exercise missing-ratio fallback.
                let hint = if rng.next_usize(5) == 0 {
                    0
                } else {
                    u128::from(
                        rng.next_u64()
                            .checked_rem(5_000)
                            .unwrap_or(0)
                            .saturating_add(1),
                    )
                    .saturating_mul(1_000_000_000_000_000)
                };
                tokens.push(test_token_meta(
                    addr,
                    decimals,
                    hint,
                    CustodyKind::FungibleErc20,
                ));
                assets.push(AssetId::erc20(Chain::Base, addr));
            }

            let num_pools = rng.next_usize(36);
            let mut specs = Vec::with_capacity(num_pools);
            // Shared depth ladder so equal-depth ties occur frequently between instant & probed pools.
            let depth_ladder: [u128; 5] = [
                0,
                500,
                100_000u128.saturating_mul(TEST_WAD),
                500_000u128.saturating_mul(TEST_WAD),
                1_000_000u128.saturating_mul(TEST_WAD),
            ];
            for _ in 0..num_pools {
                let a = rng.next_usize(num_tokens);
                let mut b = rng.next_usize(num_tokens.saturating_sub(1));
                if b >= a {
                    b = b.saturating_add(1);
                }
                let t0 = TokenId(u32::try_from(a).unwrap_or(0));
                let t1 = TokenId(u32::try_from(b).unwrap_or(1));
                let active = rng.next_usize(6) != 0;
                let r0_base = *depth_ladder
                    .get(rng.next_usize(depth_ladder.len()))
                    .unwrap_or(&0);
                let r1_mult =
                    u128::from(rng.next_u64().checked_rem(9).unwrap_or(0).saturating_add(1));
                let r1_base = r0_base.checked_div(3).unwrap_or(0).saturating_mul(r1_mult);
                match rng.next_usize(5) {
                    0 => specs.push(PoolSpec::UniV2 {
                        t0,
                        t1,
                        r0: r0_base,
                        r1: r1_base,
                        active,
                    }),
                    1 => specs.push(PoolSpec::AeroV2 {
                        t0,
                        t1,
                        r0: U256::from(r0_base),
                        r1: U256::from(r1_base),
                        kind: SolidlyCurveKind::Volatile,
                        dec0: 18,
                        dec1: 18,
                        active,
                    }),
                    2 => {
                        let dec0 = tokens.get(a).map_or(18, |m| m.decimals);
                        let dec1 = tokens.get(b).map_or(18, |m| m.decimals);
                        specs.push(PoolSpec::AeroV2 {
                            t0,
                            t1,
                            r0: U256::from(r0_base),
                            r1: U256::from(r1_base),
                            kind: SolidlyCurveKind::Stable,
                            dec0,
                            dec1,
                            active,
                        });
                    }
                    3 => {
                        let sqrt_p = U256::from(1u128 << 96)
                            .saturating_mul(U256::from(rng.next_usize(4).saturating_add(1)))
                            .checked_div(U256::from(2u64))
                            .unwrap_or_else(|| U256::from(1u128 << 96));
                        specs.push(PoolSpec::UniV3 {
                            t0,
                            t1,
                            liquidity: r0_base,
                            sqrt_price_x96: sqrt_p,
                            active,
                        });
                    }
                    _ => specs.push(PoolSpec::Erc4626 {
                        asset: t0,
                        share: t1,
                        total_assets: U256::from(r0_base),
                        total_supply: U256::from(r1_base),
                        active,
                    }),
                }
            }

            // 2. Alternate small (1..=32) and large (33..=128) demand batches across thresholds.
            let num_demands = if trial.checked_rem(2) == Some(0) {
                1usize.saturating_add(rng.next_usize(32))
            } else {
                33usize.saturating_add(rng.next_usize(96))
            };
            let mut demands = Vec::with_capacity(num_demands);
            for _ in 0..num_demands {
                let a = rng.next_usize(num_tokens);
                let mut b = rng.next_usize(num_tokens.saturating_sub(1));
                if b >= a {
                    b = b.saturating_add(1);
                }
                let tin = *assets.get(a).expect("asset a");
                let tout = *assets.get(b).expect("asset b");
                let amount_in = match rng.next_usize(4) {
                    0 => U256::from(
                        rng.next_u64()
                            .checked_rem(25)
                            .unwrap_or(0)
                            .saturating_add(1),
                    ),
                    1 => U256::from(
                        rng.next_u64()
                            .checked_rem(50_000)
                            .unwrap_or(0)
                            .saturating_add(1),
                    ),
                    _ => U256::from(
                        u128::from(
                            rng.next_u64()
                                .checked_rem(500)
                                .unwrap_or(0)
                                .saturating_add(1),
                        )
                        .saturating_mul(TEST_WAD),
                    ),
                };
                // Mix loose, mid, and tight min_amount_out to test partial fills & rejections.
                let min_amount_out = match rng.next_usize(5) {
                    0 => U256::ZERO,
                    1 => U256::from(1u64),
                    2 => amount_in
                        .checked_div(U256::from(4u64))
                        .unwrap_or(U256::ZERO),
                    3 => amount_in,
                    _ => amount_in.saturating_mul(U256::from(5u64)),
                };
                let kind = if rng.next_usize(6) == 0 {
                    SwapDemandKind::CoverDeficit {
                        amount_out: U256::from(
                            rng.next_u64()
                                .checked_rem(1_000)
                                .unwrap_or(0)
                                .saturating_add(1),
                        ),
                    }
                } else {
                    SwapDemandKind::SpendBucket
                };
                let custody_domain = *domains
                    .get(rng.next_usize(domains.len()))
                    .unwrap_or(&[0u8; 32]);
                let checkpoint = *checkpoints
                    .get(rng.next_usize(checkpoints.len()))
                    .unwrap_or(&CheckpointAttestation::NotSensitive);
                demands.push(TokenDemand {
                    position_id: None,
                    token_in: tin,
                    token_out: tout,
                    amount_in,
                    min_amount_out,
                    kind,
                    custody_domain,
                    checkpoint,
                });
            }

            trials.push(DiffTrial {
                num_tokens,
                tokens,
                specs,
                first_asset: *assets.first().expect("asset 0"),
                demands,
            });
        }

        run_indexed_parallel(&trials, |trial, t| {
            let snap = build_test_snapshot(t.tokens.clone(), &t.specs);

            // 1. Exact clearing-ratio parity across all ordered token pairs.
            for a in 0..t.num_tokens {
                for b in 0..t.num_tokens {
                    if a == b {
                        continue;
                    }
                    let ta = TokenId(u32::try_from(a).unwrap_or(0));
                    let tb = TokenId(u32::try_from(b).unwrap_or(0));
                    let opt = reference_clearing_ratio(&snap, ta, tb);
                    let expected = naive_reference_clearing_ratio(&snap, ta, tb);
                    if opt != expected {
                        return Err(format!(
                            "trial {trial}: clearing ratio mismatch on ({a}, {b}): opt={opt:?} expected={expected:?}"
                        ));
                    }
                }
            }

            let num_demands = t.demands.len();
            let opt_cow = run_cow_netting(&snap, &t.demands, NettingMode::RouterCow)
                .map_err(|e| format!("trial {trial}: opt RouterCow err {e}"))?;
            let ref_cow = naive_run_cow_netting(&snap, &t.demands, NettingMode::RouterCow)
                .map_err(|e| format!("trial {trial}: naive RouterCow err {e}"))?;
            if opt_cow != ref_cow {
                return Err(format!(
                    "trial {trial} (n={num_demands}): RouterCow mismatch against naive reference"
                ));
            }

            let opt_flow = run_cow_netting(&snap, &t.demands, NettingMode::FlowOnly)
                .map_err(|e| format!("trial {trial}: opt FlowOnly err {e}"))?;
            let ref_flow = naive_run_cow_netting(&snap, &t.demands, NettingMode::FlowOnly)
                .map_err(|e| format!("trial {trial}: naive FlowOnly err {e}"))?;
            if opt_flow != ref_flow {
                return Err(format!(
                    "trial {trial} (n={num_demands}): FlowOnly mismatch against naive reference"
                ));
            }

            // Inject an absent token demand and check flow_only_residuals parity too.
            let missing = AssetId::erc20(Chain::Base, test_addr(999_999));
            let mut demands_absent = t.demands.clone();
            demands_absent.push(TokenDemand::simple(
                t.first_asset,
                missing,
                U256::from(123u64),
                U256::from(1u64),
            ));
            let opt_res = flow_only_residuals(&snap, &demands_absent)
                .map_err(|e| format!("trial {trial}: opt residuals err {e}"))?;
            let ref_res = naive_flow_only_residuals(&snap, &demands_absent)
                .map_err(|e| format!("trial {trial}: naive residuals err {e}"))?;
            if opt_res != ref_res {
                return Err(format!(
                    "trial {trial} (n={num_demands}): flow_only_residuals mismatch against naive reference"
                ));
            }
            Ok(())
        });
    }

    fn build_weth_usdc_test_fixture() -> (PoolSnapshot, AssetId, AssetId) {
        let weth_addr = test_addr(701);
        let usdc_addr = test_addr(702);
        let weth = AssetId::erc20(Chain::Base, weth_addr);
        let usdc = AssetId::erc20(Chain::Base, usdc_addr);
        let tokens = vec![
            test_token_meta(
                weth_addr,
                18,
                3_000u128.saturating_mul(TEST_WAD),
                hpm_pool_state::CustodyKind::FungibleErc20,
            ),
            test_token_meta(
                usdc_addr,
                6,
                TEST_WAD,
                hpm_pool_state::CustodyKind::FungibleErc20,
            ),
        ];
        // 1,000 WETH <-> 3,000,000 USDC -> spot 1 WETH = 3,000 USDC.
        let snap = build_test_snapshot(
            tokens,
            &[PoolSpec::UniV2 {
                t0: TokenId(0),
                t1: TokenId(1),
                r0: 1_000u128.saturating_mul(TEST_WAD),
                r1: 3_000_000_000_000u128,
                active: true,
            }],
        );
        (snap, weth, usdc)
    }

    #[test]
    fn bucket_pruning_decimal_dust_and_rounding_windfalls_match_naive() {
        let (snap, weth, usdc) = build_weth_usdc_test_fixture();
        let domain = [0x42u8; 32];
        let mk = |tin, tout, amt: U256, min_out: U256| TokenDemand {
            position_id: None,
            token_in: tin,
            token_out: tout,
            amount_in: amt,
            min_amount_out: min_out,
            custody_domain: domain,
            checkpoint: CheckpointAttestation::NotSensitive,
            kind: SwapDemandKind::SpendBucket,
        };

        let mut dust_demands = Vec::with_capacity(120);
        for k in 0..120u64 {
            if k % 2 == 0 {
                dust_demands.push(mk(
                    usdc,
                    weth,
                    U256::from(1_000_000_000u64.saturating_add(k.saturating_mul(13))),
                    U256::from(1u64),
                ));
            } else {
                dust_demands.push(mk(
                    weth,
                    usdc,
                    U256::from(
                        333_333_333_333_333_333u128
                            .saturating_add(u128::from(k).saturating_mul(17)),
                    ),
                    U256::from(1u64),
                ));
            }
        }
        assert_eq!(
            run_cow_netting(&snap, &dust_demands, NettingMode::RouterCow).expect("opt dust"),
            naive_run_cow_netting(&snap, &dust_demands, NettingMode::RouterCow).expect("ref dust"),
            "USDC<->WETH dust portfolio must match naive bit-for-bit"
        );

        // Adversarial mid-scan `rem_a` shrink into `<= a_max` and parked `rem_b` shrink into `<= b_max`.
        let mut adv = Vec::with_capacity(64);
        adv.push(mk(weth, usdc, U256::from(TEST_WAD), U256::from(1u64)));
        for _ in 0..20 {
            adv.push(mk(
                usdc,
                weth,
                U256::from(3_000_000_000u64),
                U256::from(1_020_000_000_000_000_000u128),
            ));
        }
        adv.push(mk(
            weth,
            usdc,
            U256::from(333_333_334_000_000_000u128),
            U256::from(1u64),
        ));
        adv.push(mk(
            usdc,
            weth,
            U256::from(51u64),
            U256::from(17_340_000_000u64),
        ));
        adv.push(mk(
            usdc,
            weth,
            U256::from(1_000_000_000u64),
            U256::from(1u64),
        ));
        for k in 0..22u64 {
            match k % 4 {
                0 => adv.push(mk(
                    usdc,
                    weth,
                    U256::from(3_000_000_000u64),
                    U256::from(1_020_000_000_000_000_000u128),
                )),
                1 => adv.push(mk(
                    weth,
                    usdc,
                    U256::from(TEST_WAD),
                    U256::from(3_060_000_000u64),
                )),
                2 => adv.push(mk(
                    weth,
                    usdc,
                    U256::from(666_666_666u64.saturating_add(k)),
                    U256::from(1u64),
                )),
                _ => adv.push(mk(weth, usdc, U256::from(TEST_WAD), U256::from(1u64))),
            }
        }
        assert_eq!(
            run_cow_netting(&snap, &adv, NettingMode::RouterCow).expect("opt adv"),
            naive_run_cow_netting(&snap, &adv, NettingMode::RouterCow).expect("ref adv"),
            "adversarial mid-scan shrink & parked-to-active transition must match naive bit-for-bit"
        );
    }

    #[test]
    fn bucket_pruning_randomized_decimal_mismatch_differential_fuzz_matches_naive() {
        let (snap, weth, usdc) = build_weth_usdc_test_fixture();
        let domain = [0x42u8; 32];
        let mut rng = SplitMix64::new(0xC077_BEEF_1010_2026);
        let mut trials: Vec<Vec<TokenDemand>> = Vec::with_capacity(160);
        for _ in 0..160usize {
            let num_demands = 34usize.saturating_add(rng.next_usize(96));
            let mut demands = Vec::with_capacity(num_demands);
            for _ in 0..num_demands {
                let is_weth_in = rng.next_usize(2) == 0;
                let (tin, tout) = if is_weth_in {
                    (weth, usdc)
                } else {
                    (usdc, weth)
                };
                let amount_in = match rng.next_usize(6) {
                    0 => U256::from(rng.next_u64() % 100 + 1),
                    1 => U256::from(rng.next_u64() % 1_000_000_000 + 1),
                    2 => U256::from(rng.next_u64() % 50_000_000_000 + 1),
                    3 => U256::from(
                        u128::from(rng.next_u64() % 5 + 1).saturating_mul(TEST_WAD)
                            + u128::from(rng.next_u64() % 500_000_000),
                    ),
                    4 => U256::from(u128::MAX) + U256::from(rng.next_u64() % 1_000 + 1),
                    _ => U256::from(rng.next_u64() % 5_000 + 1),
                };
                let spot_out = if is_weth_in {
                    u256_mul_div_floor(
                        amount_in,
                        U256::from(3_000_000_000u64),
                        U256::from(TEST_WAD),
                    )
                    .unwrap_or(U256::ZERO)
                } else {
                    u256_mul_div_floor(
                        amount_in,
                        U256::from(TEST_WAD),
                        U256::from(3_000_000_000u64),
                    )
                    .unwrap_or(U256::ZERO)
                };
                let min_amount_out = match rng.next_usize(7) {
                    0 => U256::ZERO,
                    1 => U256::from(1u64),
                    2 => spot_out.saturating_mul(U256::from(95u64)) / U256::from(100u64),
                    3 => spot_out,
                    4 => spot_out
                        .saturating_mul(U256::from(1_005u64))
                        .checked_div(U256::from(1_000u64))
                        .unwrap_or(spot_out)
                        .saturating_add(U256::from(1u64)),
                    5 => spot_out
                        .saturating_mul(U256::from(102u64))
                        .checked_div(U256::from(100u64))
                        .unwrap_or(spot_out)
                        .saturating_add(U256::from(1u64)),
                    _ => spot_out
                        .saturating_mul(U256::from(2u64))
                        .saturating_add(U256::from(1u64)),
                };
                demands.push(TokenDemand {
                    position_id: None,
                    token_in: tin,
                    token_out: tout,
                    amount_in,
                    min_amount_out,
                    custody_domain: domain,
                    checkpoint: CheckpointAttestation::NotSensitive,
                    kind: SwapDemandKind::SpendBucket,
                });
            }
            trials.push(demands);
        }

        let snap_ref = &snap;
        run_indexed_parallel(&trials, |trial, demands| {
            let opt = run_cow_netting(snap_ref, demands, NettingMode::RouterCow)
                .map_err(|e| format!("trial {trial}: opt fuzz err {e}"))?;
            let expected = naive_run_cow_netting(snap_ref, demands, NettingMode::RouterCow)
                .map_err(|e| format!("trial {trial}: ref fuzz err {e}"))?;
            if opt != expected {
                return Err(format!(
                    "bucket pruning differential fuzz mismatch on trial {trial} (n={})",
                    demands.len()
                ));
            }
            Ok(())
        });
    }

    #[test]
    fn intersect_sorted_pools_covers_skewed_clustered_interleaved_duplicates_and_unsorted() {
        let to_pids = |vals: &[u32]| vals.iter().copied().map(PoolId).collect::<Vec<_>>();

        let unwrap_sorted = |res: PoolIntersection| match res {
            PoolIntersection::Sorted(v) => Some(v),
            PoolIntersection::Unsorted => None,
        };

        // 1. Disjoint ranges -> empty without scanning.
        let lo = to_pids(&(0..30).collect::<Vec<_>>());
        let hi = to_pids(&(40..70).collect::<Vec<_>>());
        assert_eq!(
            unwrap_sorted(intersect_sorted_pools(&lo, &hi))
                .expect("disjoint sorted")
                .len(),
            0
        );

        // 2. Skewed degrees (20 vs 500) with duplicates on the small side.
        let small = to_pids(&[
            1, 5, 5, 19, 44, 99, 100, 100, 150, 200, 250, 300, 350, 400, 410, 420, 430, 440, 450,
            499,
        ]);
        let large = to_pids(&(0..500).filter(|x| x % 5 == 0).collect::<Vec<_>>());
        let expected_skewed = to_pids(&[
            5, 100, 150, 200, 250, 300, 350, 400, 410, 420, 430, 440, 450,
        ]);
        assert_eq!(
            unwrap_sorted(intersect_sorted_pools(&small, &large))
                .expect("skewed sorted")
                .as_slice(),
            expected_skewed.as_slice()
        );

        // 3. Clustered hub-to-hub runs exercising galloping trigger + duplicate dedup.
        let mut a_vals: Vec<u32> = (0..120).collect();
        a_vals.extend([120, 120, 500]);
        a_vals.extend(600..720);
        let mut b_vals: Vec<u32> = (200..499).collect();
        b_vals.extend([500, 500, 605, 650, 719]);
        b_vals.extend(800..900);
        assert_eq!(
            unwrap_sorted(intersect_sorted_pools(&to_pids(&a_vals), &to_pids(&b_vals)))
                .expect("clustered sorted")
                .as_slice(),
            to_pids(&[500, 605, 650, 719]).as_slice()
        );

        // 4. Unsorted slices trigger clean fallback.
        let unsorted = to_pids(&[
            50, 10, 20, 30, 40, 5, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150, 160,
        ]);
        let sorted = to_pids(&(0..200).collect::<Vec<_>>());
        assert!(matches!(
            intersect_sorted_pools(&unsorted, &sorted),
            PoolIntersection::Unsorted
        ));
    }

    #[test]
    fn reference_clearing_ratio_hub_to_hub_matches_naive_across_high_degree_snapshot() {
        let num_tokens = 64u32;
        let tokens: Vec<hpm_pool_state::TokenMeta> = (0..num_tokens)
            .map(|i| {
                let mut bytes = [0u8; 20];
                let be = i.saturating_add(1).to_be_bytes();
                bytes[16] = be[0];
                bytes[17] = be[1];
                bytes[18] = be[2];
                bytes[19] = be[3];
                hpm_pool_state::TokenMeta {
                    address: hpm_pool_state::AddressBytes::from(alloy_primitives::Address::from(
                        bytes,
                    )),
                    decimals: if i == 1 || i == 2 { 6 } else { 18 },
                    flags: hpm_pool_state::TokenFlags::NONE,
                    custody_kind: hpm_pool_state::CustodyKind::FungibleErc20,
                    base_price_hint_e18: if i == 1 || i == 2 {
                        1_000_000_000_000_000_000u128
                    } else {
                        3_000_000_000_000_000_000_000u128
                    },
                }
            })
            .collect();
        let mut specs = Vec::new();
        for i in 0..240u32 {
            let hub = TokenId(i % 3);
            let tail = TokenId(3 + (i % (num_tokens - 3)));
            specs.push(PoolSpec::UniV2 {
                t0: hub,
                t1: tail,
                r0: 1_000_000_000_000_000_000u128,
                r1: 2_000_000_000_000_000_000u128,
                active: i % 7 != 0,
            });
            if i == 50 || i == 150 || i == 210 {
                specs.push(PoolSpec::UniV2 {
                    t0: TokenId(0),
                    t1: TokenId(1),
                    r0: 5_000_000_000_000_000_000u128.saturating_add(u128::from(i)),
                    r1: 15_000_000_000u128,
                    active: true,
                });
                specs.push(PoolSpec::AeroV2 {
                    t0: TokenId(1),
                    t1: TokenId(2),
                    r0: U256::from(9_000_000_000_000u128),
                    r1: U256::from(9_000_000_000_000u128),
                    kind: hpm_pool_state::SolidlyCurveKind::Stable,
                    dec0: 6,
                    dec1: 6,
                    active: true,
                });
            }
        }
        let snap = build_test_snapshot(tokens, &specs);
        for a in 0..5u32 {
            for b in 0..5u32 {
                if a == b {
                    continue;
                }
                assert_eq!(
                    reference_clearing_ratio(&snap, TokenId(a), TokenId(b)),
                    naive_reference_clearing_ratio(&snap, TokenId(a), TokenId(b)),
                    "high-degree hub pair ({a}, {b}) mismatch"
                );
            }
        }
    }
}

//! Deterministic repair search for exact-output splits that proportional shapes can miss.

#![expect(
    clippy::redundant_pub_crate,
    reason = "router helpers must remain internal"
)]

use alloy_primitives::{U256, U512};
use hpm_pool_state::PoolKindTag;
use hpm_protocols::ProtocolError;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::{u256_mul_div_ceil, u256_mul_div_floor};
use crate::replay::{
    ProbeOutput, ShapeProbe, SnapshotView, SplitShape, apply_slippage_floor,
    pool_address_in_snapshot,
};
use crate::subgraph::CandidatePath;

/// At small scales, include every unit. At larger scales, cap the number of point quotes per path.
pub(super) const EXACT_GRID_CEILING: u128 = 300;
const SAMPLED_LEVELS: u128 = 16;
const MAX_GRID_NODES: u32 = 65_536;

#[derive(Clone, Copy, Debug)]
pub(super) struct CoverTarget {
    pub(super) demand_index: usize,
    pub(super) output: U256,
    pub(super) ceiling: U256,
    pub(super) reference_floor: U256,
    pub(super) slippage_bps: u16,
}

impl CoverTarget {
    #[inline]
    pub(super) fn floor_at(self, input: U256) -> Option<U256> {
        if self.reference_floor.is_zero() {
            return Some(U256::ZERO);
        }
        u256_mul_div_floor(self.reference_floor, input, self.ceiling).ok()
    }

    #[inline]
    pub(super) fn admits(self, input: U256, output: ProbeOutput) -> bool {
        output.floor >= self.output
            && (self.reference_floor.is_zero()
                || self.floor_at(input).is_some_and(|f| output.floor >= f))
    }

    #[inline]
    pub(super) fn price_breach(self, input: U256, output: ProbeOutput) -> Option<RoutingError> {
        if self.reference_floor.is_zero() || output.amount < self.output {
            return None;
        }
        let reference_floor = self.floor_at(input)?;
        (output.floor < reference_floor).then_some(RoutingError::PriceDeviation {
            demand_index: self.demand_index,
            enforceable_out: output.floor,
            reference_floor,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Point {
    input: u128,
    output: ProbeOutput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathGasModel {
    /// Execution gas depends only on topology, never on per-leg amounts.
    Constant,
    /// Step/tick-crossing pools whose swap gas can vary with per-leg amounts.
    StepDependent,
}

#[inline]
fn rate_gt(a: (U256, u128), b: (U256, u128)) -> bool {
    !a.0.is_zero()
        && (b.0.is_zero()
            || U512::from(a.0).saturating_mul(U512::from(b.1))
                > U512::from(b.0).saturating_mul(U512::from(a.1)))
}

#[inline]
fn rate_cmp_desc(a: (U256, u128), b: (U256, u128)) -> core::cmp::Ordering {
    if rate_gt(a, b) {
        core::cmp::Ordering::Less
    } else if rate_gt(b, a) {
        core::cmp::Ordering::Greater
    } else {
        core::cmp::Ordering::Equal
    }
}

#[derive(Debug)]
struct PathPoints<'a> {
    orig_index: usize,
    path: &'a CandidatePath,
    points: Vec<Point>,
    min_input: u128,
    max_amount: U256,
    max_amount_input: u128,
    max_floor: U256,
    best_amount_rate: (U256, u128),
    eff_amount_cap: u128,
    best_floor_rate: (U256, u128),
    is_monotone: bool,
    gas_model: PathGasModel,
}

impl<'a> PathPoints<'a> {
    fn from_raw(
        orig_index: usize,
        path: &'a CandidatePath,
        mut raw_points: Vec<Point>,
        gas_model: PathGasModel,
    ) -> Option<Self> {
        if raw_points.is_empty() {
            return None;
        }
        let is_monotone = raw_points.windows(2).all(|w| {
            w.first().zip(w.get(1)).is_some_and(|(a, b)| {
                b.input > a.input
                    && b.output.amount >= a.output.amount
                    && b.output.floor >= a.output.floor
            })
        });
        if is_monotone {
            let mut write = 0usize;
            for read in 0..raw_points.len() {
                let Some(&pt) = raw_points.get(read) else {
                    continue;
                };
                let dom = write
                    .checked_sub(1)
                    .and_then(|i| raw_points.get(i))
                    .is_some_and(|p| {
                        pt.output.amount <= p.output.amount && pt.output.floor <= p.output.floor
                    });
                if !dom {
                    if let Some(slot) = raw_points.get_mut(write) {
                        *slot = pt;
                    }
                    write = write.saturating_add(1);
                }
            }
            raw_points.truncate(write);
        }
        let points = raw_points;

        let (mut min_input, mut max_amount, mut max_amount_input, mut max_floor) =
            (u128::MAX, U256::ZERO, 0u128, U256::ZERO);
        let (mut best_amount_rate, mut best_floor_rate) =
            ((U256::ZERO, 1u128), (U256::ZERO, 1u128));
        for &pt in &points {
            min_input = min_input.min(pt.input);
            if pt.output.amount > max_amount {
                max_amount = pt.output.amount;
                max_amount_input = pt.input;
            }
            max_floor = max_floor.max(pt.output.floor);
            if pt.input > 0 {
                if rate_gt((pt.output.amount, pt.input), best_amount_rate) {
                    best_amount_rate = (pt.output.amount, pt.input);
                }
                if rate_gt((pt.output.floor, pt.input), best_floor_rate) {
                    best_floor_rate = (pt.output.floor, pt.input);
                }
            }
        }
        let eff_amount_cap = if best_amount_rate.0.is_zero() {
            0
        } else {
            u256_mul_div_floor(
                max_amount,
                U256::from(best_amount_rate.1),
                best_amount_rate.0,
            )
            .ok()
            .and_then(|v| u128::try_from(v).ok())
            .unwrap_or(max_amount_input)
            .min(max_amount_input)
        };
        Some(Self {
            orig_index,
            path,
            points,
            min_input,
            max_amount,
            max_amount_input,
            max_floor,
            best_amount_rate,
            eff_amount_cap,
            best_floor_rate,
            is_monotone,
            gas_model,
        })
    }
}

fn path_gas_model(view: SnapshotView<'_>, path: &CandidatePath) -> PathGasModel {
    let snap = view.snapshot();
    let is_const = !path.hops.is_empty()
        && path.hops.iter().all(|hop| {
            snap.csr.locator(hop.pool_id).is_some_and(|loc| {
                !matches!(
                    loc.protocol_tag,
                    PoolKindTag::UniV3
                        | PoolKindTag::AeroCl
                        | PoolKindTag::UniV4
                        | PoolKindTag::DiscreteBin
                )
            })
        });
    if is_const {
        PathGasModel::Constant
    } else {
        PathGasModel::StepDependent
    }
}

pub(super) struct GridOutcome {
    pub(super) covers: Vec<(SplitShape, U256)>,
    pub(super) max_out: U256,
    pub(super) complete: bool,
    pub(super) price_breach: Option<RoutingError>,
}

struct SuffixBounds {
    max_splits: usize,
    stride: usize,
    /// Flat `[start * stride + r]` pairs of `(top_floor_sum, top_amount_sum)`.
    top_sums: SmallVec<[(U256, U256); 96]>,
    best_floor_rate: SmallVec<[(U256, u128); 49]>,
    conflict_masks: SmallVec<[u64; 48]>,
    use_bitmask: bool,
}

impl SuffixBounds {
    fn build(candidates: &[PathPoints<'_>], max_splits: usize) -> Self {
        let n = candidates.len();
        let cap_r = max_splits.min(n);
        let stride = cap_r.saturating_add(1);
        let table_len = n.saturating_add(1).saturating_mul(stride);
        let mut top_sums: SmallVec<[(U256, U256); 96]> =
            SmallVec::from_elem((U256::ZERO, U256::ZERO), table_len);
        let mut best_floor_rate: SmallVec<[(U256, u128); 49]> =
            SmallVec::from_elem((U256::ZERO, 1u128), n.saturating_add(1));
        let mut floors_desc: SmallVec<[U256; 48]> = SmallVec::with_capacity(n);
        let mut amounts_desc: SmallVec<[U256; 48]> = SmallVec::with_capacity(n);
        let mut cur_floor_rate = (U256::ZERO, 1u128);

        for start in (0..n).rev() {
            let Some(row) = candidates.get(start) else {
                continue;
            };
            let f_pos = floors_desc.partition_point(|&v| v > row.max_floor);
            floors_desc.insert(f_pos, row.max_floor);
            let a_pos = amounts_desc.partition_point(|&v| v > row.max_amount);
            amounts_desc.insert(a_pos, row.max_amount);
            if rate_gt(row.best_floor_rate, cur_floor_rate) {
                cur_floor_rate = row.best_floor_rate;
            }
            if let Some(slot) = best_floor_rate.get_mut(start) {
                *slot = cur_floor_rate;
            }
            let base = start.saturating_mul(stride);
            let (mut f_acc, mut a_acc) = (U256::ZERO, U256::ZERO);
            for r in 1..=cap_r {
                f_acc = f_acc.saturating_add(
                    floors_desc
                        .get(r.saturating_sub(1))
                        .copied()
                        .unwrap_or(U256::ZERO),
                );
                a_acc = a_acc.saturating_add(
                    amounts_desc
                        .get(r.saturating_sub(1))
                        .copied()
                        .unwrap_or(U256::ZERO),
                );
                if let Some(slot) = top_sums.get_mut(base.saturating_add(r)) {
                    *slot = (f_acc, a_acc);
                }
            }
        }

        let use_bitmask = n <= 64;
        let mut conflict_masks: SmallVec<[u64; 48]> = SmallVec::new();
        if use_bitmask {
            conflict_masks.resize(n, 0u64);
            for i in 0..n {
                let Some(ci) = candidates.get(i) else {
                    continue;
                };
                let mut mask = 1u64.wrapping_shl(u32::try_from(i).unwrap_or(0));
                for j in 0..n {
                    if i != j
                        && candidates
                            .get(j)
                            .is_some_and(|cj| !pool_disjoint(ci.path, cj.path))
                    {
                        mask |= 1u64.wrapping_shl(u32::try_from(j).unwrap_or(0));
                    }
                }
                if let Some(slot) = conflict_masks.get_mut(i) {
                    *slot = mask;
                }
            }
        }
        Self {
            max_splits: cap_r,
            stride,
            top_sums,
            best_floor_rate,
            conflict_masks,
            use_bitmask,
        }
    }

    #[inline]
    fn suffix_floor(&self, start: usize, rem: usize) -> U256 {
        self.top_sums
            .get(
                start
                    .saturating_mul(self.stride)
                    .saturating_add(rem.min(self.max_splits)),
            )
            .map_or(U256::ZERO, |&(f, _)| f)
    }

    #[inline]
    fn suffix_amount(&self, start: usize, rem: usize) -> U256 {
        self.top_sums
            .get(
                start
                    .saturating_mul(self.stride)
                    .saturating_add(rem.min(self.max_splits)),
            )
            .map_or(U256::ZERO, |&(_, a)| a)
    }

    #[inline]
    fn min_extra_input_for_floor(&self, start: usize, need_floor: U256) -> Option<u128> {
        if need_floor.is_zero() {
            return Some(0);
        }
        let &(rate_floor, rate_in) = self.best_floor_rate.get(start)?;
        if rate_floor.is_zero() {
            return None;
        }
        u128::try_from(u256_mul_div_floor(need_floor, U256::from(rate_in), rate_floor).ok()?).ok()
    }
}

/// Exact Dantzig LP step: every `(x, y)` on `row` satisfies `y <= min(max_amount, x * r)`.
/// Crediting `max_amount` while deducting `eff_amount_cap = floor(max_amount / r)` and ceiling the
/// final fractional item strictly upper-bounds the real LP relaxation and every integer split.
#[inline]
fn dantzig_step(row: &PathPoints<'_>, rem_b: &mut u128, acc: &mut U256) -> bool {
    if *rem_b == 0 || row.best_amount_rate.0.is_zero() {
        return true;
    }
    if *rem_b >= row.eff_amount_cap {
        *rem_b = rem_b.saturating_sub(row.eff_amount_cap);
        *acc = acc.saturating_add(row.max_amount);
        *rem_b == 0
    } else {
        let part = u256_mul_div_ceil(
            U256::from(*rem_b),
            row.best_amount_rate.0,
            U256::from(row.best_amount_rate.1),
        )
        .unwrap_or(U256::MAX)
        .min(row.max_amount);
        *acc = acc.saturating_add(part);
        *rem_b = 0;
        true
    }
}

#[inline]
fn subset_dantzig_amount_ub(cands: &[PathPoints<'_>], topo: &[usize], rem_budget: u128) -> U256 {
    let (mut rem_b, mut acc) = (rem_budget, U256::ZERO);
    for &idx in topo {
        if let Some(row) = cands.get(idx)
            && dantzig_step(row, &mut rem_b, &mut acc)
        {
            break;
        }
    }
    acc
}

#[inline]
fn merged_dantzig_amount_ub(
    cands: &[PathPoints<'_>],
    topo: &[usize],
    start: usize,
    rem_budget: u128,
) -> U256 {
    let (mut rem_b, mut acc) = (rem_budget, U256::ZERO);
    for &idx in topo {
        if let Some(row) = cands.get(idx)
            && dantzig_step(row, &mut rem_b, &mut acc)
        {
            return acc;
        }
    }
    for row in cands.get(start..).unwrap_or_default() {
        if dantzig_step(row, &mut rem_b, &mut acc) {
            break;
        }
    }
    acc
}

#[inline]
fn sort_by_floor_rate_desc(cands: &[PathPoints<'_>], topo: &[usize]) -> SmallVec<[usize; 6]> {
    let mut order: SmallVec<[usize; 6]> = SmallVec::from_slice(topo);
    if order.len() > 1 {
        order.sort_by(|&a, &b| {
            let ra = cands.get(a).map_or((U256::ZERO, 1), |r| r.best_floor_rate);
            let rb = cands.get(b).map_or((U256::ZERO, 1), |r| r.best_floor_rate);
            rate_cmp_desc(ra, rb)
        });
    }
    order
}

/// Exact lower bound on input required by `order` (sorted by descending `best_floor_rate`) to
/// cover `need_floor`: `max(pure_lp_lb, sum(min_input))`.
#[inline]
fn sorted_min_input_for_floor(
    cands: &[PathPoints<'_>],
    order: &[usize],
    need_floor: U256,
) -> Option<u128> {
    let (mut rem_f, mut lp_lb, mut min_sum) = (need_floor, 0u128, 0u128);
    for &idx in order {
        let row = cands.get(idx)?;
        min_sum = min_sum.checked_add(row.min_input)?;
        if rem_f.is_zero() {
            continue;
        }
        let take_f = rem_f.min(row.max_floor);
        if take_f.is_zero() || row.best_floor_rate.0.is_zero() {
            return None;
        }
        let lb = u256_mul_div_floor(
            take_f,
            U256::from(row.best_floor_rate.1),
            row.best_floor_rate.0,
        )
        .ok()?;
        lp_lb = lp_lb.checked_add(u128::try_from(lb).ok()?)?;
        rem_f = rem_f.saturating_sub(take_f);
    }
    rem_f.is_zero().then_some(lp_lb.max(min_sum))
}

#[inline]
fn rest_summary(cands: &[PathPoints<'_>], rest: &[usize]) -> (u128, U256, U256) {
    let (mut min_in, mut max_floor, mut max_amt) = (0u128, U256::ZERO, U256::ZERO);
    for &idx in rest {
        if let Some(r) = cands.get(idx) {
            min_in = min_in.saturating_add(r.min_input);
            max_floor = max_floor.saturating_add(r.max_floor);
            max_amt = max_amt.saturating_add(r.max_amount);
        }
    }
    (min_in, max_floor, max_amt)
}

#[inline]
fn leaf_cover_slice<'a>(
    row: &'a PathPoints<'_>,
    rem_budget: u128,
    need_floor: U256,
) -> &'a [Point] {
    if row.is_monotone {
        let hi = row.points.partition_point(|p| p.input <= rem_budget);
        let lo = row
            .points
            .get(..hi)
            .map_or(hi, |s| s.partition_point(|p| p.output.floor < need_floor));
        row.points.get(lo..hi).unwrap_or_default()
    } else {
        row.points.as_slice()
    }
}

fn sample_path_points(
    view: SnapshotView<'_>,
    path: &CandidatePath,
    high: u128,
    samples: u128,
    slippage_bps: u16,
) -> Vec<Point> {
    let mut raw_points = Vec::with_capacity(usize::try_from(samples).unwrap_or_default());
    let direct_step = samples == high;
    let step_input = |step: u128| {
        if direct_step {
            U256::from(step)
        } else {
            u256_mul_div_floor(U256::from(high), U256::from(step), U256::from(samples))
                .unwrap_or(U256::ZERO)
        }
    };
    if let [hop] = path.hops.as_slice()
        && pool_address_in_snapshot(view.snapshot(), hop.pool_id).is_ok()
        && let Ok(mut prepared) =
            view.prepare_for_execution(hop.pool_id, hop.token_in, hop.token_out)
    {
        for step in 1..=samples {
            let input_u256 = step_input(step);
            match prepared.quote(input_u256) {
                Ok(q) if !q.amount_out.is_zero() => {
                    if let Ok(input) = u128::try_from(input_u256)
                        && let Ok(floor) = if slippage_bps == 0 {
                            Ok(q.amount_out)
                        } else {
                            apply_slippage_floor(q.amount_out, slippage_bps)
                        }
                    {
                        raw_points.push(Point {
                            input,
                            output: ProbeOutput {
                                amount: q.amount_out,
                                floor,
                            },
                        });
                    }
                }
                Err(
                    ProtocolError::CapacityCapExceeded { .. } | ProtocolError::PoolPaused { .. },
                ) => break,
                _ => {}
            }
        }
        return raw_points;
    }

    let shape = SplitShape {
        paths: core::iter::once(path.clone()).collect(),
        weights: smallvec::smallvec![1],
    };
    let mut probe = ShapeProbe::new_in_view(view, &shape).with_hop_slippage(slippage_bps);
    for step in 1..=samples {
        let input = step_input(step);
        if let Ok(output) = probe.quote(input, slippage_bps)
            && !output.amount.is_zero()
            && let Ok(input) = u128::try_from(input)
        {
            raw_points.push(Point { input, output });
        }
    }
    raw_points
}

pub(super) fn search_cover_splits(
    view: SnapshotView<'_>,
    paths: &[CandidatePath],
    path_caps: &[Option<U256>],
    target: CoverTarget,
    max_splits: u8,
    finalist_limit: u8,
    mut input_cost: impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
) -> Result<GridOutcome, RoutingError> {
    let limit = u128::try_from(target.ceiling).unwrap_or(u128::MAX);
    let exact_grid = limit <= EXACT_GRID_CEILING;
    let mut candidates = Vec::with_capacity(paths.len());
    for (orig_index, (path, &cap)) in paths.iter().zip(path_caps).enumerate() {
        let high = if exact_grid {
            limit
        } else {
            cap.and_then(|v| u128::try_from(v).ok())
                .unwrap_or(limit)
                .min(limit)
        };
        let samples = if exact_grid {
            high
        } else {
            high.min(SAMPLED_LEVELS)
        };
        let raw_points = sample_path_points(view, path, high, samples, target.slippage_bps);
        if let Some(row) =
            PathPoints::from_raw(orig_index, path, raw_points, path_gas_model(view, path))
        {
            candidates.push(row);
        }
    }

    let disjoint = paths.iter().enumerate().all(|(i, p)| {
        paths
            .iter()
            .skip(i.saturating_add(1))
            .all(|o| pool_disjoint(p, o))
    });
    run_grid_search(
        &mut candidates,
        target,
        GridSearchConfig {
            limit,
            exact_grid,
            disjoint,
            max_splits: usize::from(max_splits),
            finalist_limit: usize::from(finalist_limit),
        },
        &mut input_cost,
    )
}

#[derive(Clone, Copy)]
struct GridSearchConfig {
    limit: u128,
    exact_grid: bool,
    disjoint: bool,
    max_splits: usize,
    finalist_limit: usize,
}

fn run_grid_search(
    candidates: &mut [PathPoints<'_>],
    target: CoverTarget,
    cfg: GridSearchConfig,
    input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
) -> Result<GridOutcome, RoutingError> {
    let GridSearchConfig {
        limit,
        exact_grid,
        disjoint,
        max_splits,
        finalist_limit,
    } = cfg;
    if candidates.is_empty() || max_splits == 0 {
        return Ok(GridOutcome {
            covers: Vec::new(),
            max_out: U256::ZERO,
            complete: exact_grid && disjoint,
            price_breach: None,
        });
    }

    candidates.sort_by(|a, b| {
        rate_cmp_desc(a.best_amount_rate, b.best_amount_rate)
            .then_with(|| rate_cmp_desc(a.best_floor_rate, b.best_floor_rate))
            .then_with(|| b.max_amount.cmp(&a.max_amount))
            .then_with(|| a.orig_index.cmp(&b.orig_index))
    });
    let bounds = SuffixBounds::build(candidates, max_splits);

    let global_ub = bounds
        .suffix_amount(0, max_splits)
        .min(merged_dantzig_amount_ub(candidates, &[], 0, limit));
    if global_ub < target.output {
        let (max_out, complete_max) = compute_max_out(candidates, &bounds, limit, max_splits);
        return Ok(GridOutcome {
            covers: Vec::new(),
            max_out,
            complete: exact_grid && disjoint && complete_max,
            price_breach: None,
        });
    }

    let mut search = GridSearch {
        candidates,
        bounds: &bounds,
        target,
        limit,
        nodes_left: MAX_GRID_NODES,
        best: Vec::new(),
        finalist_limit,
        max_out: greedy_seed_max_out(candidates, &bounds, limit, max_splits),
        price_breach: None,
    };
    let mut topo: SmallVec<[usize; 6]> = SmallVec::new();
    for target_k in 1..=max_splits.min(candidates.len()) {
        if search.nodes_left == 0 {
            break;
        }
        search.visit_topologies(
            target_k,
            0,
            0,
            U256::ZERO,
            U256::ZERO,
            0,
            &mut topo,
            input_cost,
        )?;
    }

    Ok(GridOutcome {
        covers: search
            .best
            .into_iter()
            .map(|entry| {
                let (paths, weights) = entry
                    .legs
                    .into_iter()
                    .filter_map(|(i, inp)| candidates.get(i).map(|r| (r.path.clone(), inp)))
                    .unzip();
                (SplitShape { paths, weights }, U256::from(entry.spent))
            })
            .collect(),
        max_out: search.max_out,
        complete: exact_grid && disjoint && search.nodes_left != 0,
        price_breach: search.price_breach,
    })
}

fn eval_greedy_order(
    cands: &[PathPoints<'_>],
    bounds: &SuffixBounds,
    limit: u128,
    max_splits: usize,
    order: &[usize],
) -> U256 {
    let (mut spent, mut out, mut mask) = (0u128, U256::ZERO, 0u64);
    let mut chosen: SmallVec<[usize; 6]> = SmallVec::new();
    for &idx in order {
        if chosen.len() >= max_splits {
            break;
        }
        let Some(row) = cands.get(idx) else {
            continue;
        };
        if conflicts_with(cands, bounds, idx, mask, &chosen) {
            continue;
        }
        let rem = limit.saturating_sub(spent);
        if rem == 0 {
            break;
        }
        let pick = if row.max_amount_input <= rem && row.max_amount_input > 0 {
            Some((row.max_amount_input, row.max_amount))
        } else if row.is_monotone {
            row.points
                .partition_point(|p| p.input <= rem)
                .checked_sub(1)
                .and_then(|i| row.points.get(i))
                .map(|p| (p.input, p.output.amount))
        } else {
            row.points
                .iter()
                .filter(|p| p.input <= rem)
                .max_by_key(|p| p.output.amount)
                .map(|p| (p.input, p.output.amount))
        };
        if let Some((inp, amt)) = pick {
            spent = spent.saturating_add(inp);
            out = out.saturating_add(amt);
            chosen.push(idx);
            if bounds.use_bitmask {
                mask |= 1u64.wrapping_shl(u32::try_from(idx).unwrap_or(0));
            }
        }
    }
    out
}

fn greedy_seed_max_out(
    cands: &[PathPoints<'_>],
    bounds: &SuffixBounds,
    limit: u128,
    max_splits: usize,
) -> U256 {
    if cands.is_empty() || max_splits == 0 {
        return U256::ZERO;
    }
    let mut order: SmallVec<[usize; 48]> = (0..cands.len()).collect();
    let rate_out = eval_greedy_order(cands, bounds, limit, max_splits, &order);
    order.sort_by(|&a, &b| {
        let aa = cands.get(a).map_or(U256::ZERO, |c| c.max_amount);
        let ab = cands.get(b).map_or(U256::ZERO, |c| c.max_amount);
        ab.cmp(&aa).then_with(|| a.cmp(&b))
    });
    rate_out.max(eval_greedy_order(cands, bounds, limit, max_splits, &order))
}

fn compute_max_out(
    cands: &[PathPoints<'_>],
    bounds: &SuffixBounds,
    limit: u128,
    max_splits: usize,
) -> (U256, bool) {
    if cands.is_empty() || max_splits == 0 {
        return (U256::ZERO, true);
    }
    let mut order: SmallVec<[usize; 48]> = (0..cands.len()).collect();
    order.sort_by(|&a, &b| {
        let aa = cands.get(a).map_or(U256::ZERO, |c| c.max_amount);
        let ab = cands.get(b).map_or(U256::ZERO, |c| c.max_amount);
        ab.cmp(&aa).then_with(|| a.cmp(&b))
    });
    let (mut spent, mut out, mut mask, mut all_fit) = (0u128, U256::ZERO, 0u64, true);
    let mut chosen: SmallVec<[usize; 6]> = SmallVec::new();
    for &idx in order.iter().take(max_splits) {
        let Some(row) = cands.get(idx) else {
            continue;
        };
        if conflicts_with(cands, bounds, idx, mask, &chosen)
            || spent
                .checked_add(row.max_amount_input)
                .is_none_or(|s| s > limit)
        {
            all_fit = false;
            break;
        }
        spent = spent.saturating_add(row.max_amount_input);
        out = out.saturating_add(row.max_amount);
        chosen.push(idx);
        if bounds.use_bitmask {
            mask |= 1u64.wrapping_shl(u32::try_from(idx).unwrap_or(0));
        }
    }
    if all_fit {
        return (out, true);
    }

    let mut best = greedy_seed_max_out(cands, bounds, limit, max_splits);
    let mut nodes_left = MAX_GRID_NODES;
    let mut topo: SmallVec<[usize; 6]> = SmallVec::new();
    for target_k in (1..=max_splits.min(cands.len())).rev() {
        if nodes_left == 0 {
            break;
        }
        visit_max_out_topologies(
            cands,
            bounds,
            limit,
            target_k,
            0,
            U256::ZERO,
            0,
            &mut topo,
            &mut best,
            &mut nodes_left,
        );
    }
    (best, nodes_left != 0)
}

#[expect(
    clippy::too_many_arguments,
    reason = "topology-level branch-and-bound helper for exact max_out"
)]
fn visit_max_out_topologies(
    cands: &[PathPoints<'_>],
    bounds: &SuffixBounds,
    limit: u128,
    target_k: usize,
    start: usize,
    prefix_max_amt: U256,
    active_mask: u64,
    topo: &mut SmallVec<[usize; 6]>,
    best: &mut U256,
    nodes_left: &mut u32,
) {
    if topo.len() == target_k {
        if *nodes_left == 0
            || prefix_max_amt <= *best
            || subset_dantzig_amount_ub(cands, topo, limit) <= *best
        {
            return;
        }
        *nodes_left = nodes_left.saturating_sub(1);
        solve_topo_max_out(cands, topo, limit, best, nodes_left);
        return;
    }

    let rem = target_k.saturating_sub(topo.len());
    if start.saturating_add(rem) > cands.len()
        || prefix_max_amt.saturating_add(bounds.suffix_amount(start, rem)) <= *best
        || merged_dantzig_amount_ub(cands, topo, start, limit) <= *best
    {
        return;
    }

    for idx in start..=cands.len().saturating_sub(rem) {
        if *nodes_left == 0 {
            return;
        }
        let Some(row) = cands.get(idx) else {
            continue;
        };
        if conflicts_with(cands, bounds, idx, active_mask, topo) {
            continue;
        }
        let next_mask = if bounds.use_bitmask {
            active_mask | 1u64.wrapping_shl(u32::try_from(idx).unwrap_or(0))
        } else {
            0
        };
        topo.push(idx);
        visit_max_out_topologies(
            cands,
            bounds,
            limit,
            target_k,
            idx.saturating_add(1),
            prefix_max_amt.saturating_add(row.max_amount),
            next_mask,
            topo,
            best,
            nodes_left,
        );
        topo.pop();
    }
}

fn solve_topo_max_out(
    cands: &[PathPoints<'_>],
    topo: &[usize],
    limit: u128,
    best: &mut U256,
    nodes_left: &mut u32,
) {
    let (mut sum_in, mut sum_amt, mut all_fit) = (0u128, U256::ZERO, true);
    for &idx in topo {
        let Some(row) = cands.get(idx) else {
            all_fit = false;
            break;
        };
        if sum_in
            .checked_add(row.max_amount_input)
            .is_none_or(|s| s > limit)
        {
            all_fit = false;
            break;
        }
        sum_in = sum_in.saturating_add(row.max_amount_input);
        sum_amt = sum_amt.saturating_add(row.max_amount);
    }
    if all_fit {
        *best = (*best).max(sum_amt);
        return;
    }
    solve_topo_max_out_rec(cands, topo, 0, limit, U256::ZERO, best, nodes_left);
}

fn solve_topo_max_out_rec(
    cands: &[PathPoints<'_>],
    topo: &[usize],
    spent: u128,
    limit: u128,
    amount: U256,
    best: &mut U256,
    nodes_left: &mut u32,
) {
    let rem_budget = limit.saturating_sub(spent);
    match topo {
        [] => *best = (*best).max(amount),
        &[idx] => {
            let Some(row) = cands.get(idx) else {
                return;
            };
            if row.is_monotone {
                if let Some(pt) = row
                    .points
                    .partition_point(|p| p.input <= rem_budget)
                    .checked_sub(1)
                    .and_then(|i| row.points.get(i))
                {
                    *best = (*best).max(amount.saturating_add(pt.output.amount));
                }
            } else {
                for pt in &row.points {
                    if pt.input <= rem_budget {
                        *best = (*best).max(amount.saturating_add(pt.output.amount));
                    }
                }
            }
        }
        &[ia, ib] => {
            let (Some(ra), Some(rb)) = (cands.get(ia), cands.get(ib)) else {
                return;
            };
            if ra.is_monotone && rb.is_monotone {
                let hi_a = ra.points.partition_point(|p| p.input <= rem_budget);
                let mut j = rb.points.len();
                for pt_a in ra.points.get(..hi_a).unwrap_or_default() {
                    let rem_b = rem_budget.saturating_sub(pt_a.input);
                    while j > 0
                        && rb
                            .points
                            .get(j.saturating_sub(1))
                            .is_some_and(|p| p.input > rem_b)
                    {
                        j = j.saturating_sub(1);
                    }
                    if let Some(pt_b) = j.checked_sub(1).and_then(|k| rb.points.get(k)) {
                        *best = (*best).max(
                            amount
                                .saturating_add(pt_a.output.amount)
                                .saturating_add(pt_b.output.amount),
                        );
                    }
                }
                return;
            }
            recurse_max_out_leg(cands, ra, &[ib], spent, limit, amount, best, nodes_left);
        }
        [first, rest @ ..] => {
            if let Some(row) = cands.get(*first) {
                recurse_max_out_leg(cands, row, rest, spent, limit, amount, best, nodes_left);
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "inner leg recursion for exact per-topology max_out"
)]
fn recurse_max_out_leg(
    cands: &[PathPoints<'_>],
    row: &PathPoints<'_>,
    rest: &[usize],
    spent: u128,
    limit: u128,
    amount: U256,
    best: &mut U256,
    nodes_left: &mut u32,
) {
    let (rest_min_in, _, rest_max_amt) = rest_summary(cands, rest);
    let max_in_here = limit.saturating_sub(spent).saturating_sub(rest_min_in);
    for pt in row.points.iter().rev() {
        if pt.input > max_in_here {
            continue;
        }
        let next_amt = amount.saturating_add(pt.output.amount);
        if next_amt.saturating_add(rest_max_amt) <= *best {
            if row.is_monotone {
                break;
            }
            continue;
        }
        let next_spent = spent.saturating_add(pt.input);
        let rem_b = limit.saturating_sub(next_spent);
        if next_amt.saturating_add(subset_dantzig_amount_ub(cands, rest, rem_b)) <= *best {
            continue;
        }
        if *nodes_left == 0 {
            return;
        }
        *nodes_left = nodes_left.saturating_sub(1);
        solve_topo_max_out_rec(cands, rest, next_spent, limit, next_amt, best, nodes_left);
    }
}

#[inline]
fn conflicts_with(
    cands: &[PathPoints<'_>],
    bounds: &SuffixBounds,
    cand_idx: usize,
    active_mask: u64,
    active_indices: &[usize],
) -> bool {
    if bounds.use_bitmask {
        (active_mask & bounds.conflict_masks.get(cand_idx).copied().unwrap_or(0)) != 0
    } else {
        cands.get(cand_idx).is_none_or(|row| {
            active_indices.iter().any(|&i| {
                cands
                    .get(i)
                    .is_none_or(|a| !pool_disjoint(row.path, a.path))
            })
        })
    }
}

type GridLegs = SmallVec<[(usize, u128); 6]>;

struct BestCover {
    spent: u128,
    cost: U256,
    floor: U256,
    topo_mask: u64,
    legs: GridLegs,
}

struct BestTopoSplit {
    spent: u128,
    output: ProbeOutput,
    legs: GridLegs,
}

#[inline]
fn update_best_topo_split(
    best_split: &mut Option<BestTopoSplit>,
    spent: u128,
    output: ProbeOutput,
    prefix: &GridLegs,
    extra: &[(usize, u128)],
) {
    if best_split
        .as_ref()
        .is_none_or(|b| spent < b.spent || (spent == b.spent && output.floor > b.output.floor))
    {
        let mut legs = GridLegs::from_slice(prefix);
        legs.extend_from_slice(extra);
        *best_split = Some(BestTopoSplit {
            spent,
            output,
            legs,
        });
    }
}

struct GridSearch<'a, 'p> {
    candidates: &'a [PathPoints<'p>],
    bounds: &'a SuffixBounds,
    target: CoverTarget,
    limit: u128,
    nodes_left: u32,
    best: Vec<BestCover>,
    finalist_limit: usize,
    max_out: U256,
    price_breach: Option<RoutingError>,
}

impl GridSearch<'_, '_> {
    #[inline]
    fn cost_budget_cap(&self) -> u128 {
        if self.best.len() >= self.finalist_limit
            && let Some(worst) = self.best.last()
        {
            u128::try_from(worst.cost)
                .unwrap_or(self.limit)
                .min(self.limit)
        } else {
            self.limit
        }
    }

    fn record_cover(
        &mut self,
        spent: u128,
        output: ProbeOutput,
        active_mask: u64,
        legs: &GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<bool, RoutingError> {
        self.max_out = self.max_out.max(output.amount);
        let input = U256::from(spent);
        let existing = if self.bounds.use_bitmask {
            self.best.iter().position(|p| p.topo_mask == active_mask)
        } else {
            self.best.iter().position(|p| {
                p.legs.len() == legs.len()
                    && p.legs.iter().zip(legs.iter()).all(|(&(ai, _), &(bi, _))| {
                        self.candidates
                            .get(ai)
                            .zip(self.candidates.get(bi))
                            .is_some_and(|(a, b)| a.path.hops == b.path.hops)
                    })
            })
        };
        let would_improve = match existing.and_then(|i| self.best.get(i)) {
            Some(prev) => input < prev.cost || (input == prev.cost && output.floor > prev.floor),
            None => {
                self.best.len() < self.finalist_limit
                    || self.best.last().is_none_or(|w| {
                        input < w.cost || (input == w.cost && output.floor > w.floor)
                    })
            }
        };
        if !would_improve {
            return Ok(true);
        }
        let mut paths: SmallVec<[&CandidatePath; 6]> = SmallVec::with_capacity(legs.len());
        let mut amounts: SmallVec<[U256; 6]> = SmallVec::with_capacity(legs.len());
        for &(i, amt) in legs {
            if let Some(row) = self.candidates.get(i) {
                paths.push(row.path);
                amounts.push(U256::from(amt));
            }
        }
        let cost = match input_cost(&paths, &amounts) {
            Ok(c) => c,
            Err(e) if e.is_trade_local() => return Ok(false),
            Err(e) => return Err(e),
        };
        let key = (cost, core::cmp::Reverse(output.floor));
        if existing
            .and_then(|i| self.best.get(i))
            .is_none_or(|p| key < (p.cost, core::cmp::Reverse(p.floor)))
        {
            if let Some(i) = existing {
                self.best.remove(i);
            }
            self.best.push(BestCover {
                spent,
                cost,
                floor: output.floor,
                topo_mask: active_mask,
                legs: GridLegs::from_slice(legs),
            });
            self.best
                .sort_by_key(|e| (e.cost, core::cmp::Reverse(e.floor)));
            self.best.truncate(self.finalist_limit);
        }
        Ok(true)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "topology-level branch-and-bound DFS enumerating exact k-leg disjoint topologies"
    )]
    fn visit_topologies(
        &mut self,
        target_k: usize,
        start: usize,
        prefix_min_in: u128,
        prefix_max_floor: U256,
        prefix_max_amt: U256,
        active_mask: u64,
        topo: &mut SmallVec<[usize; 6]>,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        if topo.len() == target_k {
            return self.evaluate_topology(
                topo,
                prefix_max_floor,
                prefix_max_amt,
                active_mask,
                input_cost,
            );
        }

        let rem = target_k.saturating_sub(topo.len());
        if start.saturating_add(rem) > self.candidates.len() {
            return Ok(());
        }
        let cost_cap = self.cost_budget_cap();
        let can_cover = prefix_max_floor.saturating_add(self.bounds.suffix_floor(start, rem))
            >= self.target.output
            && prefix_min_in <= cost_cap
            && self
                .bounds
                .min_extra_input_for_floor(
                    start,
                    self.target.output.saturating_sub(prefix_max_floor),
                )
                .is_some_and(|lb| prefix_min_in.checked_add(lb).is_some_and(|t| t <= cost_cap));
        let suffix_amt_ub = if self.best.is_empty() {
            prefix_max_amt
                .saturating_add(self.bounds.suffix_amount(start, rem))
                .min(merged_dantzig_amount_ub(
                    self.candidates,
                    topo,
                    start,
                    self.limit,
                ))
        } else {
            U256::ZERO
        };
        let need_max = self.best.is_empty() && suffix_amt_ub > self.max_out;
        let need_breach = self.best.is_empty()
            && self.price_breach.is_none()
            && suffix_amt_ub >= self.target.output;
        if !can_cover && !need_max && !need_breach {
            return Ok(());
        }

        for idx in start..=self.candidates.len().saturating_sub(rem) {
            if self.nodes_left == 0 {
                return Ok(());
            }
            let Some(row) = self.candidates.get(idx) else {
                continue;
            };
            if conflicts_with(self.candidates, self.bounds, idx, active_mask, topo) {
                continue;
            }
            let Some(next_min_in) = prefix_min_in.checked_add(row.min_input) else {
                continue;
            };
            if next_min_in > self.limit {
                continue;
            }
            let next_mask = if self.bounds.use_bitmask {
                active_mask | 1u64.wrapping_shl(u32::try_from(idx).unwrap_or(0))
            } else {
                0
            };
            topo.push(idx);
            self.visit_topologies(
                target_k,
                idx.saturating_add(1),
                next_min_in,
                prefix_max_floor.saturating_add(row.max_floor),
                prefix_max_amt.saturating_add(row.max_amount),
                next_mask,
                topo,
                input_cost,
            )?;
            topo.pop();
        }
        Ok(())
    }

    fn evaluate_topology(
        &mut self,
        topo: &[usize],
        topo_max_floor: U256,
        topo_max_amt: U256,
        active_mask: u64,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        if self.nodes_left == 0 {
            return Ok(());
        }
        let cost_cap = self.cost_budget_cap();
        let can_cover = topo_max_floor >= self.target.output
            && sorted_min_input_for_floor(
                self.candidates,
                &sort_by_floor_rate_desc(self.candidates, topo),
                self.target.output,
            )
            .is_some_and(|lb| lb <= cost_cap);
        let amt_ub = if self.best.is_empty() {
            topo_max_amt.min(subset_dantzig_amount_ub(self.candidates, topo, self.limit))
        } else {
            U256::ZERO
        };
        let need_max = self.best.is_empty() && amt_ub > self.max_out;
        let need_breach =
            self.best.is_empty() && self.price_breach.is_none() && amt_ub >= self.target.output;
        if !can_cover && !need_max && !need_breach {
            return Ok(());
        }
        self.nodes_left = self.nodes_left.saturating_sub(1);

        if can_cover {
            let all_const_gas = topo.iter().all(|&i| {
                self.candidates
                    .get(i)
                    .is_some_and(|r| r.gas_model == PathGasModel::Constant)
            });
            let mut legs = GridLegs::new();
            if all_const_gas {
                let mut best_split: Option<BestTopoSplit> = None;
                self.solve_const_gas_topo(
                    topo,
                    0,
                    ProbeOutput::default(),
                    cost_cap,
                    &mut legs,
                    &mut best_split,
                );
                if let Some(split) = best_split
                    && !self.record_cover(
                        split.spent,
                        split.output,
                        active_mask,
                        &split.legs,
                        input_cost,
                    )?
                {
                    legs.clear();
                    self.solve_general_topo(
                        topo,
                        0,
                        ProbeOutput::default(),
                        active_mask,
                        &mut legs,
                        input_cost,
                    )?;
                }
            } else {
                self.solve_general_topo(
                    topo,
                    0,
                    ProbeOutput::default(),
                    active_mask,
                    &mut legs,
                    input_cost,
                )?;
            }
        }

        if self.best.is_empty() {
            if amt_ub > self.max_out {
                solve_topo_max_out(
                    self.candidates,
                    topo,
                    self.limit,
                    &mut self.max_out,
                    &mut self.nodes_left,
                );
            }
            if !self.target.reference_floor.is_zero()
                && self.price_breach.is_none()
                && amt_ub >= self.target.output
            {
                self.check_topo_price_breach(topo, 0, ProbeOutput::default());
            }
        }
        Ok(())
    }

    fn solve_const_gas_topo(
        &mut self,
        topo: &[usize],
        spent: u128,
        output: ProbeOutput,
        budget_cap: u128,
        legs: &mut GridLegs,
        best_split: &mut Option<BestTopoSplit>,
    ) {
        let cur_cap = best_split
            .as_ref()
            .map_or(budget_cap, |b| b.spent.min(budget_cap));
        let need_floor = self.target.output.saturating_sub(output.floor);

        match topo {
            [] => {}
            &[idx] => {
                let Some(row) = self.candidates.get(idx) else {
                    return;
                };
                let rem_budget = cur_cap.saturating_sub(spent);
                for pt in leaf_cover_slice(row, rem_budget, need_floor) {
                    if pt.input > rem_budget {
                        continue;
                    }
                    let Some(total) = spent.checked_add(pt.input) else {
                        break;
                    };
                    if total > best_split.as_ref().map_or(cur_cap, |b| b.spent) {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let (Some(amount), Some(floor)) = (
                        output.amount.checked_add(pt.output.amount),
                        output.floor.checked_add(pt.output.floor),
                    ) else {
                        continue;
                    };
                    let comb = ProbeOutput { amount, floor };
                    if self.target.admits(U256::from(total), comb) {
                        update_best_topo_split(best_split, total, comb, legs, &[(idx, pt.input)]);
                        if row.is_monotone {
                            break;
                        }
                    } else if self.price_breach.is_none() {
                        self.price_breach = self.target.price_breach(U256::from(total), comb);
                    }
                }
            }
            &[ia, ib] => {
                let (Some(ra), Some(rb)) = (self.candidates.get(ia), self.candidates.get(ib))
                else {
                    return;
                };
                if ra.is_monotone && rb.is_monotone {
                    self.two_pointer_const_gas_pair(
                        ia, ra, ib, rb, spent, output, cur_cap, need_floor, legs, best_split,
                    );
                    return;
                }
                self.recurse_const_gas_leg(ia, ra, &[ib], spent, output, cur_cap, legs, best_split);
            }
            [first, rest @ ..] => {
                if let Some(row) = self.candidates.get(*first) {
                    self.recurse_const_gas_leg(
                        *first, row, rest, spent, output, cur_cap, legs, best_split,
                    );
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "exact O(P_a + P_b) two-pointer solver for final two monotone constant-gas legs"
    )]
    fn two_pointer_const_gas_pair(
        &mut self,
        ia: usize,
        ra: &PathPoints<'_>,
        ib: usize,
        rb: &PathPoints<'_>,
        spent: u128,
        output: ProbeOutput,
        budget_cap: u128,
        need_floor: U256,
        legs: &GridLegs,
        best_split: &mut Option<BestTopoSplit>,
    ) {
        let min_floor_a = need_floor.saturating_sub(rb.max_floor);
        let lo_a = ra.points.partition_point(|p| p.output.floor < min_floor_a);
        let max_in_a = budget_cap
            .saturating_sub(spent)
            .saturating_sub(rb.min_input);
        let hi_a = ra.points.partition_point(|p| p.input <= max_in_a);
        if lo_a >= hi_a {
            return;
        }
        let max_in_b = budget_cap
            .saturating_sub(spent)
            .saturating_sub(ra.min_input);
        let mut j = rb.points.partition_point(|p| p.input <= max_in_b);
        let has_ref_floor = !self.target.reference_floor.is_zero();

        for pt_a in ra.points.get(lo_a..hi_a).unwrap_or_default() {
            let cur_best_spent = best_split.as_ref().map_or(budget_cap, |b| b.spent);
            let Some(spent_a) = spent.checked_add(pt_a.input) else {
                break;
            };
            if spent_a.saturating_add(rb.min_input) > cur_best_spent {
                break;
            }
            let need_b = need_floor.saturating_sub(pt_a.output.floor);
            while j > 0
                && rb
                    .points
                    .get(j.saturating_sub(1))
                    .is_some_and(|p| p.output.floor >= need_b)
            {
                j = j.saturating_sub(1);
            }
            let scan_end = if has_ref_floor {
                rb.points.len()
            } else {
                j.saturating_add(1).min(rb.points.len())
            };
            for pt_b in rb.points.get(j..scan_end).unwrap_or_default() {
                let Some(total) = spent_a.checked_add(pt_b.input) else {
                    break;
                };
                if total > cur_best_spent {
                    break;
                }
                let (Some(amount), Some(floor)) = (
                    output
                        .amount
                        .checked_add(pt_a.output.amount)
                        .and_then(|a| a.checked_add(pt_b.output.amount)),
                    output
                        .floor
                        .checked_add(pt_a.output.floor)
                        .and_then(|f| f.checked_add(pt_b.output.floor)),
                ) else {
                    continue;
                };
                let comb = ProbeOutput { amount, floor };
                if self.target.admits(U256::from(total), comb) {
                    update_best_topo_split(
                        best_split,
                        total,
                        comb,
                        legs,
                        &[(ia, pt_a.input), (ib, pt_b.input)],
                    );
                    break;
                } else if self.price_breach.is_none() {
                    self.price_breach = self.target.price_breach(U256::from(total), comb);
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "branch-and-bound leg recursion for constant-gas topology"
    )]
    fn recurse_const_gas_leg(
        &mut self,
        idx: usize,
        row: &PathPoints<'_>,
        rest: &[usize],
        spent: u128,
        output: ProbeOutput,
        budget_cap: u128,
        legs: &mut GridLegs,
        best_split: &mut Option<BestTopoSplit>,
    ) {
        let rest_sorted = sort_by_floor_rate_desc(self.candidates, rest);
        let (rest_min_in, rest_max_floor, _) = rest_summary(self.candidates, rest);
        let top_rate = rest_sorted
            .first()
            .and_then(|&i| self.candidates.get(i))
            .map_or((U256::ZERO, 1u128), |r| r.best_floor_rate);

        for pt in row.points.iter().rev() {
            let cur_cap = best_split
                .as_ref()
                .map_or(budget_cap, |b| b.spent.min(budget_cap));
            let Some(total) = spent.checked_add(pt.input) else {
                continue;
            };
            if total.saturating_add(rest_min_in) > cur_cap {
                continue;
            }
            let (Some(amount), Some(floor)) = (
                output.amount.checked_add(pt.output.amount),
                output.floor.checked_add(pt.output.floor),
            ) else {
                continue;
            };
            if floor.saturating_add(rest_max_floor) < self.target.output {
                if row.is_monotone {
                    break;
                }
                continue;
            }
            let child_need = self.target.output.saturating_sub(floor);
            let rem_cap = cur_cap.saturating_sub(total);
            if !child_need.is_zero() {
                if top_rate.0.is_zero()
                    || U512::from(child_need).saturating_mul(U512::from(top_rate.1))
                        >= U512::from(rem_cap.saturating_add(1))
                            .saturating_mul(U512::from(top_rate.0))
                {
                    continue;
                }
                if sorted_min_input_for_floor(self.candidates, &rest_sorted, child_need)
                    .is_none_or(|lb| lb > rem_cap)
                {
                    continue;
                }
            }
            if self.nodes_left == 0 {
                return;
            }
            self.nodes_left = self.nodes_left.saturating_sub(1);
            legs.push((idx, pt.input));
            self.solve_const_gas_topo(
                rest,
                total,
                ProbeOutput { amount, floor },
                cur_cap,
                legs,
                best_split,
            );
            legs.pop();
        }
    }

    fn solve_general_topo(
        &mut self,
        topo: &[usize],
        spent: u128,
        output: ProbeOutput,
        active_mask: u64,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let cur_cap = self.cost_budget_cap();
        let need_floor = self.target.output.saturating_sub(output.floor);

        match topo {
            [] => Ok(()),
            &[idx] => {
                let Some(row) = self.candidates.get(idx) else {
                    return Ok(());
                };
                for pt in leaf_cover_slice(row, cur_cap.saturating_sub(spent), need_floor) {
                    let Some(total) = spent.checked_add(pt.input) else {
                        break;
                    };
                    if total > self.cost_budget_cap() {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let (Some(amount), Some(floor)) = (
                        output.amount.checked_add(pt.output.amount),
                        output.floor.checked_add(pt.output.floor),
                    ) else {
                        continue;
                    };
                    let comb = ProbeOutput { amount, floor };
                    let total_u = U256::from(total);
                    if self.target.admits(total_u, comb) {
                        legs.push((idx, pt.input));
                        let ok = self.record_cover(total, comb, active_mask, legs, input_cost)?;
                        legs.pop();
                        if ok && row.is_monotone {
                            break;
                        }
                    } else if self.price_breach.is_none() {
                        self.price_breach = self.target.price_breach(total_u, comb);
                    }
                }
                Ok(())
            }
            [first, rest @ ..] => {
                let Some(row) = self.candidates.get(*first) else {
                    return Ok(());
                };
                let rest_sorted = sort_by_floor_rate_desc(self.candidates, rest);
                let (rest_min_in, rest_max_floor, _) = rest_summary(self.candidates, rest);
                for pt in row.points.iter().rev() {
                    let cap = self.cost_budget_cap();
                    let Some(total) = spent.checked_add(pt.input) else {
                        continue;
                    };
                    if total.saturating_add(rest_min_in) > cap {
                        continue;
                    }
                    let (Some(amount), Some(floor)) = (
                        output.amount.checked_add(pt.output.amount),
                        output.floor.checked_add(pt.output.floor),
                    ) else {
                        continue;
                    };
                    if floor.saturating_add(rest_max_floor) < self.target.output {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let child_need = self.target.output.saturating_sub(floor);
                    if sorted_min_input_for_floor(self.candidates, &rest_sorted, child_need)
                        .and_then(|lb| total.checked_add(lb))
                        .is_none_or(|t| t > cap)
                    {
                        continue;
                    }
                    if self.nodes_left == 0 {
                        return Ok(());
                    }
                    self.nodes_left = self.nodes_left.saturating_sub(1);
                    legs.push((*first, pt.input));
                    self.solve_general_topo(
                        rest,
                        total,
                        ProbeOutput { amount, floor },
                        active_mask,
                        legs,
                        input_cost,
                    )?;
                    legs.pop();
                }
                Ok(())
            }
        }
    }

    fn check_topo_price_breach(&mut self, topo: &[usize], spent: u128, output: ProbeOutput) {
        if self.price_breach.is_some() || self.nodes_left == 0 {
            return;
        }
        let rem_budget = self.limit.saturating_sub(spent);
        match topo {
            [] => self.price_breach = self.target.price_breach(U256::from(spent), output),
            &[idx] => {
                let Some(row) = self.candidates.get(idx) else {
                    return;
                };
                let need_amt = self.target.output.saturating_sub(output.amount);
                for pt in row.points.iter().rev() {
                    if pt.input > rem_budget {
                        continue;
                    }
                    if pt.output.amount < need_amt {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let comb = ProbeOutput {
                        amount: output.amount.saturating_add(pt.output.amount),
                        floor: output.floor.saturating_add(pt.output.floor),
                    };
                    if let Some(err) = self
                        .target
                        .price_breach(U256::from(spent.saturating_add(pt.input)), comb)
                    {
                        self.price_breach = Some(err);
                        return;
                    }
                }
            }
            [first, rest @ ..] => {
                let Some(row) = self.candidates.get(*first) else {
                    return;
                };
                let (rest_min_in, _, rest_max_amt) = rest_summary(self.candidates, rest);
                for pt in row.points.iter().rev() {
                    if pt.input.saturating_add(rest_min_in) > rem_budget {
                        continue;
                    }
                    let next_amt = output.amount.saturating_add(pt.output.amount);
                    if next_amt.saturating_add(rest_max_amt) < self.target.output {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let next_spent = spent.saturating_add(pt.input);
                    let child_rem = self.limit.saturating_sub(next_spent);
                    if next_amt.saturating_add(subset_dantzig_amount_ub(
                        self.candidates,
                        rest,
                        child_rem,
                    )) < self.target.output
                    {
                        continue;
                    }
                    if self.nodes_left == 0 {
                        return;
                    }
                    self.nodes_left = self.nodes_left.saturating_sub(1);
                    self.check_topo_price_breach(
                        rest,
                        next_spent,
                        ProbeOutput {
                            amount: next_amt,
                            floor: output.floor.saturating_add(pt.output.floor),
                        },
                    );
                    if self.price_breach.is_some() {
                        return;
                    }
                }
            }
        }
    }
}

pub(super) fn pool_disjoint(a: &CandidatePath, b: &CandidatePath) -> bool {
    a.hops
        .iter()
        .all(|x| b.hops.iter().all(|y| x.pool_id != y.pool_id))
}

#[cfg(test)]
mod tests {
    use hpm_pool_state::{PoolId, TokenId};

    use super::*;
    use crate::subgraph::PathHop;

    fn mk_path(pools: &[u32]) -> CandidatePath {
        let hops = pools
            .iter()
            .enumerate()
            .map(|(i, &p)| PathHop {
                pool_id: PoolId(p),
                token_in: TokenId(u32::try_from(i).unwrap_or(0)),
                token_out: TokenId(u32::try_from(i.saturating_add(1)).unwrap_or(1)),
            })
            .collect();
        CandidatePath {
            hops,
            heuristic_score: 1_000,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "self-contained brute-force reference oracle for differential testing"
    )]
    fn exhaustive_reference(
        candidates: &[PathPoints<'_>],
        target: CoverTarget,
        limit: u128,
        max_splits: usize,
        finalist_limit: usize,
        gas_per_leg: u128,
        step_gas_div: u128,
    ) -> (Vec<(U256, U256)>, U256, bool) {
        #[expect(clippy::too_many_arguments, reason = "test oracle")]
        fn dfs(
            cands: &[PathPoints<'_>],
            start: usize,
            spent: u128,
            out: ProbeOutput,
            legs: &mut SmallVec<[(usize, u128); 6]>,
            target: CoverTarget,
            limit: u128,
            max_splits: usize,
            finalist_limit: usize,
            gas_per_leg: u128,
            step_gas_div: u128,
            best: &mut Vec<(u128, U256, U256, SmallVec<[usize; 6]>)>,
            max_out: &mut U256,
            breach: &mut bool,
        ) {
            *max_out = (*max_out).max(out.amount);
            let inp = U256::from(spent);
            if target.admits(inp, out) && !legs.is_empty() {
                let topo: SmallVec<[usize; 6]> = legs.iter().map(|&(i, _)| i).collect();
                let gas = gas_per_leg.saturating_mul(u128::try_from(legs.len()).unwrap_or(0));
                let step_gas: u128 = legs
                    .iter()
                    .map(|&(_, a)| a.checked_div(step_gas_div).unwrap_or(0))
                    .fold(0u128, u128::saturating_add);
                let cost = inp
                    .saturating_add(U256::from(gas))
                    .saturating_add(U256::from(step_gas));
                let existing = best.iter().position(|(_, _, _, t)| *t == topo);
                let key = (cost, core::cmp::Reverse(out.floor));
                if existing
                    .and_then(|i| best.get(i))
                    .is_none_or(|(_, pc, pf, _)| key < (*pc, core::cmp::Reverse(*pf)))
                {
                    if let Some(i) = existing {
                        best.remove(i);
                    }
                    best.push((spent, cost, out.floor, topo));
                    best.sort_by_key(|(_, c, f, _)| (*c, core::cmp::Reverse(*f)));
                    best.truncate(finalist_limit);
                }
            }
            if !*breach && target.price_breach(inp, out).is_some() {
                *breach = true;
            }
            if legs.len() >= max_splits {
                return;
            }
            for idx in start..cands.len() {
                let Some(row) = cands.get(idx) else {
                    continue;
                };
                if legs.iter().any(|&(ai, _)| {
                    cands
                        .get(ai)
                        .is_none_or(|a| !pool_disjoint(row.path, a.path))
                }) {
                    continue;
                }
                for pt in &row.points {
                    let Some(total) = spent.checked_add(pt.input) else {
                        break;
                    };
                    if total > limit {
                        continue;
                    }
                    legs.push((idx, pt.input));
                    dfs(
                        cands,
                        idx.saturating_add(1),
                        total,
                        ProbeOutput {
                            amount: out.amount.saturating_add(pt.output.amount),
                            floor: out.floor.saturating_add(pt.output.floor),
                        },
                        legs,
                        target,
                        limit,
                        max_splits,
                        finalist_limit,
                        gas_per_leg,
                        step_gas_div,
                        best,
                        max_out,
                        breach,
                    );
                    legs.pop();
                }
            }
        }

        let mut best = Vec::new();
        let mut max_out = U256::ZERO;
        let mut breach = false;
        let mut legs = SmallVec::new();
        dfs(
            candidates,
            0,
            0,
            ProbeOutput::default(),
            &mut legs,
            target,
            limit,
            max_splits,
            finalist_limit,
            gas_per_leg,
            step_gas_div,
            &mut best,
            &mut max_out,
            &mut breach,
        );
        let top = best.into_iter().map(|(_, c, f, _)| (c, f)).collect();
        (top, max_out, breach)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "100-case randomized differential harness covering constant-gas, large-gas, step-gas, conflicts, non-monotone curves, and price breaches"
    )]
    fn branch_and_bound_matches_exhaustive_reference_across_100_randomized_grids() {
        let mut rng = 0xD1B5_4A32_D192_ED03u64;
        let mut next_u64 = || -> u64 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng
        };

        for case in 0..100usize {
            let n_paths = 3usize.saturating_add(usize::try_from(next_u64() % 4).unwrap_or(0));
            let max_splits = 1usize.saturating_add(usize::try_from(next_u64() % 4).unwrap_or(0));
            let finalist_limit = 3usize;
            let limit = 25u128.saturating_add(u128::from(next_u64() % 35));
            let const_gas = case % 3 != 2;
            let gas_per_leg = if case % 5 == 1 {
                10_000u128
            } else {
                u128::from(next_u64() % 5)
            };
            let step_gas_div = if const_gas { 0u128 } else { 7u128 };
            let allow_conflicts = case % 3 == 0;
            let non_monotone_row = case % 7 == 0;

            let paths: Vec<CandidatePath> = (0..n_paths)
                .map(|i| {
                    let p0 = u32::try_from(i).unwrap_or(0);
                    if allow_conflicts && i > 0 && i % 2 == 0 {
                        mk_path(&[p0.saturating_sub(1), p0.saturating_add(100)])
                    } else {
                        mk_path(&[p0])
                    }
                })
                .collect();

            let mut raw_cands = Vec::with_capacity(n_paths);
            for (idx, p) in paths.iter().enumerate() {
                let n_pts = 4usize.saturating_add(usize::try_from(next_u64() % 6).unwrap_or(0));
                let mut pts = Vec::with_capacity(n_pts);
                let mut cur_in = 0u128;
                let mut cur_out = 0u64;
                for k in 0..n_pts {
                    cur_in =
                        cur_in.saturating_add(1u128.saturating_add(u128::from(next_u64() % 5)));
                    if cur_in > limit {
                        break;
                    }
                    let delta = if non_monotone_row && idx == 0 && k == n_pts.saturating_sub(1) {
                        cur_out = cur_out.saturating_sub(2);
                        0
                    } else if k % 3 == 2 {
                        0
                    } else {
                        1u64.saturating_add(next_u64() % 8)
                    };
                    cur_out = cur_out.saturating_add(delta);
                    let floor = cur_out.saturating_mul(95) / 100;
                    pts.push(Point {
                        input: cur_in,
                        output: ProbeOutput {
                            amount: U256::from(cur_out),
                            floor: U256::from(floor),
                        },
                    });
                }
                let gas_model = if const_gas {
                    PathGasModel::Constant
                } else {
                    PathGasModel::StepDependent
                };
                if let Some(row) = PathPoints::from_raw(idx, p, pts, gas_model) {
                    raw_cands.push(row);
                }
            }

            let target_out = U256::from(10u64.saturating_add(next_u64() % 55));
            let ref_floor = if case % 4 == 0 {
                target_out.saturating_add(U256::from(next_u64() % 20))
            } else {
                U256::ZERO
            };
            let target = CoverTarget {
                demand_index: 0,
                output: target_out,
                ceiling: U256::from(limit),
                reference_floor: ref_floor,
                slippage_bps: 500,
            };

            let (ref_covers, ref_max_out, ref_breach) = exhaustive_reference(
                &raw_cands,
                target,
                limit,
                max_splits,
                finalist_limit,
                gas_per_leg,
                step_gas_div,
            );
            let mut cost_fn =
                |ps: &[&CandidatePath], amts: &[U256]| -> Result<U256, RoutingError> {
                    let spent: U256 = amts.iter().copied().fold(U256::ZERO, U256::saturating_add);
                    let gas = gas_per_leg.saturating_mul(u128::try_from(ps.len()).unwrap_or(0));
                    let step_gas: u128 = amts
                        .iter()
                        .map(|a| {
                            u128::try_from(*a)
                                .unwrap_or(0)
                                .checked_div(step_gas_div)
                                .unwrap_or(0)
                        })
                        .fold(0u128, u128::saturating_add);
                    Ok(spent
                        .saturating_add(U256::from(gas))
                        .saturating_add(U256::from(step_gas)))
                };
            let got = run_grid_search(
                &mut raw_cands,
                target,
                GridSearchConfig {
                    limit,
                    exact_grid: true,
                    disjoint: !allow_conflicts,
                    max_splits,
                    finalist_limit,
                },
                &mut cost_fn,
            )
            .unwrap();

            assert_eq!(
                got.covers.len(),
                ref_covers.len(),
                "case {case}: cover count mismatch"
            );
            for (rank, (&(ref_cost, _), (shape, spent))) in
                ref_covers.iter().zip(got.covers.iter()).enumerate()
            {
                let got_gas =
                    gas_per_leg.saturating_mul(u128::try_from(shape.paths.len()).unwrap_or(0));
                let got_step: u128 = shape
                    .weights
                    .iter()
                    .map(|&w| w.checked_div(step_gas_div).unwrap_or(0))
                    .fold(0u128, u128::saturating_add);
                let got_cost = spent
                    .saturating_add(U256::from(got_gas))
                    .saturating_add(U256::from(got_step));
                assert_eq!(
                    got_cost, ref_cost,
                    "case {case} rank {rank}: cost mismatch (const_gas={const_gas})"
                );
            }
            if ref_covers.is_empty() {
                assert_eq!(
                    got.max_out, ref_max_out,
                    "case {case}: unreachable max_out mismatch"
                );
                assert_eq!(
                    got.price_breach.is_some(),
                    ref_breach,
                    "case {case}: unreachable price_breach mismatch"
                );
            }
        }
    }

    #[test]
    fn unreachable_fast_path_proves_completeness_and_exact_max_out_under_conflicts() {
        let p0 = mk_path(&[0]);
        let p1 = mk_path(&[0, 1]);
        let p2 = mk_path(&[2]);
        let make_row = |idx: usize, p: &'static CandidatePath, max_in: u128, max_out: u64| {
            PathPoints::from_raw(
                idx,
                p,
                vec![
                    Point {
                        input: max_in / 2,
                        output: ProbeOutput {
                            amount: U256::from(max_out / 2),
                            floor: U256::from(max_out / 2),
                        },
                    },
                    Point {
                        input: max_in,
                        output: ProbeOutput {
                            amount: U256::from(max_out),
                            floor: U256::from(max_out),
                        },
                    },
                ],
                PathGasModel::Constant,
            )
            .unwrap()
        };
        let p0_ref: &'static CandidatePath = Box::leak(Box::new(p0));
        let p1_ref: &'static CandidatePath = Box::leak(Box::new(p1));
        let p2_ref: &'static CandidatePath = Box::leak(Box::new(p2));
        let mut cands = vec![
            make_row(0, p0_ref, 40, 100),
            make_row(1, p1_ref, 40, 90),
            make_row(2, p2_ref, 40, 80),
        ];
        let target = CoverTarget {
            demand_index: 0,
            output: U256::from(500u64),
            ceiling: U256::from(100u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let mut cost_fn = |_: &[&CandidatePath], amts: &[U256]| -> Result<U256, RoutingError> {
            Ok(amts.iter().copied().fold(U256::ZERO, U256::saturating_add))
        };
        let out = run_grid_search(
            &mut cands,
            target,
            GridSearchConfig {
                limit: 100,
                exact_grid: true,
                disjoint: false,
                max_splits: 2,
                finalist_limit: 3,
            },
            &mut cost_fn,
        )
        .unwrap();
        assert_eq!(out.covers.len(), 0);
        assert!(out.price_breach.is_none());
        assert_eq!(out.max_out, U256::from(180u64));
        assert!(!out.complete);

        let mut disjoint_cands = vec![make_row(0, p0_ref, 40, 100), make_row(1, p2_ref, 40, 80)];
        let out_disjoint = run_grid_search(
            &mut disjoint_cands,
            target,
            GridSearchConfig {
                limit: 100,
                exact_grid: true,
                disjoint: true,
                max_splits: 2,
                finalist_limit: 3,
            },
            &mut cost_fn,
        )
        .unwrap();
        assert_eq!(out_disjoint.covers.len(), 0);
        assert_eq!(out_disjoint.max_out, U256::from(180u64));
        assert!(out_disjoint.complete);
    }

    #[test]
    fn budget_constrained_unreachable_proves_exact_max_out_with_dantzig_bound() {
        let paths: Vec<CandidatePath> = (0..6u32).map(|i| mk_path(&[i])).collect();
        let mut cands = Vec::new();
        for (i, p) in paths.iter().enumerate() {
            let cap = 30u128.saturating_add(u128::try_from(i).unwrap_or(0).saturating_mul(12));
            let num = 110u64.saturating_sub(u64::try_from(i).unwrap_or(0).saturating_mul(3));
            let pts: Vec<Point> = (1..=cap)
                .map(|x| {
                    let out = u128::from(num).saturating_mul(x) / 100;
                    Point {
                        input: x,
                        output: ProbeOutput {
                            amount: U256::from(out),
                            floor: U256::from(out),
                        },
                    }
                })
                .collect();
            cands.push(PathPoints::from_raw(i, p, pts, PathGasModel::Constant).unwrap());
        }
        let target = CoverTarget {
            demand_index: 0,
            output: U256::from(300u64),
            ceiling: U256::from(180u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let mut cost_fn = |_: &[&CandidatePath], amts: &[U256]| -> Result<U256, RoutingError> {
            Ok(amts.iter().copied().fold(U256::ZERO, U256::saturating_add))
        };
        let out = run_grid_search(
            &mut cands,
            target,
            GridSearchConfig {
                limit: 180,
                exact_grid: true,
                disjoint: true,
                max_splits: 4,
                finalist_limit: 3,
            },
            &mut cost_fn,
        )
        .unwrap();
        assert_eq!(out.covers.len(), 0);
        assert!(out.complete);
        assert!(out.max_out >= U256::from(187u64));
    }
}

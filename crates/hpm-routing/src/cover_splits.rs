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

type Rate = (U256, u128);
type GridLegs = SmallVec<[(usize, u128); 6]>;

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

#[derive(Clone, Copy, Default)]
struct TopoPrefix {
    start: usize,
    min_in: u128,
    max_floor: U256,
    max_amt: U256,
}

struct TopoCoverState {
    const_gas: bool,
    spent_cap: u128,
    best_const: Option<(u128, ProbeOutput, GridLegs)>,
}

impl TopoCoverState {
    fn update_const(&mut self, spent: u128, out: ProbeOutput, legs: &GridLegs) {
        let key = (spent, core::cmp::Reverse(out.floor));
        if self
            .best_const
            .as_ref()
            .is_none_or(|b| key < (b.0, core::cmp::Reverse(b.1.floor)))
        {
            self.best_const = Some((spent, out, GridLegs::from_slice(legs)));
            self.spent_cap = self.spent_cap.min(spent);
        }
    }
}

#[inline]
fn add_probe(a: ProbeOutput, b: ProbeOutput) -> Option<ProbeOutput> {
    Some(ProbeOutput {
        amount: a.amount.checked_add(b.amount)?,
        floor: a.floor.checked_add(b.floor)?,
    })
}

#[inline]
fn rate_cmp_desc(a: Rate, b: Rate) -> core::cmp::Ordering {
    U512::from(b.0)
        .saturating_mul(U512::from(a.1))
        .cmp(&U512::from(a.0).saturating_mul(U512::from(b.1)))
}

#[inline]
fn rate_gt(a: Rate, b: Rate) -> bool {
    rate_cmp_desc(a, b).is_lt()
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
    best_amount_rate: Rate,
    eff_amount_cap: u128,
    best_floor_rate: Rate,
    is_monotone: bool,
    const_gas: bool,
}

impl<'a> PathPoints<'a> {
    fn from_raw(orig_index: usize, path: &'a CandidatePath, mut pts: Vec<Point>) -> Option<Self> {
        if pts.is_empty() {
            return None;
        }
        let is_monotone = pts.windows(2).all(|w| {
            matches!(w, [a, b] if b.input > a.input
                && b.output.amount >= a.output.amount
                && b.output.floor >= a.output.floor)
        });
        if is_monotone {
            let mut prev: Option<ProbeOutput> = None;
            pts.retain(|pt| {
                let keep =
                    prev.is_none_or(|p| pt.output.amount > p.amount || pt.output.floor > p.floor);
                if keep {
                    prev = Some(pt.output);
                }
                keep
            });
        }
        let (mut min_in, mut max_amt, mut max_amt_in, mut max_flr) =
            (u128::MAX, U256::ZERO, 0u128, U256::ZERO);
        let (mut amt_rate, mut flr_rate) = ((U256::ZERO, 1u128), (U256::ZERO, 1u128));
        for &pt in &pts {
            min_in = min_in.min(pt.input);
            max_flr = max_flr.max(pt.output.floor);
            if pt.output.amount > max_amt {
                (max_amt, max_amt_in) = (pt.output.amount, pt.input);
            }
            if pt.input > 0 {
                let (ar, fr) = ((pt.output.amount, pt.input), (pt.output.floor, pt.input));
                if rate_gt(ar, amt_rate) {
                    amt_rate = ar;
                }
                if rate_gt(fr, flr_rate) {
                    flr_rate = fr;
                }
            }
        }
        let eff_cap = u256_mul_div_floor(max_amt, U256::from(amt_rate.1), amt_rate.0)
            .ok()
            .and_then(|v| u128::try_from(v).ok())
            .map_or(0, |v| v.min(max_amt_in));
        Some(Self {
            orig_index,
            path,
            points: pts,
            min_input: min_in,
            max_amount: max_amt,
            max_amount_input: max_amt_in,
            max_floor: max_flr,
            best_amount_rate: amt_rate,
            eff_amount_cap: eff_cap,
            best_floor_rate: flr_rate,
            is_monotone,
            const_gas: true,
        })
    }

    #[inline]
    fn best_amount_at(&self, rem: u128) -> Option<(u128, U256)> {
        if self.max_amount_input > 0 && self.max_amount_input <= rem {
            return Some((self.max_amount_input, self.max_amount));
        }
        let pt = if self.is_monotone {
            let idx = self.points.partition_point(|p| p.input <= rem);
            idx.checked_sub(1).and_then(|i| self.points.get(i))
        } else {
            self.points
                .iter()
                .filter(|p| p.input <= rem)
                .max_by_key(|p| p.output.amount)
        }?;
        Some((pt.input, pt.output.amount))
    }
}

fn path_has_constant_gas(view: SnapshotView<'_>, path: &CandidatePath) -> bool {
    use PoolKindTag::{AeroCl, DiscreteBin, UniV3, UniV4};
    let csr = &view.snapshot().csr;
    !path.hops.is_empty()
        && path.hops.iter().all(|h| {
            csr.locator(h.pool_id)
                .is_some_and(|l| !matches!(l.protocol_tag, UniV3 | AeroCl | UniV4 | DiscreteBin))
        })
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
    top_sums: SmallVec<[(U256, U256); 96]>,
    best_floor_rate: SmallVec<[Rate; 49]>,
}

impl SuffixBounds {
    fn build(cands: &[PathPoints<'_>], max_splits: usize) -> Self {
        let (n, cap_r) = (cands.len(), max_splits.min(cands.len()));
        let stride = cap_r.saturating_add(1);
        let mut top_sums = SmallVec::from_elem(
            (U256::ZERO, U256::ZERO),
            n.saturating_add(1).saturating_mul(stride),
        );
        let mut best_floor_rate = SmallVec::from_elem((U256::ZERO, 1u128), n.saturating_add(1));
        let (mut flrs, mut amts): (SmallVec<[U256; 16]>, SmallVec<[U256; 16]>) = Default::default();
        let mut cur_rate = (U256::ZERO, 1u128);
        for (start, row) in cands.iter().enumerate().rev() {
            flrs.insert(flrs.partition_point(|&v| v > row.max_floor), row.max_floor);
            amts.insert(
                amts.partition_point(|&v| v > row.max_amount),
                row.max_amount,
            );
            flrs.truncate(cap_r);
            amts.truncate(cap_r);
            if rate_gt(row.best_floor_rate, cur_rate) {
                cur_rate = row.best_floor_rate;
            }
            if let Some(s) = best_floor_rate.get_mut(start) {
                *s = cur_rate;
            }
            let (base, mut fa, mut aa) = (start.saturating_mul(stride), U256::ZERO, U256::ZERO);
            for (k, r) in (1..=cap_r).enumerate() {
                fa = fa.saturating_add(flrs.get(k).copied().unwrap_or(U256::ZERO));
                aa = aa.saturating_add(amts.get(k).copied().unwrap_or(U256::ZERO));
                if let Some(s) = top_sums.get_mut(base.saturating_add(r)) {
                    *s = (fa, aa);
                }
            }
        }
        Self {
            max_splits: cap_r,
            stride,
            top_sums,
            best_floor_rate,
        }
    }

    #[inline]
    fn suffix_pair(&self, start: usize, rem: usize) -> (U256, U256) {
        self.top_sums
            .get(
                start
                    .saturating_mul(self.stride)
                    .saturating_add(rem.min(self.max_splits)),
            )
            .copied()
            .unwrap_or((U256::ZERO, U256::ZERO))
    }

    #[inline]
    fn min_extra_input(&self, start: usize, need: U256) -> Option<u128> {
        if need.is_zero() {
            return Some(0);
        }
        let &(rf, ri) = self.best_floor_rate.get(start)?;
        u256_mul_div_floor(need, U256::from(ri), rf)
            .ok()
            .and_then(|v| u128::try_from(v).ok())
    }
}

#[inline]
fn conflicts_with(cands: &[PathPoints<'_>], idx: usize, active: &[usize]) -> bool {
    let Some(row) = cands.get(idx) else {
        return true;
    };
    active.iter().any(|&i| {
        cands
            .get(i)
            .is_none_or(|a| !pool_disjoint(row.path, a.path))
    })
}

/// Exact Dantzig LP upper bound on `amount` over `topo` followed by optional suffix `cands[suffix..]`.
#[inline]
fn dantzig_amount_ub(
    cands: &[PathPoints<'_>],
    topo: &[usize],
    suffix: Option<usize>,
    mut rem_b: u128,
) -> U256 {
    let mut acc = U256::ZERO;
    let iter = topo.iter().filter_map(|&i| cands.get(i)).chain(
        suffix
            .into_iter()
            .flat_map(|s| cands.get(s..).unwrap_or_default()),
    );
    for row in iter {
        if rem_b == 0 || row.best_amount_rate.0.is_zero() {
            break;
        }
        if rem_b >= row.eff_amount_cap {
            rem_b = rem_b.saturating_sub(row.eff_amount_cap);
            acc = acc.saturating_add(row.max_amount);
        } else {
            let part = u256_mul_div_ceil(
                U256::from(rem_b),
                row.best_amount_rate.0,
                U256::from(row.best_amount_rate.1),
            )
            .unwrap_or(U256::MAX)
            .min(row.max_amount);
            acc = acc.saturating_add(part);
            break;
        }
    }
    acc
}

#[inline]
fn sort_by_floor_rate_desc(cands: &[PathPoints<'_>], topo: &[usize]) -> SmallVec<[usize; 6]> {
    let mut order: SmallVec<[usize; 6]> = SmallVec::from_slice(topo);
    let rate = |i: usize| cands.get(i).map_or((U256::ZERO, 1), |r| r.best_floor_rate);
    if order.len() > 1 {
        order.sort_by(|&a, &b| rate_cmp_desc(rate(a), rate(b)));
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
        let r = row.best_floor_rate;
        let lb = u256_mul_div_floor(take_f, U256::from(r.1), r.0).ok()?;
        lp_lb = lp_lb.checked_add(u128::try_from(lb).ok()?)?;
        rem_f = rem_f.saturating_sub(take_f);
    }
    rem_f.is_zero().then_some(lp_lb.max(min_sum))
}

#[inline]
fn rest_summary(cands: &[PathPoints<'_>], rest: &[usize]) -> (u128, U256, U256) {
    let (mut min_in, mut max_flr, mut max_amt) = (0u128, U256::ZERO, U256::ZERO);
    for &i in rest {
        if let Some(r) = cands.get(i) {
            min_in = min_in.saturating_add(r.min_input);
            max_flr = max_flr.saturating_add(r.max_floor);
            max_amt = max_amt.saturating_add(r.max_amount);
        }
    }
    (min_in, max_flr, max_amt)
}

fn sample_path_points(
    view: SnapshotView<'_>,
    path: &CandidatePath,
    high: u128,
    samples: u128,
    slippage_bps: u16,
) -> Vec<Point> {
    let mut raw = Vec::with_capacity(usize::try_from(samples).unwrap_or_default());
    let step_in = |s: u128| {
        if samples == high {
            U256::from(s)
        } else {
            u256_mul_div_floor(U256::from(high), U256::from(s), U256::from(samples))
                .unwrap_or(U256::ZERO)
        }
    };
    if let [hop] = path.hops.as_slice()
        && pool_address_in_snapshot(view.snapshot(), hop.pool_id).is_ok()
        && let Ok(mut prep) = view.prepare_for_execution(hop.pool_id, hop.token_in, hop.token_out)
    {
        for s in 1..=samples {
            let inp_u = step_in(s);
            match prep.quote(inp_u) {
                Ok(q) if !q.amount_out.is_zero() => {
                    let flr = if slippage_bps == 0 {
                        Ok(q.amount_out)
                    } else {
                        apply_slippage_floor(q.amount_out, slippage_bps)
                    };
                    if let (Ok(input), Ok(floor)) = (u128::try_from(inp_u), flr) {
                        let output = ProbeOutput {
                            amount: q.amount_out,
                            floor,
                        };
                        raw.push(Point { input, output });
                    }
                }
                Err(
                    ProtocolError::CapacityCapExceeded { .. } | ProtocolError::PoolPaused { .. },
                ) => {
                    break;
                }
                _ => {}
            }
        }
        return raw;
    }
    let shape = SplitShape {
        paths: smallvec::smallvec![path.clone()],
        weights: smallvec::smallvec![1],
    };
    let mut probe = ShapeProbe::new_in_view(view, &shape).with_hop_slippage(slippage_bps);
    for s in 1..=samples {
        let inp_u = step_in(s);
        if let Ok(output) = probe.quote(inp_u, slippage_bps)
            && !output.amount.is_zero()
            && let Ok(input) = u128::try_from(inp_u)
        {
            raw.push(Point { input, output });
        }
    }
    raw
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
                .map_or(limit, |v| v.min(limit))
        };
        let samples = if exact_grid {
            high
        } else {
            high.min(SAMPLED_LEVELS)
        };
        let pts = sample_path_points(view, path, high, samples, target.slippage_bps);
        if let Some(mut row) = PathPoints::from_raw(orig_index, path, pts) {
            row.const_gas = path_has_constant_gas(view, path);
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
    mut target: CoverTarget,
    cfg: GridSearchConfig,
    input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
) -> Result<GridOutcome, RoutingError> {
    candidates.sort_by(|a, b| {
        rate_cmp_desc(a.best_amount_rate, b.best_amount_rate)
            .then_with(|| rate_cmp_desc(a.best_floor_rate, b.best_floor_rate))
            .then_with(|| b.max_amount.cmp(&a.max_amount))
            .then_with(|| a.orig_index.cmp(&b.orig_index))
    });
    let max_k = cfg.max_splits.min(candidates.len());
    let bounds = SuffixBounds::build(candidates, max_k);
    let global_ub =
        bounds
            .suffix_pair(0, max_k)
            .1
            .min(dantzig_amount_ub(candidates, &[], Some(0), cfg.limit));
    let seeded_max = greedy_seed_max_out(candidates, cfg.limit, max_k);
    let unreachable = global_ub < target.output;
    if unreachable {
        target.reference_floor = U256::ZERO;
    }
    let mut search = GridSearch {
        candidates,
        bounds: &bounds,
        target,
        unreachable,
        limit: cfg.limit,
        nodes_left: MAX_GRID_NODES,
        best: Vec::new(),
        finalist_limit: cfg.finalist_limit,
        max_out: seeded_max,
        price_breach: None,
    };
    let mut topo: SmallVec<[usize; 6]> = SmallVec::new();
    let zero_p = TopoPrefix::default();
    if !unreachable {
        for k in 1..=max_k {
            search.visit_topologies(k, zero_p, &mut topo, input_cost)?;
        }
    } else if seeded_max < global_ub {
        for k in (1..=max_k).rev() {
            search.visit_topologies(k, zero_p, &mut topo, input_cost)?;
        }
    }
    Ok(GridOutcome {
        covers: search
            .best
            .into_iter()
            .map(|e| {
                let (paths, weights) = e
                    .legs
                    .into_iter()
                    .filter_map(|(i, inp)| candidates.get(i).map(|r| (r.path.clone(), inp)))
                    .unzip();
                (SplitShape { paths, weights }, U256::from(e.spent))
            })
            .collect(),
        max_out: search.max_out,
        complete: cfg.exact_grid && cfg.disjoint && search.nodes_left != 0,
        price_breach: search.price_breach,
    })
}

fn greedy_seed_max_out(cands: &[PathPoints<'_>], limit: u128, max_splits: usize) -> U256 {
    let eval = |order: &[usize]| -> U256 {
        let (mut spent, mut out, mut chosen) = (0u128, U256::ZERO, SmallVec::<[usize; 6]>::new());
        for &idx in order {
            let rem = limit.saturating_sub(spent);
            if chosen.len() >= max_splits || rem == 0 {
                break;
            }
            if !conflicts_with(cands, idx, &chosen)
                && let Some((inp, amt)) = cands.get(idx).and_then(|r| r.best_amount_at(rem))
            {
                (spent, out) = (spent.saturating_add(inp), out.saturating_add(amt));
                chosen.push(idx);
            }
        }
        out
    };
    let mut order: SmallVec<[usize; 48]> = (0..cands.len()).collect();
    let rate_out = eval(&order);
    let max_a = |i: usize| cands.get(i).map_or(U256::ZERO, |c| c.max_amount);
    order.sort_by(|&a, &b| max_a(b).cmp(&max_a(a)).then_with(|| a.cmp(&b)));
    rate_out.max(eval(&order))
}

struct BestCover {
    spent: u128,
    cost: U256,
    floor: U256,
    legs: GridLegs,
}

impl BestCover {
    #[inline]
    const fn key(&self) -> (U256, core::cmp::Reverse<U256>) {
        (self.cost, core::cmp::Reverse(self.floor))
    }
}

struct GridSearch<'a, 'p> {
    candidates: &'a [PathPoints<'p>],
    bounds: &'a SuffixBounds,
    target: CoverTarget,
    unreachable: bool,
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
        (self.best.len() >= self.finalist_limit)
            .then(|| self.best.last())
            .flatten()
            .map_or(self.limit, |w| {
                u128::try_from(w.cost).unwrap_or(self.limit).min(self.limit)
            })
    }

    #[inline]
    fn need_breach(&self) -> bool {
        !self.target.reference_floor.is_zero()
            && self.best.is_empty()
            && self.price_breach.is_none()
    }

    #[inline]
    fn want_max_out(&self, amt_ub: U256) -> bool {
        self.best.is_empty()
            && (amt_ub > self.max_out || (self.need_breach() && amt_ub >= self.target.output))
    }

    fn record_cover(
        &mut self,
        spent: u128,
        output: ProbeOutput,
        legs: &GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<bool, RoutingError> {
        self.max_out = self.max_out.max(output.amount);
        let existing = self.best.iter().position(|p| {
            p.legs.len() == legs.len()
                && p.legs.iter().zip(legs.iter()).all(|(&(ai, _), &(bi, _))| {
                    self.candidates
                        .get(ai)
                        .zip(self.candidates.get(bi))
                        .is_some_and(|(a, b)| a.path.hops == b.path.hops)
                })
        });
        let existing_key = existing.and_then(|i| self.best.get(i)).map(BestCover::key);
        let lb = (U256::from(spent), core::cmp::Reverse(output.floor));
        let bound = existing_key.or_else(|| {
            (self.best.len() >= self.finalist_limit)
                .then(|| self.best.last().map(BestCover::key))
                .flatten()
        });
        if bound.is_some_and(|b| lb >= b) {
            return Ok(true);
        }
        let (paths, amounts): (SmallVec<[&CandidatePath; 6]>, SmallVec<[U256; 6]>) = legs
            .iter()
            .filter_map(|&(i, a)| self.candidates.get(i).map(|r| (r.path, U256::from(a))))
            .unzip();
        let cost = match input_cost(&paths, &amounts) {
            Ok(c) => c,
            Err(e) if e.is_trade_local() => return Ok(false),
            Err(e) => return Err(e),
        };
        let actual = (cost, core::cmp::Reverse(output.floor));
        if existing_key.is_none_or(|k| actual < k) {
            if let Some(i) = existing {
                self.best.remove(i);
            }
            self.best.push(BestCover {
                spent,
                cost,
                floor: output.floor,
                legs: GridLegs::from_slice(legs),
            });
            self.best.sort_by_key(BestCover::key);
            self.best.truncate(self.finalist_limit);
        }
        Ok(true)
    }

    fn visit_topologies(
        &mut self,
        target_k: usize,
        p: TopoPrefix,
        topo: &mut SmallVec<[usize; 6]>,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        if self.nodes_left == 0 {
            return Ok(());
        }
        if topo.len() == target_k {
            return self.evaluate_topology(topo, p.max_floor, p.max_amt, input_cost);
        }
        let rem = target_k.saturating_sub(topo.len());
        if p.start.saturating_add(rem) > self.candidates.len() {
            return Ok(());
        }
        let (suf_floor, suf_amt) = self.bounds.suffix_pair(p.start, rem);
        let cost_cap = self.cost_budget_cap();
        let can_cover = !self.unreachable
            && p.max_floor.saturating_add(suf_floor) >= self.target.output
            && p.min_in <= cost_cap
            && self
                .bounds
                .min_extra_input(p.start, self.target.output.saturating_sub(p.max_floor))
                .is_some_and(|lb| p.min_in.checked_add(lb).is_some_and(|t| t <= cost_cap));
        let keep_amt = self.best.is_empty()
            && self.want_max_out(p.max_amt.saturating_add(suf_amt).min(dantzig_amount_ub(
                self.candidates,
                topo,
                Some(p.start),
                self.limit,
            )));
        if !can_cover && !keep_amt {
            return Ok(());
        }
        for idx in p.start..=self.candidates.len().saturating_sub(rem) {
            if self.nodes_left == 0 {
                return Ok(());
            }
            if let Some(row) = self.candidates.get(idx)
                && let Some(min_in) = p.min_in.checked_add(row.min_input)
                && min_in <= self.limit
                && !conflicts_with(self.candidates, idx, topo)
            {
                topo.push(idx);
                let next = TopoPrefix {
                    start: idx.saturating_add(1),
                    min_in,
                    max_floor: p.max_floor.saturating_add(row.max_floor),
                    max_amt: p.max_amt.saturating_add(row.max_amount),
                };
                self.visit_topologies(target_k, next, topo, input_cost)?;
                topo.pop();
            }
        }
        Ok(())
    }

    #[inline]
    fn live_cap(&self, state: &TopoCoverState) -> u128 {
        self.cost_budget_cap().min(state.spent_cap)
    }

    fn evaluate_topology(
        &mut self,
        topo: &[usize],
        topo_max_floor: U256,
        topo_max_amt: U256,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let cost_cap = self.cost_budget_cap();
        let can_cover = !self.unreachable
            && topo_max_floor >= self.target.output
            && sorted_min_input_for_floor(
                self.candidates,
                &sort_by_floor_rate_desc(self.candidates, topo),
                self.target.output,
            )
            .is_some_and(|lb| lb <= cost_cap);
        let amt_ub = if self.best.is_empty() {
            topo_max_amt.min(dantzig_amount_ub(self.candidates, topo, None, self.limit))
        } else {
            U256::ZERO
        };
        if !can_cover && !self.want_max_out(amt_ub) {
            return Ok(());
        }
        self.nodes_left = self.nodes_left.saturating_sub(1);
        if can_cover {
            let const_gas = topo
                .iter()
                .all(|&i| self.candidates.get(i).is_some_and(|r| r.const_gas));
            let mut state = TopoCoverState {
                const_gas,
                spent_cap: cost_cap,
                best_const: None,
            };
            let mut legs = GridLegs::new();
            loop {
                self.solve_topo_cover(
                    topo,
                    0,
                    ProbeOutput::default(),
                    &mut state,
                    &mut legs,
                    input_cost,
                )?;
                if state.const_gas
                    && let Some((spent, out, best_legs)) = state.best_const.take()
                    && !self.record_cover(spent, out, &best_legs, input_cost)?
                {
                    (state.const_gas, state.spent_cap) = (false, self.cost_budget_cap());
                    continue;
                }
                break;
            }
        }
        if self.want_max_out(amt_ub) {
            if !self.need_breach()
                && let Some((_, sum_amt)) =
                    topo.iter().try_fold((0u128, U256::ZERO), |(s, a), &idx| {
                        let r = self.candidates.get(idx)?;
                        let next = s.checked_add(r.max_amount_input)?;
                        (next <= self.limit).then_some((next, a.saturating_add(r.max_amount)))
                    })
            {
                self.max_out = self.max_out.max(sum_amt);
            } else {
                self.solve_topo_max_out_rec(topo, 0, ProbeOutput::default());
            }
        }
        Ok(())
    }

    fn solve_topo_max_out_rec(&mut self, topo: &[usize], spent: u128, out: ProbeOutput) {
        let rem_budget = self.limit.saturating_sub(spent);
        let need_b = self.need_breach();
        match topo {
            [] => {
                self.max_out = self.max_out.max(out.amount);
                if need_b {
                    self.price_breach = self.target.price_breach(U256::from(spent), out);
                }
            }
            &[idx] if !need_b => {
                if let Some((_, amt)) = self
                    .candidates
                    .get(idx)
                    .and_then(|r| r.best_amount_at(rem_budget))
                {
                    self.max_out = self.max_out.max(out.amount.saturating_add(amt));
                }
            }
            [first, rest @ ..] => {
                let Some(row) = self.candidates.get(*first) else {
                    return;
                };
                let (rest_min_in, _, rest_max_amt) = rest_summary(self.candidates, rest);
                let max_in = rem_budget.saturating_sub(rest_min_in);
                for pt in row.points.iter().rev() {
                    if pt.input > max_in {
                        continue;
                    }
                    let next_amt = out.amount.saturating_add(pt.output.amount);
                    if !self.want_max_out(next_amt.saturating_add(rest_max_amt)) {
                        if row.is_monotone {
                            break;
                        }
                        continue;
                    }
                    let next_spent = spent.saturating_add(pt.input);
                    if !rest.is_empty() {
                        let ub = next_amt.saturating_add(dantzig_amount_ub(
                            self.candidates,
                            rest,
                            None,
                            self.limit.saturating_sub(next_spent),
                        ));
                        if !self.want_max_out(ub) {
                            continue;
                        }
                        if self.nodes_left == 0 {
                            return;
                        }
                        self.nodes_left = self.nodes_left.saturating_sub(1);
                    }
                    let comb = ProbeOutput {
                        amount: next_amt,
                        floor: out.floor.saturating_add(pt.output.floor),
                    };
                    self.solve_topo_max_out_rec(rest, next_spent, comb);
                }
            }
        }
    }

    fn solve_topo_cover_leaf(
        &mut self,
        idx: usize,
        spent: u128,
        output: ProbeOutput,
        state: &mut TopoCoverState,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let Some(row) = self.candidates.get(idx) else {
            return Ok(());
        };
        let need_floor = self.target.output.saturating_sub(output.floor);
        let rem_b = self.live_cap(state).saturating_sub(spent);
        let slice = if row.is_monotone {
            let hi = row.points.partition_point(|p| p.input <= rem_b);
            let lo = row
                .points
                .get(..hi)
                .map_or(hi, |s| s.partition_point(|p| p.output.floor < need_floor));
            row.points.get(lo..hi).unwrap_or_default()
        } else {
            row.points.as_slice()
        };
        for pt in slice {
            let Some(total) = spent.checked_add(pt.input) else {
                break;
            };
            if total > self.live_cap(state) {
                if row.is_monotone {
                    break;
                }
                continue;
            }
            let Some(comb) = add_probe(output, pt.output) else {
                continue;
            };
            let total_u = U256::from(total);
            if self.target.admits(total_u, comb) {
                legs.push((idx, pt.input));
                let ok = if state.const_gas {
                    self.max_out = self.max_out.max(comb.amount);
                    state.update_const(total, comb, legs);
                    true
                } else {
                    self.record_cover(total, comb, legs, input_cost)?
                };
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

    fn solve_const_monotone_pair(
        &mut self,
        (ia, ib): (usize, usize),
        spent: u128,
        output: ProbeOutput,
        state: &mut TopoCoverState,
        legs: &mut GridLegs,
    ) {
        let (Some(ra), Some(rb)) = (self.candidates.get(ia), self.candidates.get(ib)) else {
            return;
        };
        let need_floor = self.target.output.saturating_sub(output.floor);
        let mut j = rb.points.len();
        for pt_a in &ra.points {
            let live_cap = self.live_cap(state);
            let Some(sa) = spent.checked_add(pt_a.input) else {
                break;
            };
            if sa.saturating_add(rb.min_input) > live_cap {
                break;
            }
            while j > 0
                && rb.points.get(j.saturating_sub(1)).is_some_and(|pb| {
                    pt_a.output.floor.saturating_add(pb.output.floor) >= need_floor
                })
            {
                j = j.saturating_sub(1);
            }
            if let Some(pt_b) = rb.points.get(j)
                && let Some(total) = sa.checked_add(pt_b.input)
                && total <= live_cap
                && let Some(comb) =
                    add_probe(output, pt_a.output).and_then(|c| add_probe(c, pt_b.output))
            {
                self.max_out = self.max_out.max(comb.amount);
                let saved = legs.len();
                legs.extend_from_slice(&[(ia, pt_a.input), (ib, pt_b.input)]);
                state.update_const(total, comb, legs);
                legs.truncate(saved);
            }
        }
    }

    fn solve_topo_cover(
        &mut self,
        topo: &[usize],
        spent: u128,
        output: ProbeOutput,
        state: &mut TopoCoverState,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let [first, rest @ ..] = topo else {
            return Ok(());
        };
        if rest.is_empty() {
            return self.solve_topo_cover_leaf(*first, spent, output, state, legs, input_cost);
        }
        if let &[ib] = rest
            && state.const_gas
            && self.target.reference_floor.is_zero()
            && self.candidates.get(*first).is_some_and(|r| r.is_monotone)
            && self.candidates.get(ib).is_some_and(|r| r.is_monotone)
        {
            self.solve_const_monotone_pair((*first, ib), spent, output, state, legs);
            return Ok(());
        }
        let Some(row) = self.candidates.get(*first) else {
            return Ok(());
        };
        let rest_sorted = sort_by_floor_rate_desc(self.candidates, rest);
        let (rest_min_in, rest_max_floor, _) = rest_summary(self.candidates, rest);
        for pt in row.points.iter().rev() {
            let live_cap = self.live_cap(state);
            let Some(total) = spent
                .checked_add(pt.input)
                .filter(|&t| t.saturating_add(rest_min_in) <= live_cap)
            else {
                continue;
            };
            let Some(comb) = add_probe(output, pt.output) else {
                continue;
            };
            if comb.floor.saturating_add(rest_max_floor) < self.target.output {
                if row.is_monotone {
                    break;
                }
                continue;
            }
            let child_need = self.target.output.saturating_sub(comb.floor);
            let rem_cap = live_cap.saturating_sub(total);
            if !child_need.is_zero()
                && sorted_min_input_for_floor(self.candidates, &rest_sorted, child_need)
                    .is_none_or(|lb| lb > rem_cap)
            {
                continue;
            }
            if self.nodes_left == 0 {
                return Ok(());
            }
            self.nodes_left = self.nodes_left.saturating_sub(1);
            legs.push((*first, pt.input));
            self.solve_topo_cover(rest, total, comb, state, legs, input_cost)?;
            legs.pop();
        }
        Ok(())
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
                if let Some(mut row) = PathPoints::from_raw(idx, p, pts) {
                    row.const_gas = const_gas;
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
            cands.push(PathPoints::from_raw(i, p, pts).unwrap());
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

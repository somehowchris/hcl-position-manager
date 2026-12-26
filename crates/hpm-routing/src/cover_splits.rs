//! Deterministic repair search for exact-output splits that proportional shapes can miss.

#![expect(
    clippy::redundant_pub_crate,
    reason = "router helpers must remain internal"
)]

use alloy_primitives::U256;
use hpm_pool_state::PoolSnapshot;
use smallvec::SmallVec;

use crate::error::RoutingError;
use crate::num::u256_mul_div_floor;
use crate::replay::{ProbeOutput, ShapeProbe, SplitShape};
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
    pub(super) fn floor_at(self, input: U256) -> Option<U256> {
        u256_mul_div_floor(self.reference_floor, input, self.ceiling).ok()
    }

    pub(super) fn admits(self, input: U256, output: ProbeOutput) -> bool {
        output.floor >= self.output
            && self
                .floor_at(input)
                .is_some_and(|floor| output.floor >= floor)
    }

    pub(super) fn price_breach(self, input: U256, output: ProbeOutput) -> Option<RoutingError> {
        if output.amount < self.output {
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

#[derive(Debug)]
struct PathPoints<'a> {
    path: &'a CandidatePath,
    points: Vec<Point>,
}

pub(super) struct GridOutcome {
    pub(super) covers: Vec<(SplitShape, U256)>,
    pub(super) max_out: U256,
    pub(super) complete: bool,
    pub(super) price_breach: Option<RoutingError>,
}

pub(super) fn search_cover_splits(
    snapshot: &PoolSnapshot,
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
    for (path, &cap) in paths.iter().zip(path_caps) {
        // Small grids can visit the entire range even if an earlier search inferred a cap.
        let high = if exact_grid {
            limit
        } else {
            cap.and_then(|value| u128::try_from(value).ok())
                .unwrap_or(limit)
                .min(limit)
        };
        let shape = SplitShape {
            paths: core::iter::once(path.clone()).collect(),
            weights: smallvec::smallvec![1],
        };
        let mut probe = ShapeProbe::new(snapshot, &shape).with_hop_slippage(target.slippage_bps);
        let samples = if exact_grid {
            high
        } else {
            high.min(SAMPLED_LEVELS)
        };
        let mut points = Vec::with_capacity(usize::try_from(samples).unwrap_or_default());
        for step in 1..=samples {
            // Distribute the remainder across the grid without overflowing a u128 product.
            let input = u256_mul_div_floor(U256::from(high), U256::from(step), U256::from(samples))
                .unwrap_or(U256::ZERO);
            if let Ok(output) = probe.quote(input, target.slippage_bps)
                && !output.amount.is_zero()
                && let Ok(input) = u128::try_from(input)
            {
                points.push(Point { input, output });
            }
        }
        if !points.is_empty() {
            candidates.push(PathPoints { path, points });
        }
    }

    let mode = if exact_grid {
        GridMode::Exact
    } else {
        GridMode::Sampled
    };
    run_grid_search(
        &candidates,
        paths,
        target,
        limit,
        mode,
        max_splits,
        finalist_limit,
        &mut input_cost,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GridMode {
    Exact,
    Sampled,
}

#[derive(Clone, Copy)]
enum MetricKind {
    Amount,
    Floor,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper separating grid search from point sampling for direct unit testing"
)]
fn run_grid_search(
    candidates: &[PathPoints<'_>],
    all_paths: &[CandidatePath],
    target: CoverTarget,
    limit: u128,
    mode: GridMode,
    max_splits: u8,
    finalist_limit: u8,
    input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
) -> Result<GridOutcome, RoutingError> {
    let max_splits = usize::from(max_splits);
    let index = GridIndex::build(candidates, max_splits, limit);
    let mut search = GridSearch {
        index: &index,
        target,
        limit,
        max_splits,
        nodes_left: MAX_GRID_NODES,
        best: Vec::new(),
        finalist_limit: usize::from(finalist_limit),
        seeded_worst_cost: None,
        max_out: U256::ZERO,
        price_breach: None,
    };
    search.seed_feasible_max_out();
    search.seed_feasible_cost_bound(input_cost);
    search.visit(
        0,
        0,
        0,
        ProbeOutput::default(),
        &mut GridLegs::new(),
        input_cost,
    )?;
    let disjoint = all_paths.iter().enumerate().all(|(idx, path)| {
        all_paths
            .iter()
            .skip(idx.saturating_add(1))
            .all(|other| pool_disjoint(path, other))
    });
    Ok(GridOutcome {
        covers: search
            .best
            .into_iter()
            .map(|(input, _, _, legs)| {
                let (paths, weights) = legs
                    .into_iter()
                    .filter_map(|(cand_idx, amt)| {
                        candidates.get(cand_idx).map(|row| (row.path.clone(), amt))
                    })
                    .unzip();
                (SplitShape { paths, weights }, U256::from(input))
            })
            .collect(),
        max_out: search.max_out,
        complete: mode == GridMode::Exact && disjoint && search.nodes_left != 0,
        price_breach: search.price_breach,
    })
}

type GridLegs = SmallVec<[(usize, u128); 6]>;

#[derive(Clone, Copy, Debug)]
struct CandMeta {
    conflict_mask: u128,
    canon_id: usize,
    min_input: u128,
    max_amount: U256,
    max_floor: U256,
    max_rate_amt_q64: Option<u128>,
    cap_amt_ceil: u128,
    max_rate_flr_q64: Option<u128>,
    cap_flr_ceil: u128,
    is_monotone: bool,
}

struct GridIndex<'a, 'p> {
    candidates: &'a [PathPoints<'p>],
    meta: Vec<CandMeta>,
    stride: usize,
    suffix_top_amount: Vec<U256>,
    suffix_top_floor: Vec<U256>,
    suffix_min_input: Vec<u128>,
    rate_order_amt: Vec<usize>,
    knapsack_amt_entries: Vec<(u128, u128)>,
    knapsack_amt_offsets: Vec<usize>,
    knapsack_flr_entries: Vec<(u128, u128)>,
    knapsack_flr_offsets: Vec<usize>,
    all_amount_eq_floor: bool,
    use_bitmask: bool,
}

impl<'a, 'p> GridIndex<'a, 'p> {
    fn build(candidates: &'a [PathPoints<'p>], max_splits: usize, limit: u128) -> Self {
        let n = candidates.len();
        let use_bitmask = n <= 128;
        let (meta, all_amount_eq_floor) = build_cand_meta(candidates);

        let cap_k = max_splits.min(n);
        let stride = cap_k.saturating_add(1);
        let (suffix_top_amount, suffix_top_floor, suffix_min_input) =
            build_suffix_tables(&meta, cap_k, stride, all_amount_eq_floor);

        let rate_order_amt = build_rate_order(&meta, MetricKind::Amount);
        let (knapsack_amt_entries, knapsack_amt_offsets) =
            build_suffix_knapsack(&meta, &rate_order_amt, MetricKind::Amount, limit);

        let (knapsack_flr_entries, knapsack_flr_offsets) = if all_amount_eq_floor {
            (Vec::new(), Vec::new())
        } else {
            let rate_order_flr = build_rate_order(&meta, MetricKind::Floor);
            build_suffix_knapsack(&meta, &rate_order_flr, MetricKind::Floor, limit)
        };

        Self {
            candidates,
            meta,
            stride,
            suffix_top_amount,
            suffix_top_floor,
            suffix_min_input,
            rate_order_amt,
            knapsack_amt_entries,
            knapsack_amt_offsets,
            knapsack_flr_entries,
            knapsack_flr_offsets,
            all_amount_eq_floor,
            use_bitmask,
        }
    }

    #[inline]
    const fn len(&self) -> usize {
        self.candidates.len()
    }

    #[inline]
    fn canon_id(&self, idx: usize) -> usize {
        self.meta.get(idx).map_or(idx, |m| m.canon_id)
    }

    #[inline]
    fn suffix_min_input(&self, start: usize) -> u128 {
        self.suffix_min_input
            .get(start)
            .copied()
            .unwrap_or(u128::MAX)
    }

    #[inline]
    fn suffix_top_amount(&self, start: usize, rem: usize) -> U256 {
        let k = rem.min(self.stride.saturating_sub(1));
        self.suffix_top_amount
            .get(start.saturating_mul(self.stride).saturating_add(k))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    #[inline]
    fn suffix_top_floor(&self, start: usize, rem: usize) -> U256 {
        if self.all_amount_eq_floor {
            return self.suffix_top_amount(start, rem);
        }
        let k = rem.min(self.stride.saturating_sub(1));
        self.suffix_top_floor
            .get(start.saturating_mul(self.stride).saturating_add(k))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    #[inline]
    fn suffix_knapsack_amt(&self, start: usize) -> Option<&[(u128, u128)]> {
        let s = *self.knapsack_amt_offsets.get(start)?;
        if s == usize::MAX {
            return None;
        }
        let e = *self.knapsack_amt_offsets.get(start.saturating_add(1))?;
        self.knapsack_amt_entries.get(s..e)
    }

    #[inline]
    fn suffix_knapsack_flr(&self, start: usize) -> Option<&[(u128, u128)]> {
        if self.all_amount_eq_floor {
            return self.suffix_knapsack_amt(start);
        }
        let s = *self.knapsack_flr_offsets.get(start)?;
        if s == usize::MAX {
            return None;
        }
        let e = *self.knapsack_flr_offsets.get(start.saturating_add(1))?;
        self.knapsack_flr_entries.get(s..e)
    }

    #[inline]
    fn suffix_ub_amount(&self, start: usize, rem: usize, rem_budget: u128) -> U256 {
        if rem == 0 || rem_budget == 0 {
            return U256::ZERO;
        }
        let top = self.suffix_top_amount(start, rem);
        self.suffix_knapsack_amt(start)
            .map_or(top, |items| top.min(eval_knapsack_ub(items, rem_budget)))
    }

    #[inline]
    fn suffix_ub_floor(&self, start: usize, rem: usize, rem_budget: u128) -> U256 {
        if rem == 0 || rem_budget == 0 {
            return U256::ZERO;
        }
        let top = self.suffix_top_floor(start, rem);
        self.suffix_knapsack_flr(start)
            .map_or(top, |items| top.min(eval_knapsack_ub(items, rem_budget)))
    }

    #[inline]
    fn mark_used(&self, used_mask: u128, cand_idx: usize) -> u128 {
        if self.use_bitmask
            && let Ok(shift) = u32::try_from(cand_idx)
            && let Some(bit) = 1u128.checked_shl(shift)
        {
            used_mask | bit
        } else {
            used_mask
        }
    }

    #[inline]
    fn is_disjoint_from_legs(
        &self,
        cand_idx: usize,
        used_mask: u128,
        legs: &[(usize, u128)],
    ) -> bool {
        if self.use_bitmask {
            self.meta
                .get(cand_idx)
                .is_some_and(|m| (used_mask & m.conflict_mask) == 0)
        } else {
            let Some(cand) = self.candidates.get(cand_idx) else {
                return false;
            };
            legs.iter().all(|&(active_idx, _)| {
                active_idx != cand_idx
                    && self
                        .candidates
                        .get(active_idx)
                        .is_some_and(|active| pool_disjoint(cand.path, active.path))
            })
        }
    }

    fn is_disjoint_from_indices(&self, cand_idx: usize, used_mask: u128, picked: &[usize]) -> bool {
        if self.use_bitmask {
            self.meta
                .get(cand_idx)
                .is_some_and(|m| (used_mask & m.conflict_mask) == 0)
        } else {
            let Some(cand) = self.candidates.get(cand_idx) else {
                return false;
            };
            picked.iter().all(|&active_idx| {
                active_idx != cand_idx
                    && self
                        .candidates
                        .get(active_idx)
                        .is_some_and(|active| pool_disjoint(cand.path, active.path))
            })
        }
    }
}

fn build_cand_meta(candidates: &[PathPoints<'_>]) -> (Vec<CandMeta>, bool) {
    let n = candidates.len();
    let use_bitmask = n <= 128;
    let mut meta: Vec<CandMeta> = Vec::with_capacity(n);
    let mut all_amount_eq_floor = true;

    for (i, row) in candidates.iter().enumerate() {
        let mut conflict_mask = 0u128;
        if use_bitmask {
            for (j, other) in candidates.iter().enumerate() {
                if (i == j || !pool_disjoint(row.path, other.path))
                    && let Ok(shift) = u32::try_from(j)
                    && let Some(bit) = 1u128.checked_shl(shift)
                {
                    conflict_mask |= bit;
                }
            }
        }

        let mut canon_id = i;
        for j in 0..i {
            if candidates
                .get(j)
                .is_some_and(|prev| prev.path.hops == row.path.hops)
                && let Some(prev_meta) = meta.get(j)
            {
                canon_id = prev_meta.canon_id;
                break;
            }
        }

        let mut min_input = u128::MAX;
        let mut max_amount = U256::ZERO;
        let mut max_floor = U256::ZERO;
        let mut max_rate_amt_q64 = Some(0u128);
        let mut max_rate_flr_q64 = Some(0u128);
        for pt in &row.points {
            min_input = min_input.min(pt.input);
            max_amount = max_amount.max(pt.output.amount);
            max_floor = max_floor.max(pt.output.floor);
            let amt_rate = rate_q64_ceil(pt.output.amount, pt.input);
            max_rate_amt_q64 = combine_max_rate(max_rate_amt_q64, amt_rate);
            if pt.output.floor == pt.output.amount {
                max_rate_flr_q64 = combine_max_rate(max_rate_flr_q64, amt_rate);
            } else {
                all_amount_eq_floor = false;
                max_rate_flr_q64 =
                    combine_max_rate(max_rate_flr_q64, rate_q64_ceil(pt.output.floor, pt.input));
            }
        }

        let (max_rate_amt_q64, cap_amt_ceil) = max_rate_amt_q64
            .and_then(|r| cap_q64_ceil(max_amount, r).map(|c| (Some(r), c)))
            .unwrap_or((None, 0));
        let (max_rate_flr_q64, cap_flr_ceil) = if all_amount_eq_floor
            && max_floor == max_amount
            && max_rate_flr_q64 == max_rate_amt_q64
        {
            (max_rate_amt_q64, cap_amt_ceil)
        } else {
            max_rate_flr_q64
                .and_then(|r| cap_q64_ceil(max_floor, r).map(|c| (Some(r), c)))
                .unwrap_or((None, 0))
        };

        let is_monotone = row.points.windows(2).all(|w| {
            matches!(
                w,
                [a, b]
                    if a.input <= b.input
                        && a.output.amount <= b.output.amount
                        && a.output.floor <= b.output.floor
            )
        });

        meta.push(CandMeta {
            conflict_mask,
            canon_id,
            min_input,
            max_amount,
            max_floor,
            max_rate_amt_q64,
            cap_amt_ceil,
            max_rate_flr_q64,
            cap_flr_ceil,
            is_monotone,
        });
    }

    (meta, all_amount_eq_floor)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "single internal flag controls skipping duplicate floor table allocation"
)]
fn build_suffix_tables(
    meta: &[CandMeta],
    cap_k: usize,
    stride: usize,
    all_amount_eq_floor: bool,
) -> (Vec<U256>, Vec<U256>, Vec<u128>) {
    let n = meta.len();
    let table_len = n.saturating_add(1).saturating_mul(stride);
    let mut suffix_top_amount = vec![U256::ZERO; table_len];
    let mut suffix_top_floor = if all_amount_eq_floor {
        Vec::new()
    } else {
        vec![U256::ZERO; table_len]
    };
    let mut suffix_min_input = vec![u128::MAX; n.saturating_add(1)];

    let mut top_amt: SmallVec<[U256; 8]> = SmallVec::new();
    let mut top_flr: SmallVec<[U256; 8]> = SmallVec::new();

    for start in (0..n).rev() {
        let Some(m) = meta.get(start) else {
            continue;
        };
        let next = start.saturating_add(1);
        let next_min = suffix_min_input.get(next).copied().unwrap_or(u128::MAX);
        if let Some(slot) = suffix_min_input.get_mut(start) {
            *slot = m.min_input.min(next_min);
        }
        if cap_k == 0 {
            continue;
        }
        insert_top_k_desc(&mut top_amt, m.max_amount, cap_k);
        if !all_amount_eq_floor {
            insert_top_k_desc(&mut top_flr, m.max_floor, cap_k);
        }

        let base = start.saturating_mul(stride);
        let mut acc_amt = U256::ZERO;
        let mut acc_flr = U256::ZERO;
        for k in 1..=cap_k {
            if let Some(&v) = top_amt.get(k.saturating_sub(1)) {
                acc_amt = acc_amt.saturating_add(v);
            }
            if let Some(slot) = suffix_top_amount.get_mut(base.saturating_add(k)) {
                *slot = acc_amt;
            }
            if !all_amount_eq_floor {
                if let Some(&v) = top_flr.get(k.saturating_sub(1)) {
                    acc_flr = acc_flr.saturating_add(v);
                }
                if let Some(slot) = suffix_top_floor.get_mut(base.saturating_add(k)) {
                    *slot = acc_flr;
                }
            }
        }
    }

    (suffix_top_amount, suffix_top_floor, suffix_min_input)
}

fn build_rate_order(meta: &[CandMeta], metric: MetricKind) -> Vec<usize> {
    let mut order: Vec<usize> = (0..meta.len()).collect();
    order.sort_unstable_by(|&a, &b| {
        let ra = meta.get(a).and_then(|m| match metric {
            MetricKind::Amount => m.max_rate_amt_q64,
            MetricKind::Floor => m.max_rate_flr_q64,
        });
        let rb = meta.get(b).and_then(|m| match metric {
            MetricKind::Amount => m.max_rate_amt_q64,
            MetricKind::Floor => m.max_rate_flr_q64,
        });
        cmp_rate_desc(ra, rb).then_with(|| a.cmp(&b))
    });
    order
}

/// Precomputes compact per-suffix rate-descending `(cap_ceil, rate_q64)` slices in a single flat
/// buffer so every DFS node evaluates fractional-knapsack bounds in `O(few)` register ops with
/// zero per-node scanning or allocation. Disabled cleanly (`usize::MAX` sentinel) for `n > 48` or
/// any suffix containing an unbounded-rate candidate.
fn build_suffix_knapsack(
    meta: &[CandMeta],
    rate_order: &[usize],
    metric: MetricKind,
    limit: u128,
) -> (Vec<(u128, u128)>, Vec<usize>) {
    let n = meta.len();
    if n == 0 || n > 48 {
        return (Vec::new(), vec![usize::MAX; n.saturating_add(1)]);
    }
    let mut entries: Vec<(u128, u128)> = Vec::with_capacity(n.saturating_mul(4));
    let mut offsets: Vec<usize> = Vec::with_capacity(n.saturating_add(1));

    for start in 0..n {
        let start_off = entries.len();
        let mut valid = true;
        let mut covered = 0u128;
        for &idx in rate_order {
            if idx < start {
                continue;
            }
            let Some(m) = meta.get(idx) else {
                valid = false;
                break;
            };
            let (rate_opt, cap) = match metric {
                MetricKind::Amount => (m.max_rate_amt_q64, m.cap_amt_ceil),
                MetricKind::Floor => (m.max_rate_flr_q64, m.cap_flr_ceil),
            };
            let Some(rate) = rate_opt else {
                valid = false;
                break;
            };
            if rate == 0 || cap == 0 {
                continue;
            }
            entries.push((cap, rate));
            covered = covered.saturating_add(cap);
            if covered >= limit {
                break;
            }
        }
        if valid {
            offsets.push(start_off);
        } else {
            entries.truncate(start_off);
            offsets.push(usize::MAX);
        }
    }
    offsets.push(entries.len());
    (entries, offsets)
}

fn cmp_rate_desc(a: Option<u128>, b: Option<u128>) -> core::cmp::Ordering {
    match (a, b) {
        (None, None) => core::cmp::Ordering::Equal,
        (None, Some(_)) => core::cmp::Ordering::Less,
        (Some(_), None) => core::cmp::Ordering::Greater,
        (Some(x), Some(y)) => y.cmp(&x),
    }
}

fn combine_max_rate(a: Option<u128>, b: Option<u128>) -> Option<u128> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        _ => None,
    }
}

/// Computes `ceil(output * 2^64 / input)` as a `u128` Q64 fixed-point upper rate bound.
///
/// Exact integer inequality: if `r = ceil(output * 2^64 / input)`, then `output * 2^64 <= input * r`
/// so for any budget `B >= sum(input_j)` and `R >= max(r_j)`, `sum(output_j) <= (B * R) >> 64`.
fn rate_q64_ceil(output: U256, input: u128) -> Option<u128> {
    if output.is_zero() {
        return Some(0);
    }
    if input == 0 {
        return None;
    }
    if output.bit_len() <= 63
        && let Ok(out_u128) = u128::try_from(output)
        && let Some(shifted) = out_u128.checked_shl(64)
        && let Some(num) = shifted.checked_add(input.saturating_sub(1))
    {
        return num.checked_div(input);
    }
    let num = alloy_primitives::U512::from(output).checked_shl(64)?;
    let den = alloy_primitives::U512::from(input);
    let q = num
        .checked_add(den.saturating_sub(alloy_primitives::U512::from(1u64)))?
        .checked_div(den)?;
    u128::try_from(q).ok()
}

/// Computes `ceil(max_output * 2^64 / rate_q64)` so the linear relaxation `z * rate_q64 / 2^64`
/// over `[0, cap_ceil]` strictly dominates `min(max_output, input * rate_q64 / 2^64)` everywhere.
fn cap_q64_ceil(max_output: U256, rate_q64: u128) -> Option<u128> {
    if max_output.is_zero() {
        return Some(0);
    }
    if rate_q64 == 0 {
        return None;
    }
    if max_output.bit_len() <= 63
        && let Ok(out_u128) = u128::try_from(max_output)
        && let Some(shifted) = out_u128.checked_shl(64)
        && let Some(num) = shifted.checked_add(rate_q64.saturating_sub(1))
    {
        return num.checked_div(rate_q64);
    }
    let num = alloy_primitives::U512::from(max_output).checked_shl(64)?;
    let den = alloy_primitives::U512::from(rate_q64);
    let q = num
        .checked_add(den.saturating_sub(alloy_primitives::U512::from(1u64)))?
        .checked_div(den)?;
    u128::try_from(q).ok()
}

/// Exact overflow-free 128×128 → 256-bit product using 4 `u64×u64` multiplies (avoids 16-mul
/// `U256::saturating_mul` in hot branch-and-bound checks).
#[inline]
fn mul_u128_to_u256(a: u128, b: u128) -> U256 {
    let mask = u128::from(u64::MAX);
    let a_lo = a & mask;
    let a_hi = a >> 64;
    let b_lo = b & mask;
    let b_hi = b >> 64;

    let p0 = a_lo.wrapping_mul(b_lo);
    let p1 = a_lo.wrapping_mul(b_hi);
    let p2 = a_hi.wrapping_mul(b_lo);
    let p3 = a_hi.wrapping_mul(b_hi);

    let mid = (p0 >> 64).wrapping_add(p1 & mask).wrapping_add(p2 & mask);
    let lo = (p0 & mask) | ((mid & mask) << 64);
    let hi = p3
        .wrapping_add(p1 >> 64)
        .wrapping_add(p2 >> 64)
        .wrapping_add(mid >> 64);
    U256::from_limbs([
        u64::try_from(lo & mask).unwrap_or(0),
        u64::try_from(lo >> 64).unwrap_or(0),
        u64::try_from(hi & mask).unwrap_or(0),
        u64::try_from(hi >> 64).unwrap_or(0),
    ])
}

/// Exact floor right-shift by 64 bits (`val >> 64`), avoiding `ruint::Uint::checked_shr`
/// which returns `None` whenever any shifted-out low bit is non-zero.
#[inline]
const fn u256_shr64(val: U256) -> U256 {
    let [_, l1, l2, l3] = *val.as_limbs();
    U256::from_limbs([l1, l2, l3, 0])
}

/// Exact division-free `floor(rem_budget * rate_q64 / 2^64)` using a single `u128 * u128 -> U256`
/// product (cannot overflow `U256`) and a right shift by 64.
#[inline]
fn mul_rate_q64_floor(rem_budget: u128, rate_q64: u128) -> U256 {
    u256_shr64(mul_u128_to_u256(rem_budget, rate_q64))
}

/// Evaluates the exact fractional knapsack LP upper bound `floor(sum(take_i * rate_i) / 2^64)`
/// over rate-descending `(cap_ceil, rate_q64)` items in `O(|items|)` with zero division.
#[inline]
fn eval_knapsack_ub(items: &[(u128, u128)], mut budget: u128) -> U256 {
    let mut acc_q64 = U256::ZERO;
    for &(cap, rate) in items {
        if budget == 0 {
            break;
        }
        let take = budget.min(cap);
        let prod = mul_u128_to_u256(take, rate);
        let Some(next) = acc_q64.checked_add(prod) else {
            return U256::MAX;
        };
        acc_q64 = next;
        budget = budget.saturating_sub(take);
    }
    u256_shr64(acc_q64)
}

/// Inserts `(cap, rate)` into a rate-descending knapsack slice while preserving `cap_sum >= budget`.
fn eval_knapsack_with_extra(
    items: &[(u128, u128)],
    extra_cap: u128,
    extra_rate: u128,
    mut budget: u128,
) -> U256 {
    let mut acc_q64 = U256::ZERO;
    let mut extra_used = extra_cap == 0 || extra_rate == 0;
    for &(cap, rate) in items {
        if budget == 0 {
            break;
        }
        if !extra_used && extra_rate >= rate {
            let take = budget.min(extra_cap);
            let prod = mul_u128_to_u256(take, extra_rate);
            let Some(next) = acc_q64.checked_add(prod) else {
                return U256::MAX;
            };
            acc_q64 = next;
            budget = budget.saturating_sub(take);
            extra_used = true;
            if budget == 0 {
                break;
            }
        }
        let take = budget.min(cap);
        let prod = mul_u128_to_u256(take, rate);
        let Some(next) = acc_q64.checked_add(prod) else {
            return U256::MAX;
        };
        acc_q64 = next;
        budget = budget.saturating_sub(take);
    }
    if !extra_used && budget > 0 {
        let take = budget.min(extra_cap);
        let prod = mul_u128_to_u256(take, extra_rate);
        let Some(next) = acc_q64.checked_add(prod) else {
            return U256::MAX;
        };
        acc_q64 = next;
    }
    u256_shr64(acc_q64)
}

fn insert_top_k_desc(top: &mut SmallVec<[U256; 8]>, value: U256, k: usize) {
    let pos = top.partition_point(|&existing| existing > value);
    if pos < k {
        top.insert(pos, value);
        if top.len() > k {
            top.pop();
        }
    }
}

fn best_point_for_budget(row: &PathPoints<'_>, meta: &CandMeta, budget: u128) -> Option<Point> {
    if meta.is_monotone {
        let end = row.points.partition_point(|pt| pt.input <= budget);
        end.checked_sub(1)
            .and_then(|idx| row.points.get(idx).copied())
    } else {
        let mut best: Option<Point> = None;
        for &pt in &row.points {
            if pt.input > budget {
                break;
            }
            if best.is_none_or(|cur| pt.output.amount > cur.output.amount) {
                best = Some(pt);
            }
        }
        best
    }
}

fn min_covering_point(
    row: &PathPoints<'_>,
    meta: &CandMeta,
    need_floor: U256,
    budget: u128,
) -> Option<Point> {
    if meta.is_monotone {
        let budget_end = row.points.partition_point(|pt| pt.input <= budget);
        let slice = row.points.get(..budget_end)?;
        let pos = slice.partition_point(|pt| pt.output.floor < need_floor);
        slice.get(pos).copied()
    } else {
        for &pt in &row.points {
            if pt.input > budget {
                break;
            }
            if pt.output.floor >= need_floor {
                return Some(pt);
            }
        }
        None
    }
}

struct SeededPrefix {
    legs: GridLegs,
    picked: SmallVec<[usize; 8]>,
    used_mask: u128,
    spent: u128,
    amount: U256,
    floor: U256,
}

struct GridSearch<'i, 'a, 'p> {
    index: &'i GridIndex<'a, 'p>,
    target: CoverTarget,
    limit: u128,
    max_splits: usize,
    nodes_left: u32,
    best: Vec<(u128, U256, U256, GridLegs)>,
    finalist_limit: usize,
    seeded_worst_cost: Option<U256>,
    max_out: U256,
    price_breach: Option<RoutingError>,
}

impl GridSearch<'_, '_, '_> {
    #[inline]
    fn effective_limit(&self) -> u128 {
        let mut lim = self.limit;
        if self.best.len() >= self.finalist_limit
            && let Some(&(_, worst_cost, _, _)) = self.best.last()
        {
            lim = lim.min(u128::try_from(worst_cost).unwrap_or(u128::MAX));
        }
        if let Some(seeded) = self.seeded_worst_cost {
            lim = lim.min(u128::try_from(seeded).unwrap_or(u128::MAX));
        }
        lim
    }

    #[inline]
    fn can_prune(&self, ub_amount: U256, ub_floor: U256) -> bool {
        ub_floor < self.target.output
            && ub_amount <= self.max_out
            && (self.price_breach.is_some()
                || self.target.reference_floor.is_zero()
                || ub_amount < self.target.output)
    }

    #[inline]
    fn same_topology_with_extra(&self, legs: &GridLegs, extra_cand: usize) -> Option<(U256, U256)> {
        let extra_canon = self.index.canon_id(extra_cand);
        let target_len = legs.len().saturating_add(1);
        for &(_, cost, floor, ref previous) in &self.best {
            if previous.len() == target_len
                && previous
                    .last()
                    .is_some_and(|&(last_idx, _)| self.index.canon_id(last_idx) == extra_canon)
                && previous
                    .iter()
                    .zip(legs.iter())
                    .all(|(&(a, _), &(b, _))| self.index.canon_id(a) == self.index.canon_id(b))
            {
                return Some((cost, floor));
            }
        }
        None
    }

    /// Computes a strictly feasible lower bound on `self.max_out` by packing mutually
    /// pool-disjoint candidates within `self.limit` and `self.max_splits` using checked
    /// arithmetic. Never exceeds the true feasible maximum, enabling immediate branch-and-bound
    /// pruning on unreachable subtrees.
    fn seed_feasible_max_out(&mut self) {
        let n = self.index.len();
        if self.max_splits == 0 || n == 0 {
            return;
        }

        // 1. Best single feasible point across all candidates.
        for (i, row) in self.index.candidates.iter().enumerate() {
            if let Some(meta) = self.index.meta.get(i)
                && let Some(pt) = best_point_for_budget(row, meta, self.limit)
            {
                self.max_out = self.max_out.max(pt.output.amount);
            }
        }
        if self.max_splits < 2 || n < 2 {
            return;
        }

        // 2. Pack mutually disjoint candidates under two greedy orderings:
        //    (a) descending Q64 rate (tightest for capped vaults/pools), and
        //    (b) descending max_amount (tightest for high-capacity curves),
        //    under both greedy full-budget and balanced equal-share splits.
        let mut by_amount: SmallVec<[usize; 64]> = (0..n).collect();
        by_amount.sort_unstable_by(|&a, &b| {
            let ma = self.index.meta.get(a);
            let mb = self.index.meta.get(b);
            match (ma, mb) {
                (Some(ma), Some(mb)) => mb
                    .max_amount
                    .cmp(&ma.max_amount)
                    .then_with(|| ma.min_input.cmp(&mb.min_input))
                    .then_with(|| a.cmp(&b)),
                _ => a.cmp(&b),
            }
        });

        let max_k = self.max_splits.min(n);
        let orderings: [&[usize]; 2] = [&self.index.rate_order_amt, &by_amount];

        for order in orderings {
            for mode in 0..=max_k {
                if mode == 1 {
                    continue;
                }
                let target_k = if mode == 0 { max_k } else { mode };
                let mut used_mask = 0u128;
                let mut picked: SmallVec<[usize; 8]> = SmallVec::new();
                let mut spent = 0u128;
                let mut amount = U256::ZERO;
                let mut floor = U256::ZERO;

                for &cand_idx in order {
                    if picked.len() >= target_k {
                        break;
                    }
                    if !self
                        .index
                        .is_disjoint_from_indices(cand_idx, used_mask, &picked)
                    {
                        continue;
                    }
                    let remaining = self.limit.saturating_sub(spent);
                    if remaining == 0 {
                        break;
                    }
                    let budget = if mode == 0 {
                        remaining
                    } else {
                        let slots_left = target_k.saturating_sub(picked.len());
                        let denom = u128::try_from(slots_left).unwrap_or(1).max(1);
                        remaining.checked_div(denom).unwrap_or(remaining)
                    };
                    let (Some(row), Some(meta)) = (
                        self.index.candidates.get(cand_idx),
                        self.index.meta.get(cand_idx),
                    ) else {
                        continue;
                    };
                    let Some(pt) = best_point_for_budget(row, meta, budget) else {
                        continue;
                    };
                    let (Some(next_spent), Some(next_amount), Some(next_floor)) = (
                        spent.checked_add(pt.input),
                        amount.checked_add(pt.output.amount),
                        floor.checked_add(pt.output.floor),
                    ) else {
                        continue;
                    };
                    if next_spent > self.limit {
                        continue;
                    }
                    spent = next_spent;
                    amount = next_amount;
                    floor = next_floor;
                    used_mask = self.index.mark_used(used_mask, cand_idx);
                    picked.push(cand_idx);
                }
                self.max_out = self.max_out.max(amount);
            }
        }
    }

    /// Probes up to `finalist_limit` genuinely feasible distinct-topology covers in descending
    /// rate order (without populating `self.best`, preserving exact canonical DFS tie-breaking!)
    /// to tighten `effective_limit` before exploring weak leading candidates.
    ///
    /// Strictly gated to `reference_floor.is_zero()` (where `price_breach` is identically `None`)
    /// and `max_out >= target.output` (zero overhead on unreachable grids).
    fn seed_feasible_cost_bound(
        &mut self,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) {
        if self.finalist_limit == 0
            || self.max_splits == 0
            || self.index.len() == 0
            || !self.target.reference_floor.is_zero()
            || self.max_out < self.target.output
        {
            return;
        }

        let mut seeded: Vec<(SmallVec<[usize; 6]>, U256)> =
            Vec::with_capacity(self.finalist_limit.saturating_add(1));

        if !self.seed_single_leg_covers(&mut seeded, input_cost) {
            return;
        }

        let max_k = self.max_splits.min(self.index.len());
        let order_len = self.index.rate_order_amt.len();
        for k in 2..=max_k {
            if seeded.len() >= self.finalist_limit {
                break;
            }
            let prefix_target = k.saturating_sub(1);
            let max_omits = prefix_target.min(order_len);
            for omit_step in 0..=max_omits {
                if seeded.len() >= self.finalist_limit {
                    break;
                }
                let omit_rank = omit_step
                    .checked_sub(1)
                    .map(|s| prefix_target.saturating_sub(1).saturating_sub(s));
                if !self.seed_multi_leg_prefix(prefix_target, omit_rank, &mut seeded, input_cost) {
                    return;
                }
            }
        }

        if seeded.len() >= self.finalist_limit {
            self.seeded_worst_cost = seeded.last().map(|&(_, cost)| cost);
        }
    }

    fn seed_single_leg_covers(
        &self,
        seeded: &mut Vec<(SmallVec<[usize; 6]>, U256)>,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> bool {
        for &cand_idx in &self.index.rate_order_amt {
            if seeded.len() >= self.finalist_limit {
                break;
            }
            let (Some(row), Some(meta)) = (
                self.index.candidates.get(cand_idx),
                self.index.meta.get(cand_idx),
            ) else {
                continue;
            };
            if meta.max_floor < self.target.output {
                continue;
            }
            let Some(pt) = min_covering_point(row, meta, self.target.output, self.limit) else {
                continue;
            };
            let legs = [(cand_idx, pt.input)];
            if !self.try_record_seeded_cover(&legs, pt.input, pt.output, seeded, input_cost) {
                return false;
            }
        }
        true
    }

    fn build_seeded_prefix(
        &self,
        prefix_target: usize,
        omit_rank: Option<usize>,
    ) -> Option<SeededPrefix> {
        let mut legs: GridLegs = SmallVec::new();
        let mut picked: SmallVec<[usize; 8]> = SmallVec::new();
        let mut used_mask = 0u128;
        let mut spent = 0u128;
        let mut amount = U256::ZERO;
        let mut floor = U256::ZERO;

        for (rank_pos, &cand_idx) in self.index.rate_order_amt.iter().enumerate() {
            if picked.len() >= prefix_target {
                break;
            }
            if omit_rank == Some(rank_pos)
                || !self
                    .index
                    .is_disjoint_from_indices(cand_idx, used_mask, &picked)
            {
                continue;
            }
            let remaining = self.limit.saturating_sub(spent);
            if remaining == 0 {
                break;
            }
            let (Some(row), Some(meta)) = (
                self.index.candidates.get(cand_idx),
                self.index.meta.get(cand_idx),
            ) else {
                continue;
            };
            let Some(pt) = best_point_for_budget(row, meta, remaining) else {
                continue;
            };
            let (Some(ns), Some(na), Some(nf)) = (
                spent.checked_add(pt.input),
                amount.checked_add(pt.output.amount),
                floor.checked_add(pt.output.floor),
            ) else {
                continue;
            };
            if ns > self.limit || nf >= self.target.output {
                continue;
            }
            spent = ns;
            amount = na;
            floor = nf;
            used_mask = self.index.mark_used(used_mask, cand_idx);
            picked.push(cand_idx);
            legs.push((cand_idx, pt.input));
        }
        (picked.len() == prefix_target).then_some(SeededPrefix {
            legs,
            picked,
            used_mask,
            spent,
            amount,
            floor,
        })
    }

    fn seed_multi_leg_prefix(
        &self,
        prefix_target: usize,
        omit_rank: Option<usize>,
        seeded: &mut Vec<(SmallVec<[usize; 6]>, U256)>,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> bool {
        let Some(mut prefix) = self.build_seeded_prefix(prefix_target, omit_rank) else {
            return true;
        };

        let rem_budget = self.limit.saturating_sub(prefix.spent);
        let need_floor = self.target.output.saturating_sub(prefix.floor);
        for (rank_pos, &cand_idx) in self.index.rate_order_amt.iter().enumerate() {
            if seeded.len() >= self.finalist_limit {
                break;
            }
            if omit_rank == Some(rank_pos)
                || !self
                    .index
                    .is_disjoint_from_indices(cand_idx, prefix.used_mask, &prefix.picked)
            {
                continue;
            }
            let (Some(row), Some(meta)) = (
                self.index.candidates.get(cand_idx),
                self.index.meta.get(cand_idx),
            ) else {
                continue;
            };
            if meta.max_floor < need_floor || meta.min_input > rem_budget {
                continue;
            }
            let Some(pt) = min_covering_point(row, meta, need_floor, rem_budget) else {
                continue;
            };
            let (Some(total), Some(amt), Some(flr)) = (
                prefix.spent.checked_add(pt.input),
                prefix.amount.checked_add(pt.output.amount),
                prefix.floor.checked_add(pt.output.floor),
            ) else {
                continue;
            };
            if total > self.limit {
                continue;
            }
            prefix.legs.push((cand_idx, pt.input));
            let ok = self.try_record_seeded_cover(
                &prefix.legs,
                total,
                ProbeOutput {
                    amount: amt,
                    floor: flr,
                },
                seeded,
                input_cost,
            );
            prefix.legs.pop();
            if !ok {
                return false;
            }
        }
        true
    }

    /// Evaluates one candidate seeded cover in canonical ascending candidate order.
    /// Returns `false` if `input_cost` returns a non-trade-local error (aborting seeding cleanly
    /// so DFS handles errors in canonical order).
    fn try_record_seeded_cover(
        &self,
        legs_raw: &[(usize, u128)],
        total: u128,
        combined: ProbeOutput,
        seeded: &mut Vec<(SmallVec<[usize; 6]>, U256)>,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> bool {
        let total_u256 = U256::from(total);
        if !self.target.admits(total_u256, combined) {
            return true;
        }
        let mut sorted: GridLegs = SmallVec::from_slice(legs_raw);
        sorted.sort_unstable_by_key(|&(idx, _)| idx);
        let canon: SmallVec<[usize; 6]> = sorted
            .iter()
            .map(|&(idx, _)| self.index.canon_id(idx))
            .collect();
        if seeded.iter().any(|(existing, _)| existing == &canon) {
            return true;
        }

        let mut paths: SmallVec<[&CandidatePath; 6]> = SmallVec::new();
        let mut amounts: SmallVec<[U256; 6]> = SmallVec::new();
        for &(cand_idx, amt) in &sorted {
            let Some(row) = self.index.candidates.get(cand_idx) else {
                return true;
            };
            paths.push(row.path);
            amounts.push(U256::from(amt));
        }

        match input_cost(&paths, &amounts) {
            Ok(cost) if cost >= total_u256 => {
                seeded.push((canon, cost));
                seeded.sort_by_key(|&(_, c)| c);
                seeded.truncate(self.finalist_limit);
                true
            }
            Ok(_) => true,
            Err(err) if err.is_trade_local() => true,
            Err(_) => false,
        }
    }

    fn record_cover(
        &mut self,
        spent: u128,
        output: ProbeOutput,
        legs: &GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let input = U256::from(spent);
        let existing = self.best.iter().position(|(_, _, _, previous)| {
            previous.len() == legs.len()
                && previous
                    .iter()
                    .zip(legs.iter())
                    .all(|(&(a, _), &(b, _))| self.index.canon_id(a) == self.index.canon_id(b))
        });
        let would_improve = match existing.and_then(|index| self.best.get(index)) {
            Some(&(_, cost, floor, _)) => input < cost || (input == cost && output.floor > floor),
            None => {
                self.best.len() < self.finalist_limit
                    || self
                        .best
                        .last()
                        .is_none_or(|&(_, worst_cost, worst_floor, _)| {
                            input < worst_cost
                                || (input == worst_cost && output.floor > worst_floor)
                        })
            }
        };
        if !would_improve {
            return Ok(());
        }

        let mut paths: SmallVec<[&CandidatePath; 6]> = SmallVec::new();
        let mut amounts: SmallVec<[U256; 6]> = SmallVec::new();
        for &(cand_idx, amount) in legs {
            let Some(row) = self.index.candidates.get(cand_idx) else {
                return Ok(());
            };
            paths.push(row.path);
            amounts.push(U256::from(amount));
        }

        let cost = match input_cost(&paths, &amounts) {
            Ok(cost) => cost,
            Err(error) if error.is_trade_local() => return Ok(()),
            Err(error) => return Err(error),
        };
        let key = (cost, core::cmp::Reverse(output.floor));
        if existing.and_then(|idx| self.best.get(idx)).is_none_or(
            |(_, prev_cost, prev_floor, _)| key < (*prev_cost, core::cmp::Reverse(*prev_floor)),
        ) {
            if let Some(index) = existing {
                self.best.remove(index);
            }
            self.best.push((spent, cost, output.floor, legs.clone()));
            self.best
                .sort_by_key(|(_, cost, floor, _)| (*cost, core::cmp::Reverse(*floor)));
            self.best.truncate(self.finalist_limit);
        }
        Ok(())
    }

    fn visit_leaf(
        &mut self,
        cand_idx: usize,
        spent: u128,
        output: ProbeOutput,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let Some(row) = self.index.candidates.get(cand_idx) else {
            return Ok(());
        };
        for point in &row.points {
            let Some(total) = spent.checked_add(point.input) else {
                break;
            };
            if total > self.effective_limit() {
                break;
            }
            if self.nodes_left == 0 {
                return Ok(());
            }
            self.nodes_left = self.nodes_left.saturating_sub(1);
            let (Some(amount), Some(floor)) = (
                output.amount.checked_add(point.output.amount),
                output.floor.checked_add(point.output.floor),
            ) else {
                continue;
            };
            let combined = ProbeOutput { amount, floor };
            self.max_out = self.max_out.max(amount);
            let input = U256::from(total);
            if self.target.admits(input, combined) {
                legs.push((cand_idx, point.input));
                let res = self.record_cover(total, combined, legs, input_cost);
                legs.pop();
                res?;
            }
            if self.price_breach.is_none() {
                self.price_breach = self.target.price_breach(input, combined);
            }
        }
        Ok(())
    }

    fn visit_monotone_leaf(
        &mut self,
        cand_idx: usize,
        spent: u128,
        output: ProbeOutput,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        if self.nodes_left == 0 {
            return Ok(());
        }
        self.nodes_left = self.nodes_left.saturating_sub(1);

        let Some(row) = self.index.candidates.get(cand_idx) else {
            return Ok(());
        };
        let eff_limit = self.effective_limit();
        let budget_end = row.points.partition_point(|pt| {
            spent
                .checked_add(pt.input)
                .is_some_and(|total| total <= eff_limit)
        });
        let slice = row.points.get(..budget_end).unwrap_or_default();
        let Some(last) = slice.last() else {
            return Ok(());
        };

        // Guard against U256 overflow anywhere in `slice`: since both `amount` and `floor` are
        // monotone non-decreasing, non-overflow at `last` proves non-overflow across `slice`.
        let (Some(_max_slice_amount), Some(max_slice_floor)) = (
            output.amount.checked_add(last.output.amount),
            output.floor.checked_add(last.output.floor),
        ) else {
            return self.visit_leaf(cand_idx, spent, output, legs, input_cost);
        };

        if max_slice_floor >= self.target.output {
            self.visit_monotone_leaf_covers(
                cand_idx, spent, output, slice, eff_limit, legs, input_cost,
            )?;
        }

        self.update_monotone_leaf_tail(spent, output, slice, last, eff_limit);
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal leaf cover loop avoiding extra state struct allocation"
    )]
    fn visit_monotone_leaf_covers(
        &mut self,
        cand_idx: usize,
        spent: u128,
        output: ProbeOutput,
        slice: &[Point],
        eff_limit: u128,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let mut cur_same = self.same_topology_with_extra(legs, cand_idx);
        let same_topo_limit = cur_same.map_or(eff_limit, |(prev_cost, _)| {
            eff_limit.min(u128::try_from(prev_cost).unwrap_or(u128::MAX))
        });
        let cover_budget_slice = if same_topo_limit < eff_limit {
            let end = slice.partition_point(|pt| {
                spent
                    .checked_add(pt.input)
                    .is_some_and(|total| total <= same_topo_limit)
            });
            slice.get(..end).unwrap_or_default()
        } else {
            slice
        };

        let Some(cover_last) = cover_budget_slice.last() else {
            return Ok(());
        };
        if output.floor.saturating_add(cover_last.output.floor) < self.target.output {
            return Ok(());
        }
        let floor_start = cover_budget_slice.partition_point(|pt| {
            output.floor.saturating_add(pt.output.floor) < self.target.output
        });
        let Some(cover_slice) = cover_budget_slice.get(floor_start..) else {
            return Ok(());
        };
        if cover_slice.is_empty() {
            return Ok(());
        }

        legs.push((cand_idx, 0));
        let mut cover_result = Ok(());
        for pt in cover_slice {
            let total = spent.saturating_add(pt.input);
            if total > self.effective_limit() {
                break;
            }
            let total_u256 = U256::from(total);
            let combined = ProbeOutput {
                amount: output.amount.saturating_add(pt.output.amount),
                floor: output.floor.saturating_add(pt.output.floor),
            };
            if let Some((prev_cost, prev_floor)) = cur_same {
                if total_u256 > prev_cost {
                    break;
                }
                if total_u256 == prev_cost && combined.floor <= prev_floor {
                    continue;
                }
            }
            if self.target.admits(total_u256, combined) {
                if self.nodes_left == 0 {
                    break;
                }
                self.nodes_left = self.nodes_left.saturating_sub(1);
                if let Some(slot) = legs.last_mut() {
                    slot.1 = pt.input;
                }
                if let Err(err) = self.record_cover(total, combined, legs, input_cost) {
                    cover_result = Err(err);
                    break;
                }
                cur_same = self
                    .best
                    .iter()
                    .find(|(_, _, _, previous)| {
                        previous.len() == legs.len()
                            && previous.iter().zip(legs.iter()).all(|(&(a, _), &(b, _))| {
                                self.index.canon_id(a) == self.index.canon_id(b)
                            })
                    })
                    .map(|&(_, cost, floor, _)| (cost, floor));
            }
        }
        legs.pop();
        cover_result
    }

    fn update_monotone_leaf_tail(
        &mut self,
        spent: u128,
        output: ProbeOutput,
        slice: &[Point],
        last: &Point,
        eff_limit: u128,
    ) {
        let need_breach = self.price_breach.is_none() && !self.target.reference_floor.is_zero();
        let max_possible_amt = output.amount.saturating_add(last.output.amount);
        if max_possible_amt <= self.max_out
            && (!need_breach || max_possible_amt < self.target.output)
        {
            return;
        }

        // Clamp the suffix to any tightened `effective_limit` before updating `max_out` and
        // `price_breach` so both match canonical DFS order identically.
        let final_limit = self.effective_limit();
        let final_slice = if final_limit < eff_limit {
            let end = slice.partition_point(|pt| {
                spent
                    .checked_add(pt.input)
                    .is_some_and(|total| total <= final_limit)
            });
            slice.get(..end).unwrap_or_default()
        } else {
            slice
        };

        let Some(final_last) = final_slice.last() else {
            return;
        };
        let final_max_amount = output.amount.saturating_add(final_last.output.amount);
        self.max_out = self.max_out.max(final_max_amount);

        if need_breach && final_max_amount >= self.target.output {
            let breach_start = final_slice.partition_point(|pt| {
                output.amount.saturating_add(pt.output.amount) < self.target.output
            });
            if let Some(tail) = final_slice.get(breach_start..) {
                for pt in tail {
                    let total = spent.saturating_add(pt.input);
                    let combined = ProbeOutput {
                        amount: output.amount.saturating_add(pt.output.amount),
                        floor: output.floor.saturating_add(pt.output.floor),
                    };
                    if let Some(breach) = self.target.price_breach(U256::from(total), combined) {
                        self.price_breach = Some(breach);
                        break;
                    }
                }
            }
        }
    }

    fn visit(
        &mut self,
        start: usize,
        used_mask: u128,
        spent: u128,
        output: ProbeOutput,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        self.max_out = self.max_out.max(output.amount);
        let input = U256::from(spent);
        if self.target.admits(input, output) && !legs.is_empty() {
            self.record_cover(spent, output, legs, input_cost)?;
            // Once a partial split covers, descendants can still have distinct executable
            // topologies. The global all-in bound below limits their search.
        }
        if self.price_breach.is_none() {
            self.price_breach = self.target.price_breach(input, output);
        }
        let rem = self.max_splits.saturating_sub(legs.len());
        if rem == 0 || start >= self.index.len() {
            return Ok(());
        }

        let eff_limit = self.effective_limit();
        if spent
            .checked_add(self.index.suffix_min_input(start))
            .is_none_or(|t| t > eff_limit)
        {
            return Ok(());
        }
        let rem_budget = eff_limit.saturating_sub(spent);
        let subtree_ub_amount = output
            .amount
            .saturating_add(self.index.suffix_ub_amount(start, rem, rem_budget));
        let eq_amt_flr = self.index.all_amount_eq_floor && output.amount == output.floor;
        let subtree_ub_floor = if eq_amt_flr {
            subtree_ub_amount
        } else {
            output
                .floor
                .saturating_add(self.index.suffix_ub_floor(start, rem, rem_budget))
        };
        if self.can_prune(subtree_ub_amount, subtree_ub_floor) {
            return Ok(());
        }

        for cand_idx in start..self.index.len() {
            if !self.index.is_disjoint_from_legs(cand_idx, used_mask, legs) {
                continue;
            }
            let (Some(row), Some(meta)) = (
                self.index.candidates.get(cand_idx),
                self.index.meta.get(cand_idx),
            ) else {
                continue;
            };

            let eff_limit = self.effective_limit();
            if spent
                .checked_add(meta.min_input)
                .is_none_or(|t| t > eff_limit)
            {
                continue;
            }

            if rem == 1 {
                self.visit_candidate_leaf(
                    cand_idx, meta, spent, output, eff_limit, legs, input_cost,
                )?;
            } else {
                self.visit_candidate_internal(
                    cand_idx, row, meta, used_mask, spent, output, rem, eff_limit, legs, input_cost,
                )?;
            }
            if self.nodes_left == 0 {
                return Ok(());
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal branch-and-bound leaf dispatch helper"
    )]
    fn visit_candidate_leaf(
        &mut self,
        cand_idx: usize,
        meta: &CandMeta,
        spent: u128,
        output: ProbeOutput,
        eff_limit: u128,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let eq_amt_flr = self.index.all_amount_eq_floor && output.amount == output.floor;
        let cand_rem_budget = eff_limit.saturating_sub(spent);
        let leaf_ub_amt = meta.max_rate_amt_q64.map_or(meta.max_amount, |r| {
            meta.max_amount.min(mul_rate_q64_floor(cand_rem_budget, r))
        });
        let leaf_ub_flr = if eq_amt_flr {
            leaf_ub_amt
        } else {
            meta.max_rate_flr_q64.map_or(meta.max_floor, |r| {
                meta.max_floor.min(mul_rate_q64_floor(cand_rem_budget, r))
            })
        };
        let total_ub_amt = output.amount.saturating_add(leaf_ub_amt);
        let total_ub_flr = output.floor.saturating_add(leaf_ub_flr);
        if self.can_prune(total_ub_amt, total_ub_flr) {
            return Ok(());
        }
        // If neither `max_out` nor `price_breach` can improve here, tighten the leaf
        // budget using any existing best cost for this exact topology.
        let need_breach = self.price_breach.is_none() && !self.target.reference_floor.is_zero();
        if total_ub_amt <= self.max_out
            && (!need_breach || total_ub_amt < self.target.output)
            && let Some((prev_cost, _)) = self.same_topology_with_extra(legs, cand_idx)
        {
            let same_lim = eff_limit.min(u128::try_from(prev_cost).unwrap_or(u128::MAX));
            if spent
                .checked_add(meta.min_input)
                .is_none_or(|t| t > same_lim)
            {
                return Ok(());
            }
            let same_rem = same_lim.saturating_sub(spent);
            let same_ub_flr = meta.max_rate_flr_q64.map_or(meta.max_floor, |r| {
                meta.max_floor.min(mul_rate_q64_floor(same_rem, r))
            });
            if output.floor.saturating_add(same_ub_flr) < self.target.output {
                return Ok(());
            }
        }
        if meta.is_monotone {
            self.visit_monotone_leaf(cand_idx, spent, output, legs, input_cost)
        } else {
            self.visit_leaf(cand_idx, spent, output, legs, input_cost)
        }
    }

    fn cand_metric_ub(
        meta: &CandMeta,
        tail_top: U256,
        tail_items: Option<&[(u128, u128)]>,
        cand_rem_budget: u128,
        metric: MetricKind,
    ) -> U256 {
        let (max_val, rate_opt, cap) = match metric {
            MetricKind::Amount => (meta.max_amount, meta.max_rate_amt_q64, meta.cap_amt_ceil),
            MetricKind::Floor => (meta.max_floor, meta.max_rate_flr_q64, meta.cap_flr_ceil),
        };
        let cand_top = max_val.saturating_add(tail_top);
        match (rate_opt, tail_items) {
            (Some(r), Some(items)) => {
                cand_top.min(eval_knapsack_with_extra(items, cap, r, cand_rem_budget))
            }
            _ => cand_top,
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal branch-and-bound recursive candidate expansion"
    )]
    fn visit_candidate_internal(
        &mut self,
        cand_idx: usize,
        row: &PathPoints<'_>,
        meta: &CandMeta,
        used_mask: u128,
        spent: u128,
        output: ProbeOutput,
        rem: usize,
        mut eff_limit: u128,
        legs: &mut GridLegs,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let eq_amt_flr = self.index.all_amount_eq_floor && output.amount == output.floor;
        let next_start = cand_idx.saturating_add(1);
        let child_rem = rem.saturating_sub(1);
        let cand_rem_budget = eff_limit.saturating_sub(spent);
        let next_used_mask = self.index.mark_used(used_mask, cand_idx);
        let tail_top_amount = self.index.suffix_top_amount(next_start, child_rem);
        let tail_top_floor = if eq_amt_flr {
            tail_top_amount
        } else {
            self.index.suffix_top_floor(next_start, child_rem)
        };
        let tail_items_amt = self.index.suffix_knapsack_amt(next_start);
        let tail_items_flr = if eq_amt_flr {
            tail_items_amt
        } else {
            self.index.suffix_knapsack_flr(next_start)
        };

        let cand_ub_amt = Self::cand_metric_ub(
            meta,
            tail_top_amount,
            tail_items_amt,
            cand_rem_budget,
            MetricKind::Amount,
        );
        let cand_ub_flr = if eq_amt_flr {
            cand_ub_amt
        } else {
            Self::cand_metric_ub(
                meta,
                tail_top_floor,
                tail_items_flr,
                cand_rem_budget,
                MetricKind::Floor,
            )
        };
        if self.can_prune(
            output.amount.saturating_add(cand_ub_amt),
            output.floor.saturating_add(cand_ub_flr),
        ) {
            return Ok(());
        }

        for point in &row.points {
            let Some(total) = spent.checked_add(point.input) else {
                break;
            };
            if total > eff_limit {
                break;
            }
            let (Some(amount), Some(floor)) = (
                output.amount.checked_add(point.output.amount),
                output.floor.checked_add(point.output.floor),
            ) else {
                continue;
            };
            let next_budget = eff_limit.saturating_sub(total);
            let tail_ub_amt = if next_budget == 0 {
                U256::ZERO
            } else {
                tail_items_amt.map_or(tail_top_amount, |items| {
                    tail_top_amount.min(eval_knapsack_ub(items, next_budget))
                })
            };
            let tail_ub_flr = if eq_amt_flr {
                tail_ub_amt
            } else if next_budget == 0 {
                U256::ZERO
            } else {
                tail_items_flr.map_or(tail_top_floor, |items| {
                    tail_top_floor.min(eval_knapsack_ub(items, next_budget))
                })
            };
            if self.can_prune(
                amount.saturating_add(tail_ub_amt),
                floor.saturating_add(tail_ub_flr),
            ) {
                continue;
            }
            if self.nodes_left == 0 {
                return Ok(());
            }
            self.nodes_left = self.nodes_left.saturating_sub(1);
            legs.push((cand_idx, point.input));
            let res = self.visit(
                next_start,
                next_used_mask,
                total,
                ProbeOutput { amount, floor },
                legs,
                input_cost,
            );
            legs.pop();
            res?;
            if self.nodes_left == 0 {
                return Ok(());
            }
            eff_limit = self.effective_limit();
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
    use super::*;
    use crate::subgraph::PathHop;
    use hpm_pool_state::{PoolId, TokenId};

    #[derive(Clone, Copy)]
    enum MaxOutCheck {
        Exact,
        AtLeast,
    }

    fn make_path(pools: &[u32]) -> CandidatePath {
        let hops = pools
            .iter()
            .enumerate()
            .map(|(idx, &pool)| PathHop {
                pool_id: PoolId(pool),
                token_in: TokenId(u32::try_from(idx).unwrap_or(0)),
                token_out: TokenId(u32::try_from(idx.saturating_add(1)).unwrap_or(1)),
            })
            .collect();
        CandidatePath {
            hops,
            heuristic_score: 1,
        }
    }

    fn make_point(input: u128, amount: u128, floor: u128) -> Point {
        Point {
            input,
            output: ProbeOutput {
                amount: U256::from(amount),
                floor: U256::from(floor),
            },
        }
    }

    type RefLegs<'a, 'p> = SmallVec<[(&'a PathPoints<'p>, u128); 6]>;

    struct RefSearch<'a, 'p> {
        target: CoverTarget,
        limit: u128,
        max_splits: usize,
        best: Vec<(u128, U256, U256, RefLegs<'a, 'p>)>,
        finalist_limit: usize,
        max_out: U256,
        price_breach: Option<RoutingError>,
    }

    impl<'a, 'p> RefSearch<'a, 'p> {
        fn record(
            &mut self,
            spent: u128,
            output: ProbeOutput,
            legs: &RefLegs<'a, 'p>,
            input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
        ) -> Result<(), RoutingError> {
            let input = U256::from(spent);
            let existing = self.best.iter().position(|(_, _, _, previous)| {
                previous.len() == legs.len()
                    && previous
                        .iter()
                        .zip(legs.iter())
                        .all(|((a, _), (b, _))| a.path.hops == b.path.hops)
            });
            let would_improve = match existing.and_then(|i| self.best.get(i)) {
                Some(&(_, cost, floor, _)) => {
                    input < cost || (input == cost && output.floor > floor)
                }
                None => {
                    self.best.len() < self.finalist_limit
                        || self
                            .best
                            .last()
                            .is_none_or(|&(_, worst_cost, worst_floor, _)| {
                                input < worst_cost
                                    || (input == worst_cost && output.floor > worst_floor)
                            })
                }
            };
            if !would_improve {
                return Ok(());
            }
            let paths: SmallVec<[&CandidatePath; 6]> =
                legs.iter().map(|(row, _)| row.path).collect();
            let amounts: SmallVec<[U256; 6]> =
                legs.iter().map(|(_, amt)| U256::from(*amt)).collect();
            let cost = match input_cost(&paths, &amounts) {
                Ok(cost) => cost,
                Err(err) if err.is_trade_local() => return Ok(()),
                Err(err) => return Err(err),
            };
            let key = (cost, core::cmp::Reverse(output.floor));
            if existing.and_then(|idx| self.best.get(idx)).is_none_or(
                |(_, prev_cost, prev_floor, _)| key < (*prev_cost, core::cmp::Reverse(*prev_floor)),
            ) {
                if let Some(index) = existing {
                    self.best.remove(index);
                }
                self.best.push((spent, cost, output.floor, legs.clone()));
                self.best
                    .sort_by_key(|(_, cost, floor, _)| (*cost, core::cmp::Reverse(*floor)));
                self.best.truncate(self.finalist_limit);
            }
            Ok(())
        }

        fn visit(
            &mut self,
            candidates: &'a [PathPoints<'p>],
            spent: u128,
            output: ProbeOutput,
            legs: &mut RefLegs<'a, 'p>,
            input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
        ) -> Result<(), RoutingError> {
            self.max_out = self.max_out.max(output.amount);
            let input = U256::from(spent);
            if self.target.admits(input, output) && !legs.is_empty() {
                self.record(spent, output, legs, input_cost)?;
            }
            if self.price_breach.is_none() {
                self.price_breach = self.target.price_breach(input, output);
            }
            if legs.len() >= self.max_splits {
                return Ok(());
            }
            for (index, row) in candidates.iter().enumerate() {
                if legs
                    .iter()
                    .any(|(active, _)| !pool_disjoint(row.path, active.path))
                {
                    continue;
                }
                let rest = candidates
                    .get(index.saturating_add(1)..)
                    .unwrap_or_default();
                for point in &row.points {
                    let Some(total) = spent.checked_add(point.input) else {
                        break;
                    };
                    if total > self.limit
                        || (self.best.len() >= self.finalist_limit
                            && self.best.last().is_some_and(|(_, worst_cost, _, _)| {
                                U256::from(total) > *worst_cost
                            }))
                    {
                        break;
                    }
                    let (Some(amount), Some(floor)) = (
                        output.amount.checked_add(point.output.amount),
                        output.floor.checked_add(point.output.floor),
                    ) else {
                        continue;
                    };
                    legs.push((row, point.input));
                    self.visit(rest, total, ProbeOutput { amount, floor }, legs, input_cost)?;
                    legs.pop();
                }
            }
            Ok(())
        }
    }

    /// Unpruned reference oracle matching the exact semantics of the original `GridSearch::visit`
    /// (with no node limit so it always computes the true exhaustive answer on small grids).
    fn brute_force_grid(
        candidates: &[PathPoints<'_>],
        target: CoverTarget,
        limit: u128,
        max_splits: u8,
        finalist_limit: u8,
        mut input_cost: impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<GridOutcome, RoutingError> {
        let mut search = RefSearch {
            target,
            limit,
            max_splits: usize::from(max_splits),
            best: Vec::new(),
            finalist_limit: usize::from(finalist_limit),
            max_out: U256::ZERO,
            price_breach: None,
        };
        search.visit(
            candidates,
            0,
            ProbeOutput::default(),
            &mut SmallVec::new(),
            &mut input_cost,
        )?;
        Ok(GridOutcome {
            covers: search
                .best
                .into_iter()
                .map(|(input, _, _, legs)| {
                    let (paths, weights) = legs
                        .into_iter()
                        .map(|(row, amt)| (row.path.clone(), amt))
                        .unzip();
                    (SplitShape { paths, weights }, U256::from(input))
                })
                .collect(),
            max_out: search.max_out,
            complete: true,
            price_breach: search.price_breach,
        })
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches input_cost callback signature"
    )]
    fn gas_aware_cost(paths: &[&CandidatePath], amounts: &[U256]) -> Result<U256, RoutingError> {
        let sum = amounts
            .iter()
            .copied()
            .fold(U256::ZERO, U256::saturating_add);
        let gas = U256::from(u64::try_from(paths.len()).unwrap_or(0).saturating_mul(3));
        Ok(sum.saturating_add(gas))
    }

    fn assert_outcome_parity(
        actual: &GridOutcome,
        expected: &GridOutcome,
        max_out_check: MaxOutCheck,
    ) {
        assert_eq!(actual.covers, expected.covers, "covers mismatch");
        assert_eq!(
            actual.price_breach.as_ref().map(|err| format!("{err:?}")),
            expected.price_breach.as_ref().map(|err| format!("{err:?}")),
            "price_breach mismatch"
        );
        match max_out_check {
            MaxOutCheck::Exact => {
                assert_eq!(actual.max_out, expected.max_out, "max_out mismatch");
            }
            MaxOutCheck::AtLeast => {
                assert!(
                    actual.max_out >= expected.max_out,
                    "seeded max_out {} must be >= brute-force observed {}",
                    actual.max_out,
                    expected.max_out
                );
            }
        }
    }

    fn build_concave_points(
        scale_num: u128,
        scale_den: u128,
        cap: u128,
        slip_num: u128,
    ) -> Vec<Point> {
        (1..=cap)
            .map(|x| {
                let den = scale_den.saturating_add(x.checked_div(5).unwrap_or(0));
                let amt = x.saturating_mul(scale_num).checked_div(den).unwrap_or(0);
                let flr = amt.saturating_mul(slip_num).checked_div(100).unwrap_or(0);
                make_point(x, amt.max(1), flr.max(1))
            })
            .collect()
    }

    #[test]
    fn grid_search_matches_brute_force_on_reachable_and_unreachable() {
        // Paths 0 & 4 share pool 0 (conflict), paths 1 & 2 are disjoint, path 3 shares pool 1
        // with path 1, and path 5 duplicates path 2's topology (exercises canon_id dedup).
        let paths = vec![
            make_path(&[0]),
            make_path(&[1]),
            make_path(&[2]),
            make_path(&[1, 3]),
            make_path(&[0, 4]),
            make_path(&[2]),
        ];
        let specs = [
            (20, 10, 15, 95),
            (18, 10, 15, 96),
            (16, 10, 15, 98),
            (22, 10, 12, 94),
            (19, 10, 12, 92),
            (17, 10, 15, 97),
        ];
        let candidates: Vec<PathPoints<'_>> = paths
            .iter()
            .zip(specs)
            .map(|(path, (sn, sd, cap, slip))| PathPoints {
                path,
                points: build_concave_points(sn, sd, cap, slip),
            })
            .collect();

        // 1. Reachable multi-split with gas pricing & duplicate topologies
        let reach_target = CoverTarget {
            demand_index: 0,
            output: U256::from(28u64),
            ceiling: U256::from(30u64),
            reference_floor: U256::from(20u64),
            slippage_bps: 100,
        };
        let actual = run_grid_search(
            &candidates,
            &paths,
            reach_target,
            30,
            GridMode::Exact,
            3,
            3,
            &mut gas_aware_cost,
        )
        .expect("reachable");
        let expected =
            brute_force_grid(&candidates, reach_target, 30, 3, 3, gas_aware_cost).expect("ref");
        assert_ne!(actual.covers.len(), 0);
        assert_outcome_parity(&actual, &expected, MaxOutCheck::AtLeast);

        // 2. Unreachable: exact max_out and None price_breach
        let unreach_target = CoverTarget {
            demand_index: 0,
            output: U256::from(500u64),
            ceiling: U256::from(25u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let actual = run_grid_search(
            &candidates,
            &paths,
            unreach_target,
            25,
            GridMode::Exact,
            3,
            3,
            &mut gas_aware_cost,
        )
        .expect("unreachable");
        let expected =
            brute_force_grid(&candidates, unreach_target, 25, 3, 3, gas_aware_cost).expect("ref");
        assert_eq!(actual.covers.len(), 0);
        assert_outcome_parity(&actual, &expected, MaxOutCheck::Exact);
    }

    #[test]
    fn grid_search_matches_brute_force_on_delayed_price_breach() {
        // Delayed price_breach: amount clears target BEFORE floor falls below scaled reference.
        let breach_paths = vec![make_path(&[10]), make_path(&[11])];
        let p0 = breach_paths.first().expect("path 0");
        let p1 = breach_paths.get(1).expect("path 1");
        let breach_candidates = vec![
            PathPoints {
                path: p0,
                points: vec![make_point(10, 10, 10)],
            },
            PathPoints {
                path: p1,
                points: vec![
                    // Combined at x=10: spent=20, amount=100 (>=100), floor=99 (<100, no admit),
                    // reference_floor_at(20) = 95 => floor 99 >= 95 (NO breach yet!).
                    make_point(10, 90, 89),
                    // Combined at x=15: spent=25, amount=102, floor=99,
                    // reference_floor_at(25) = 118 => floor 99 < 118 (DELAYED BREACH HERE!).
                    make_point(15, 92, 89),
                ],
            },
        ];
        let breach_target = CoverTarget {
            demand_index: 7,
            output: U256::from(100u64),
            ceiling: U256::from(40u64),
            reference_floor: U256::from(190u64),
            slippage_bps: 100,
        };
        let actual = run_grid_search(
            &breach_candidates,
            &breach_paths,
            breach_target,
            40,
            GridMode::Exact,
            2,
            2,
            &mut gas_aware_cost,
        )
        .expect("delayed breach");
        let expected =
            brute_force_grid(&breach_candidates, breach_target, 40, 2, 2, gas_aware_cost)
                .expect("ref breach");
        assert!(matches!(
            actual.price_breach,
            Some(RoutingError::PriceDeviation {
                demand_index: 7,
                ..
            })
        ));
        assert_outcome_parity(&actual, &expected, MaxOutCheck::Exact);
    }

    #[test]
    fn grid_search_handles_over_128_candidates_without_bitmask_overflow() {
        // 135 candidates (> 128 triggers exact pool_disjoint fallback instead of u128 bitmask).
        // Candidate 0 and candidate 134 share pool 0 (must NOT be combined!).
        // Candidates 132 and 133 are disjoint and together achieve the exact unique optimal cover.
        let mut paths = Vec::with_capacity(135);
        for i in 0..135u32 {
            let pool = if i == 134 { 0 } else { i };
            paths.push(make_path(&[pool]));
        }
        let candidates: Vec<PathPoints<'_>> = paths
            .iter()
            .enumerate()
            .map(|(i, path)| {
                let pts = match i {
                    0 | 134 => vec![make_point(50, 90, 90)],
                    132 | 133 => vec![make_point(40, 60, 60)],
                    _ => vec![make_point(60, 10, 10)],
                };
                PathPoints { path, points: pts }
            })
            .collect();

        let index = GridIndex::build(&candidates, 2, 100);
        assert!(
            !index.use_bitmask,
            "> 128 candidates must disable u128 mask"
        );

        let target = CoverTarget {
            demand_index: 0,
            output: U256::from(115u64),
            ceiling: U256::from(100u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let outcome = run_grid_search(
            &candidates,
            &paths,
            target,
            100,
            GridMode::Exact,
            2,
            3,
            &mut gas_aware_cost,
        )
        .expect("135 candidates");

        let best = outcome.covers.first().expect("must find 132+133 cover");
        assert_eq!(best.1, U256::from(80u64));
        assert_eq!(best.0.paths.len(), 2);
        let b0 = best.0.paths.first().expect("leg 0");
        let b1 = best.0.paths.get(1).expect("leg 1");
        assert!(pool_disjoint(b0, b1));
        assert_eq!(
            outcome.max_out,
            U256::from(150u64),
            "max_out must respect pool-0 conflict between candidates 0 and 134 (150, not 180)"
        );
    }

    #[test]
    fn grid_search_non_monotone_amount_and_floor_curves_match_brute_force() {
        let paths = vec![make_path(&[0]), make_path(&[1]), make_path(&[2])];
        let p0 = paths.first().expect("path 0");
        let p1 = paths.get(1).expect("path 1");
        let p2 = paths.get(2).expect("path 2");
        let candidates = vec![
            // Non-monotone amount_out (peaks at input=4, drops at input=8)
            PathPoints {
                path: p0,
                points: vec![
                    make_point(2, 15, 14),
                    make_point(4, 35, 34),
                    make_point(8, 20, 19),
                ],
            },
            // Monotone amount_out, NON-MONOTONE floor_out (drops at input=6)
            PathPoints {
                path: p1,
                points: vec![
                    make_point(2, 12, 12),
                    make_point(4, 24, 24),
                    make_point(6, 30, 10),
                ],
            },
            // Non-monotone input ordering (6 before 3)
            PathPoints {
                path: p2,
                points: vec![make_point(6, 22, 22), make_point(3, 18, 18)],
            },
        ];

        let index = GridIndex::build(&candidates, 3, 12);
        for (i, m) in index.meta.iter().enumerate() {
            assert!(
                !m.is_monotone,
                "candidate {i} must be detected as non-monotone"
            );
        }

        for (output, ceiling, ref_floor) in [
            (55u64, 12u128, 0u64),
            (200, 12, 0),
            (50, 12, 100),
            (30, 5, 0),
        ] {
            let target = CoverTarget {
                demand_index: 1,
                output: U256::from(output),
                ceiling: U256::from(ceiling),
                reference_floor: U256::from(ref_floor),
                slippage_bps: 0,
            };
            let actual = run_grid_search(
                &candidates,
                &paths,
                target,
                ceiling,
                GridMode::Exact,
                3,
                3,
                &mut gas_aware_cost,
            )
            .expect("non-monotone search");
            let expected = brute_force_grid(&candidates, target, ceiling, 3, 3, gas_aware_cost)
                .expect("non-monotone brute force");
            let mode = if actual.covers.is_empty() {
                MaxOutCheck::Exact
            } else {
                MaxOutCheck::AtLeast
            };
            assert_outcome_parity(&actual, &expected, mode);
        }
    }

    #[test]
    fn exact_grid_previously_timing_out_proves_cover_unreachable() {
        // 6 disjoint monotone paths, 90..165 points each, max_splits=3, ceiling=260.
        // Unpruned DFS visits >> 65,536 nodes and times out into CoverSearchIncomplete.
        let paths: Vec<CandidatePath> = (0..6u32).map(|i| make_path(&[i])).collect();
        let candidates: Vec<PathPoints<'_>> = paths
            .iter()
            .enumerate()
            .map(|(i, path)| {
                let num = 75u128.saturating_sub(u128::try_from(i).unwrap_or(0).saturating_mul(3));
                let cap = 90u128.saturating_add(u128::try_from(i).unwrap_or(0).saturating_mul(15));
                let points = (1..=cap)
                    .filter_map(|x| {
                        let out = x.saturating_mul(num).checked_div(100).unwrap_or(0);
                        (out > 0).then(|| make_point(x, out, out))
                    })
                    .collect();
                PathPoints { path, points }
            })
            .collect();

        let target = CoverTarget {
            demand_index: 0,
            output: U256::from(250u64),
            ceiling: U256::from(260u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let outcome = run_grid_search(
            &candidates,
            &paths,
            target,
            260,
            GridMode::Exact,
            3,
            3,
            &mut gas_aware_cost,
        )
        .expect("exact unreachable grid");

        assert_eq!(outcome.covers.len(), 0);
        assert!(
            outcome.complete,
            "branch-and-bound + leaf binary search must finish within MAX_GRID_NODES and prove CoverUnreachable"
        );
        let mut expected_max = 0u128;
        for (a, ca) in candidates.iter().enumerate() {
            for pa in &ca.points {
                if pa.input <= 260 {
                    expected_max = expected_max.max(u128::try_from(pa.output.amount).unwrap_or(0));
                }
                for (b_off, cb) in candidates
                    .get(a.saturating_add(1)..)
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                {
                    let b = a.saturating_add(1).saturating_add(b_off);
                    for pb in &cb.points {
                        let sab = pa.input.saturating_add(pb.input);
                        if sab > 260 {
                            break;
                        }
                        let oab = u128::try_from(pa.output.amount.saturating_add(pb.output.amount))
                            .unwrap_or(0);
                        expected_max = expected_max.max(oab);
                        let rem = 260u128.saturating_sub(sab);
                        for cc in candidates.get(b.saturating_add(1)..).unwrap_or_default() {
                            let end = cc.points.partition_point(|pt| pt.input <= rem);
                            if let Some(pc) = end.checked_sub(1).and_then(|idx| cc.points.get(idx))
                            {
                                let oabc = oab
                                    .saturating_add(u128::try_from(pc.output.amount).unwrap_or(0));
                                expected_max = expected_max.max(oabc);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(outcome.max_out, U256::from(expected_max));
    }

    #[test]
    fn grid_search_handles_edge_limits_and_u256_overflow_fallback() {
        let paths = vec![make_path(&[0]), make_path(&[1])];
        let p0 = paths.first().expect("path 0");
        let p1 = paths.get(1).expect("path 1");
        let target = CoverTarget {
            demand_index: 0,
            output: U256::from(10u64),
            ceiling: U256::from(20u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };

        let empty = run_grid_search(
            &[],
            &[],
            target,
            20,
            GridMode::Exact,
            2,
            2,
            &mut gas_aware_cost,
        )
        .expect("empty");
        assert_eq!(empty.covers.len(), 0);
        assert_eq!(empty.max_out, U256::ZERO);
        assert!(empty.complete);

        let simple = vec![PathPoints {
            path: p0,
            points: vec![make_point(5, 12, 12)],
        }];
        let zero_splits = run_grid_search(
            &simple,
            &paths,
            target,
            20,
            GridMode::Exact,
            0,
            2,
            &mut gas_aware_cost,
        )
        .expect("zero splits");
        assert_eq!(zero_splits.covers.len(), 0);
        assert_eq!(zero_splits.max_out, U256::ZERO);

        let zero_finalists = run_grid_search(
            &simple,
            &paths,
            target,
            20,
            GridMode::Exact,
            2,
            0,
            &mut gas_aware_cost,
        )
        .expect("zero finalists");
        assert_eq!(zero_finalists.covers.len(), 0);
        assert_eq!(zero_finalists.max_out, U256::from(12u64));

        // Monotone leaf U256::MAX overflow fallback: second point overflows when summed with
        // path 0's U256::MAX - 5, while first point (amount=4) fits without overflowing.
        let overflow_candidates = vec![
            PathPoints {
                path: p0,
                points: vec![Point {
                    input: 1,
                    output: ProbeOutput {
                        amount: U256::MAX.saturating_sub(U256::from(5u64)),
                        floor: U256::MAX.saturating_sub(U256::from(5u64)),
                    },
                }],
            },
            PathPoints {
                path: p1,
                points: vec![make_point(1, 4, 4), make_point(2, 10, 10)],
            },
        ];
        let big_target = CoverTarget {
            demand_index: 0,
            output: U256::MAX.saturating_sub(U256::from(2u64)),
            ceiling: U256::from(10u64),
            reference_floor: U256::ZERO,
            slippage_bps: 0,
        };
        let actual = run_grid_search(
            &overflow_candidates,
            &paths,
            big_target,
            10,
            GridMode::Exact,
            2,
            2,
            &mut gas_aware_cost,
        )
        .expect("overflow fallback");
        let expected = brute_force_grid(&overflow_candidates, big_target, 10, 2, 2, gas_aware_cost)
            .expect("overflow ref");
        assert_outcome_parity(&actual, &expected, MaxOutCheck::Exact);
        assert_eq!(actual.max_out, U256::MAX.saturating_sub(U256::from(1u64)));
    }

    #[test]
    fn q64_widening_mul_and_shr64_match_u256_exact_arithmetic() {
        let samples = [
            0u128,
            1,
            7,
            u128::from(u64::MAX),
            u128::from(u64::MAX).saturating_add(1),
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            u128::MAX.saturating_sub(1),
            u128::MAX,
        ];
        for a in samples {
            for b in samples {
                let prod = mul_u128_to_u256(a, b);
                let expected = U256::from(a).saturating_mul(U256::from(b));
                assert_eq!(prod, expected, "mul_u128_to_u256({a}, {b})");
                assert_eq!(
                    u256_shr64(prod),
                    expected.wrapping_shr(64),
                    "u256_shr64({prod})"
                );
            }
        }
    }
}

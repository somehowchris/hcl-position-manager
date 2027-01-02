//! Deterministic repair search for exact-output splits that proportional shapes can miss.

#![expect(
    clippy::redundant_pub_crate,
    reason = "router helpers must remain internal"
)]

use alloy_primitives::{I256, U256, U512};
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
    pub(super) fn admits_floor(self, input: U256, floor: U256) -> bool {
        if floor < self.output {
            return false;
        }
        if self.reference_floor.is_zero() {
            return true;
        }
        if self.ceiling.is_zero() {
            return false;
        }
        // Exact division-free equivalence for `ceiling > 0`:
        // `floor >= floor(reference_floor * input / ceiling)` iff
        // `(floor + 1) * ceiling > reference_floor * input` (also returns `false` on `floor_at` overflow).
        if let (Ok(f128), Ok(c128), Ok(r128), Ok(x128)) = (
            u128::try_from(floor),
            u128::try_from(self.ceiling),
            u128::try_from(self.reference_floor),
            u128::try_from(input),
        ) && let Some(f_plus_1) = f128.checked_add(1)
        {
            return U256::from(f_plus_1).saturating_mul(U256::from(c128))
                > U256::from(r128).saturating_mul(U256::from(x128));
        }
        U512::from(floor)
            .saturating_add(U512::from(1u64))
            .saturating_mul(U512::from(self.ceiling))
            > U512::from(self.reference_floor).saturating_mul(U512::from(input))
    }

    #[inline]
    pub(super) fn admits(self, input: U256, output: ProbeOutput) -> bool {
        self.admits_floor(input, output.floor)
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
    max_surplus: I256,
}

/// Exact linear price-surplus upper bound per candidate (`S_i = max(floor * C - R * input)`)
/// and suffix top-`r` sums. Because `(sum(f_m) + 1) * C > R * sum(x_m)` iff
/// `sum(f_m * C - R * x_m) > -C`, any topology or prefix with upper bound `<= -C` cannot cover.
struct SurplusBounds {
    neg_c: I256,
    cand_max: SmallVec<[I256; 48]>,
    max_splits: usize,
    stride: usize,
    top_sums: SmallVec<[I256; 96]>,
}

impl SurplusBounds {
    fn build(cands: &[PathPoints<'_>], max_splits: usize, target: CoverTarget) -> Option<Self> {
        if target.reference_floor.is_zero() || target.ceiling.is_zero() {
            return None;
        }
        let neg_c = I256::ZERO.checked_sub(I256::try_from(target.ceiling).ok()?)?;
        let (n, cap_r) = (cands.len(), max_splits.min(cands.len()));
        let mut cand_max: SmallVec<[I256; 48]> = SmallVec::with_capacity(n);
        for row in cands {
            let mut best: Option<I256> = None;
            for pt in &row.points {
                let pos = pt
                    .output
                    .floor
                    .checked_mul(target.ceiling)
                    .and_then(|v| I256::try_from(v).ok())?;
                let neg = U256::from(pt.input)
                    .checked_mul(target.reference_floor)
                    .and_then(|v| I256::try_from(v).ok())?;
                let diff = pos.checked_sub(neg)?;
                best = Some(best.map_or(diff, |prev| prev.max(diff)));
            }
            cand_max.push(best?);
        }
        let stride = cap_r.saturating_add(1);
        let mut top_sums =
            SmallVec::from_elem(I256::ZERO, n.saturating_add(1).saturating_mul(stride));
        let mut top: SmallVec<[I256; 16]> = SmallVec::new();
        for (start, &val) in cand_max.iter().enumerate().rev() {
            top.insert(top.partition_point(|&v| v > val), val);
            top.truncate(cap_r);
            let base = start.saturating_mul(stride);
            let mut acc = I256::ZERO;
            for (k, &s) in top.iter().enumerate() {
                acc = acc.checked_add(s)?;
                if let Some(slot) = top_sums.get_mut(base.saturating_add(k.saturating_add(1))) {
                    *slot = acc;
                }
            }
        }
        Some(Self {
            neg_c,
            cand_max,
            max_splits: cap_r,
            stride,
            top_sums,
        })
    }

    #[inline]
    fn cand(&self, idx: usize) -> Option<I256> {
        self.cand_max.get(idx).copied()
    }

    #[inline]
    fn suffix_sum(&self, start: usize, rem: usize) -> Option<I256> {
        if rem == 0 {
            return Some(I256::ZERO);
        }
        if rem > self.max_splits || start.saturating_add(rem) > self.cand_max.len() {
            return None;
        }
        self.top_sums
            .get(start.saturating_mul(self.stride).saturating_add(rem))
            .copied()
    }
}

enum OracleOutcome {
    Inapplicable,
    NoCover,
    Best(u128, U256),
}

const MAX_SPARSE_PAIR_PRODUCTS: usize = 4_096;

trait PairVal: Copy + Ord {
    const SENTINEL: Self;
    fn from_floor(v: U256) -> Option<Self>;
    fn checked_add_val(self, rhs: Self) -> Option<Self>;
}

impl PairVal for u128 {
    const SENTINEL: Self = Self::MAX;
    #[inline]
    fn from_floor(v: U256) -> Option<Self> {
        Self::try_from(v).ok()
    }
    #[inline]
    fn checked_add_val(self, rhs: Self) -> Option<Self> {
        self.checked_add(rhs)
    }
}

impl PairVal for U256 {
    const SENTINEL: Self = Self::MAX;
    #[inline]
    fn from_floor(v: U256) -> Option<Self> {
        Some(v)
    }
    #[inline]
    fn checked_add_val(self, rhs: Self) -> Option<Self> {
        self.checked_add(rhs)
    }
}

/// Lazy linear price-surplus suffix-max index (`surplus[k] = floor[k] * C - R * input[k]`),
/// skipping hopeless `[lo, hi)` suffixes in `O(1)` when `reference_floor > 0` rejects `j0`.
/// Uses compact `i128` entries when products fit, and widens to `I256` for 18-decimal scales.
enum SurplusIndex {
    Unbuilt,
    Compact {
        c_u128: u128,
        r_u128: u128,
        entries: Vec<(i128, i128)>,
    },
    Wide {
        c_u256: U256,
        r_u256: U256,
        entries: Vec<(I256, I256)>,
    },
    Fallback,
}

impl SurplusIndex {
    fn build<F>(len: usize, mut point_at: F, target: CoverTarget) -> Self
    where
        F: FnMut(usize) -> Option<(u128, U256)>,
    {
        if let (Ok(c_u128), Ok(r_u128)) = (
            u128::try_from(target.ceiling),
            u128::try_from(target.reference_floor),
        ) {
            let mut entries = Vec::with_capacity(len);
            let mut compact_ok = true;
            for idx in 0..len {
                let Some((inp, flr)) = point_at(idx) else {
                    return Self::Fallback;
                };
                if let Ok(f) = u128::try_from(flr)
                    && let Some(pos) = f.checked_mul(c_u128).and_then(|v| i128::try_from(v).ok())
                    && let Some(neg) = inp.checked_mul(r_u128).and_then(|v| i128::try_from(v).ok())
                    && let Some(diff) = pos.checked_sub(neg)
                {
                    entries.push((diff, i128::MIN));
                } else {
                    compact_ok = false;
                    break;
                }
            }
            if compact_ok {
                let mut cur = i128::MIN;
                for (val, suf) in entries.iter_mut().rev() {
                    cur = cur.max(*val);
                    *suf = cur;
                }
                return Self::Compact {
                    c_u128,
                    r_u128,
                    entries,
                };
            }
        }
        Self::build_wide(len, point_at, target)
    }

    fn build_wide<F>(len: usize, mut point_at: F, target: CoverTarget) -> Self
    where
        F: FnMut(usize) -> Option<(u128, U256)>,
    {
        let mut entries = Vec::with_capacity(len);
        for idx in 0..len {
            let Some((inp, flr)) = point_at(idx) else {
                return Self::Fallback;
            };
            let Some(pos) = flr
                .checked_mul(target.ceiling)
                .and_then(|v| I256::try_from(v).ok())
            else {
                return Self::Fallback;
            };
            let Some(neg) = U256::from(inp)
                .checked_mul(target.reference_floor)
                .and_then(|v| I256::try_from(v).ok())
            else {
                return Self::Fallback;
            };
            let Some(diff) = pos.checked_sub(neg) else {
                return Self::Fallback;
            };
            entries.push((diff, I256::MIN));
        }
        let mut cur = I256::MIN;
        for (val, suf) in entries.iter_mut().rev() {
            cur = cur.max(*val);
            *suf = cur;
        }
        Self::Wide {
            c_u256: target.ceiling,
            r_u256: target.reference_floor,
            entries,
        }
    }

    fn first_admitted<F>(
        &mut self,
        len: usize,
        (lo, hi): (usize, usize),
        target: CoverTarget,
        sa: u128,
        base_floor: U256,
        mut point_at: F,
    ) -> Option<usize>
    where
        F: FnMut(usize) -> Option<(u128, U256)>,
    {
        if lo >= hi {
            return None;
        }
        if matches!(self, Self::Unbuilt) {
            *self = Self::build(len, &mut point_at, target);
        }
        if let Self::Compact {
            c_u128,
            r_u128,
            entries,
        } = self
            && let Some(rhs) = u128::try_from(base_floor)
                .ok()
                .and_then(|f| f.checked_add(1))
                .and_then(|f1| f1.checked_mul(*c_u128))
                .and_then(|v| i128::try_from(v).ok())
                .zip(r_u128.checked_mul(sa).and_then(|v| i128::try_from(v).ok()))
                .and_then(|(neg, pos)| pos.checked_sub(neg))
        {
            for idx in lo..hi {
                let (val, suf) = entries.get(idx).copied().unwrap_or((i128::MIN, i128::MIN));
                if suf <= rhs {
                    return None;
                }
                if val > rhs {
                    return Some(idx);
                }
            }
            return None;
        }
        if let Self::Wide {
            c_u256,
            r_u256,
            entries,
        } = self
            && let Some(rhs) = base_floor
                .checked_add(U256::from(1u64))
                .and_then(|f1| f1.checked_mul(*c_u256))
                .and_then(|v| I256::try_from(v).ok())
                .zip(
                    r_u256
                        .checked_mul(U256::from(sa))
                        .and_then(|v| I256::try_from(v).ok()),
                )
                .and_then(|(neg, pos)| pos.checked_sub(neg))
        {
            for idx in lo..hi {
                let (val, suf) = entries.get(idx).copied().unwrap_or((I256::MIN, I256::MIN));
                if suf <= rhs {
                    return None;
                }
                if val > rhs {
                    return Some(idx);
                }
            }
            return None;
        }
        for idx in lo..hi {
            if let Some((bi, bf)) = point_at(idx)
                && let (Some(t), Some(cf)) = (sa.checked_add(bi), base_floor.checked_add(bf))
                && target.admits_floor(U256::from(t), cf)
            {
                return Some(idx);
            }
        }
        None
    }
}

enum PairStorage {
    Compact {
        points: Vec<(u128, u128)>,
        dense_scratch: Vec<u128>,
        sparse_scratch: Vec<(u128, u128)>,
    },
    Wide {
        points: Vec<(u128, U256)>,
        dense_scratch: Vec<U256>,
        sparse_scratch: Vec<(u128, U256)>,
    },
}

impl PairStorage {
    #[inline]
    const fn len(&self) -> usize {
        match self {
            Self::Compact { points, .. } => points.len(),
            Self::Wide { points, .. } => points.len(),
        }
    }

    #[inline]
    fn point_at(&self, idx: usize) -> Option<(u128, U256)> {
        match self {
            Self::Compact { points, .. } => points.get(idx).map(|&(i, v)| (i, U256::from(v))),
            Self::Wide { points, .. } => points.get(idx).copied(),
        }
    }

    fn reserve_initial(&mut self, cap: usize) {
        match self {
            Self::Compact { points, .. } => points.reserve(cap),
            Self::Wide { points, .. } => points.reserve(cap),
        }
    }
}

fn build_pair_curve<V: PairVal>(
    points: &mut Vec<(u128, V)>,
    dense_scratch: &mut Vec<V>,
    sparse_scratch: &mut Vec<(u128, V)>,
    limit: u128,
    ra: &PathPoints<'_>,
    rb: &PathPoints<'_>,
    dense_cap: Option<usize>,
) -> bool {
    if let Some(cap) = dense_cap {
        dense_scratch.clear();
        dense_scratch.resize(cap, V::SENTINEL);
        for pt_a in &ra.points {
            if pt_a.input.saturating_add(rb.min_input) > limit {
                if ra.is_monotone {
                    break;
                }
                continue;
            }
            let Some(av) = V::from_floor(pt_a.output.floor) else {
                continue;
            };
            let rem = limit.saturating_sub(pt_a.input);
            for pt_b in &rb.points {
                if pt_b.input > rem {
                    if rb.is_monotone {
                        break;
                    }
                    continue;
                }
                if let (Some(bv), Ok(s)) = (
                    V::from_floor(pt_b.output.floor),
                    usize::try_from(pt_a.input.saturating_add(pt_b.input)),
                ) && let (Some(f), Some(slot)) =
                    (av.checked_add_val(bv), dense_scratch.get_mut(s))
                    && (*slot == V::SENTINEL || f > *slot)
                {
                    *slot = f;
                }
            }
        }
        let mut best: Option<V> = None;
        for (s, &f) in dense_scratch.iter().enumerate() {
            if f != V::SENTINEL
                && best.is_none_or(|prev| f > prev)
                && let Ok(inp) = u128::try_from(s)
            {
                best = Some(f);
                points.push((inp, f));
            }
        }
        return true;
    }
    if ra.points.len().saturating_mul(rb.points.len()) > MAX_SPARSE_PAIR_PRODUCTS {
        return false;
    }
    sparse_scratch.clear();
    for pt_a in &ra.points {
        if pt_a.input.saturating_add(rb.min_input) > limit {
            if ra.is_monotone {
                break;
            }
            continue;
        }
        let Some(av) = V::from_floor(pt_a.output.floor) else {
            continue;
        };
        let rem = limit.saturating_sub(pt_a.input);
        for pt_b in &rb.points {
            if pt_b.input > rem {
                if rb.is_monotone {
                    break;
                }
                continue;
            }
            if let (Some(inp), Some(bv)) = (
                pt_a.input.checked_add(pt_b.input).filter(|&s| s <= limit),
                V::from_floor(pt_b.output.floor),
            ) && let Some(val) = av.checked_add_val(bv)
            {
                sparse_scratch.push((inp, val));
            }
        }
    }
    sparse_scratch.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut best: Option<V> = None;
    for &(inp, f) in sparse_scratch.iter() {
        if best.is_none_or(|prev| f > prev) {
            best = Some(f);
            points.push((inp, f));
        }
    }
    true
}

/// Flat-arena cache of Pareto-compressed `(input, floor)` envelopes for pairs of paths.
/// Uses compact 32-byte `(u128, u128)` storage when all pair sums fit in `u128` and widens
/// transparently to `(u128, U256)` otherwise, with dense (`limit <= 300`) and sparse
/// (`limit > 300`) reusable buffers.
struct PairCurveArena {
    limit_opt: Option<u128>,
    n_cands: usize,
    track_surpluses: bool,
    slots: Vec<u32>,
    ranges: Vec<(usize, usize)>,
    surpluses: Vec<SurplusIndex>,
    storage: PairStorage,
}

impl PairCurveArena {
    fn new(limit_opt: Option<u128>, cands: &[PathPoints<'_>], reference_floor: U256) -> Self {
        let all_u128 = cands
            .iter()
            .all(|r| u128::try_from(r.max_floor).is_ok_and(|v| v < u128::MAX / 2));
        let storage = if all_u128 {
            PairStorage::Compact {
                points: Vec::new(),
                dense_scratch: Vec::new(),
                sparse_scratch: Vec::new(),
            }
        } else {
            PairStorage::Wide {
                points: Vec::new(),
                dense_scratch: Vec::new(),
                sparse_scratch: Vec::new(),
            }
        };
        Self {
            limit_opt,
            n_cands: cands.len(),
            track_surpluses: !reference_floor.is_zero(),
            slots: Vec::new(),
            ranges: Vec::new(),
            surpluses: Vec::new(),
            storage,
        }
    }

    fn ensure(&mut self, cands: &[PathPoints<'_>], ia: usize, ib: usize) -> Option<usize> {
        let limit = self.limit_opt?;
        let slot_idx = ia.checked_mul(self.n_cands)?.checked_add(ib)?;
        if self.slots.is_empty() {
            let n_pairs = self.n_cands.saturating_mul(self.n_cands.saturating_sub(1)) / 2;
            self.slots
                .resize(self.n_cands.saturating_mul(self.n_cands), u32::MAX);
            self.ranges.reserve(n_pairs.min(256));
            if self.track_surpluses {
                self.surpluses.reserve(n_pairs.min(256));
            }
            self.storage
                .reserve_initial(n_pairs.saturating_mul(96).min(4_096));
        }
        let cached = self.slots.get(slot_idx).copied()?;
        if cached != u32::MAX {
            return usize::try_from(cached).ok();
        }
        let (ra, rb) = (cands.get(ia)?, cands.get(ib)?);
        let sum_max = ra.max_floor.checked_add(rb.max_floor)?;
        let start = self.storage.len();
        let dense_cap = (limit <= EXACT_GRID_CEILING)
            .then(|| usize::try_from(limit).ok().and_then(|v| v.checked_add(1)))
            .flatten();
        let built = match &mut self.storage {
            PairStorage::Compact {
                points,
                dense_scratch,
                sparse_scratch,
            } => build_pair_curve(
                points,
                dense_scratch,
                sparse_scratch,
                limit,
                ra,
                rb,
                dense_cap,
            ),
            PairStorage::Wide {
                points,
                dense_scratch,
                sparse_scratch,
            } => build_pair_curve(
                points,
                dense_scratch,
                sparse_scratch,
                limit,
                ra,
                rb,
                dense_cap.filter(|_| sum_max < U256::MAX),
            ),
        };
        if !built {
            return None;
        }
        let id = self.ranges.len();
        let id_u32 = u32::try_from(id).ok()?;
        self.ranges.push((start, self.storage.len()));
        if self.track_surpluses {
            self.surpluses.push(SurplusIndex::Unbuilt);
        }
        if let Some(slot) = self.slots.get_mut(slot_idx) {
            *slot = id_u32;
        }
        Some(id)
    }

    #[inline]
    fn range_of(&self, id: usize) -> (usize, usize) {
        self.ranges.get(id).copied().unwrap_or((0, 0))
    }

    #[inline]
    fn max_floor_within(&self, ia: usize, ib: usize, cap: u128) -> Option<U256> {
        let slot_idx = ia.checked_mul(self.n_cands)?.checked_add(ib)?;
        let cached = self.slots.get(slot_idx).copied()?;
        if cached == u32::MAX {
            return None;
        }
        let id = usize::try_from(cached).ok()?;
        let (s, e) = self.range_of(id);
        match &self.storage {
            PairStorage::Compact { points, .. } => {
                let pts = points.get(s..e)?;
                let idx = pts.partition_point(|&(inp, _)| inp <= cap);
                idx.checked_sub(1)
                    .and_then(|i| pts.get(i))
                    .map(|&(_, f)| U256::from(f))
            }
            PairStorage::Wide { points, .. } => {
                let pts = points.get(s..e)?;
                let idx = pts.partition_point(|&(inp, _)| inp <= cap);
                idx.checked_sub(1).and_then(|i| pts.get(i)).map(|&(_, f)| f)
            }
        }
    }
}

/// Exact division-free test for `floor(need * ri / rf) <= rem_cap` (`rf > 0`):
/// equivalent to `need * ri < (rem_cap + 1) * rf`.
#[inline]
fn floor_rate_lb_within(need: U256, rate: Rate, rem_cap: u128) -> bool {
    if need.is_zero() {
        return true;
    }
    let (rf, ri) = rate;
    if rf.is_zero() {
        return false;
    }
    if let (Ok(n128), Ok(rf128), Some(cap_plus_1)) = (
        u128::try_from(need),
        u128::try_from(rf),
        rem_cap.checked_add(1),
    ) {
        return U256::from(n128).saturating_mul(U256::from(ri))
            < U256::from(cap_plus_1).saturating_mul(U256::from(rf128));
    }
    U512::from(need).saturating_mul(U512::from(ri))
        < U512::from(rem_cap)
            .saturating_add(U512::from(1u64))
            .saturating_mul(U512::from(rf))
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
    fn can_cover_within(&self, start: usize, need: U256, rem_cap: u128) -> bool {
        if need.is_zero() {
            return true;
        }
        self.best_floor_rate
            .get(start)
            .is_some_and(|&rate| floor_rate_lb_within(need, rate, rem_cap))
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
fn sorted_can_cover_within(
    cands: &[PathPoints<'_>],
    order: &[usize],
    need_floor: U256,
    rem_cap: u128,
) -> bool {
    if let &[idx] = order {
        return cands.get(idx).is_some_and(|row| {
            row.min_input <= rem_cap
                && row.max_floor >= need_floor
                && floor_rate_lb_within(need_floor, row.best_floor_rate, rem_cap)
        });
    }
    sorted_min_input_for_floor(cands, order, need_floor).is_some_and(|lb| lb <= rem_cap)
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
    let single_surplus_trees = if !unreachable
        && !target.reference_floor.is_zero()
        && !target.ceiling.is_zero()
        && max_k >= 2
    {
        core::iter::repeat_with(|| SurplusIndex::Unbuilt)
            .take(candidates.len())
            .collect()
    } else {
        Vec::new()
    };
    let surplus_bounds = if unreachable {
        None
    } else {
        SurplusBounds::build(candidates, max_k, target)
    };
    let pair_arena = PairCurveArena::new(
        (!unreachable && max_k >= 3 && candidates.len() <= 64).then_some(cfg.limit),
        candidates,
        target.reference_floor,
    );
    let mut search = GridSearch {
        candidates,
        bounds: &bounds,
        surplus_bounds,
        single_surplus_trees,
        pair_arena,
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
    surplus_bounds: Option<SurplusBounds>,
    single_surplus_trees: Vec<SurplusIndex>,
    pair_arena: PairCurveArena,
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
            return self.evaluate_topology(topo, p.max_floor, p.max_amt, p.max_surplus, input_cost);
        }
        let rem = target_k.saturating_sub(topo.len());
        if p.start.saturating_add(rem) > self.candidates.len() {
            return Ok(());
        }
        let (suf_floor, suf_amt) = self.bounds.suffix_pair(p.start, rem);
        let cost_cap = self.cost_budget_cap();
        let surplus_ok = self.need_breach()
            || self.surplus_bounds.as_ref().is_none_or(|sb| {
                sb.suffix_sum(p.start, rem)
                    .and_then(|suf| p.max_surplus.checked_add(suf))
                    .is_none_or(|sum| sum > sb.neg_c)
            });
        let can_cover = !self.unreachable
            && surplus_ok
            && p.max_floor.saturating_add(suf_floor) >= self.target.output
            && p.min_in <= cost_cap
            && self.bounds.can_cover_within(
                p.start,
                self.target.output.saturating_sub(p.max_floor),
                cost_cap.saturating_sub(p.min_in),
            );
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
                let next_surplus = self
                    .surplus_bounds
                    .as_ref()
                    .and_then(|sb| sb.cand(idx))
                    .and_then(|s| p.max_surplus.checked_add(s))
                    .unwrap_or(I256::MAX);
                let next = TopoPrefix {
                    start: idx.saturating_add(1),
                    min_in,
                    max_floor: p.max_floor.saturating_add(row.max_floor),
                    max_amt: p.max_amt.saturating_add(row.max_amount),
                    max_surplus: next_surplus,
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
        topo_max_surplus: I256,
        input_cost: &mut impl FnMut(&[&CandidatePath], &[U256]) -> Result<U256, RoutingError>,
    ) -> Result<(), RoutingError> {
        let cost_cap = self.cost_budget_cap();
        let surplus_ok = self.need_breach()
            || self
                .surplus_bounds
                .as_ref()
                .is_none_or(|sb| topo_max_surplus > sb.neg_c);
        let can_cover = !self.unreachable
            && surplus_ok
            && topo_max_floor >= self.target.output
            && sorted_can_cover_within(
                self.candidates,
                &sort_by_floor_rate_desc(self.candidates, topo),
                self.target.output,
                cost_cap,
            );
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

    #[inline]
    fn partition_range(mut lo: usize, mut hi: usize, mut pred: impl FnMut(usize) -> bool) -> usize {
        while lo < hi {
            let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
            if pred(mid) {
                lo = mid.saturating_add(1);
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Two-pointer exact `(opt_spent, opt_floor)` oracle over monotone left and right point
    /// sequences, lazily building `rhs_surplus` only if `reference_floor > 0` rejects `j`.
    fn oracle_best_pair_opt<FL, FR>(
        target: CoverTarget,
        (spent, base_floor, mut live_cap): (u128, U256, u128),
        (lhs_len, lhs_at): (usize, FL),
        (rhs_len, rhs_at): (usize, FR),
        rhs_surplus: &mut SurplusIndex,
    ) -> Option<(u128, U256)>
    where
        FL: Fn(usize) -> Option<(u128, U256)>,
        FR: Fn(usize) -> Option<(u128, U256)>,
    {
        if lhs_len == 0 || rhs_len == 0 {
            return None;
        }
        let l_min_in = lhs_at(0)?.0;
        let r_min_in = rhs_at(0)?.0;
        let max_r_init = live_cap.checked_sub(spent.checked_add(l_min_in)?)?;
        if max_r_init < r_min_in {
            return None;
        }
        let r_bound = Self::partition_range(0, rhs_len, |m| {
            rhs_at(m).is_some_and(|(inp, _)| inp <= max_r_init)
        });
        let r_max_flr = rhs_at(r_bound.checked_sub(1)?)?.1;
        let need_floor = target.output.saturating_sub(base_floor);
        if lhs_at(lhs_len.checked_sub(1)?)?.1.saturating_add(r_max_flr) < need_floor {
            return None;
        }
        let l_lo = Self::partition_range(0, lhs_len, |m| {
            lhs_at(m).is_some_and(|(_, lf)| lf.saturating_add(r_max_flr) < need_floor)
        });
        let has_ref = !target.reference_floor.is_zero();
        let mut best: Option<(u128, U256)> = None;
        let mut j = r_bound;
        for l_idx in l_lo..lhs_len {
            let Some((l_in, l_flr)) = lhs_at(l_idx) else {
                break;
            };
            let Some(sa) = spent.checked_add(l_in) else {
                break;
            };
            if sa.saturating_add(r_min_in) > live_cap {
                break;
            }
            while j > 0
                && rhs_at(j.saturating_sub(1))
                    .is_some_and(|(_, rf)| l_flr.saturating_add(rf) >= need_floor)
            {
                j = j.saturating_sub(1);
            }
            let Some((r_in, r_flr)) = rhs_at(j) else {
                continue;
            };
            let Some(total) = sa.checked_add(r_in) else {
                continue;
            };
            if total > live_cap {
                continue;
            }
            let Some(comb_a_flr) = base_floor.checked_add(l_flr) else {
                continue;
            };
            let cand = if !has_ref {
                comb_a_flr.checked_add(r_flr).map(|f| (total, f))
            } else if let Some(f0) = comb_a_flr.checked_add(r_flr)
                && target.admits_floor(U256::from(total), f0)
            {
                Some((total, f0))
            } else {
                let rem_b = live_cap.saturating_sub(sa);
                let lo = Self::partition_range(j.saturating_add(1), r_bound, |m| {
                    rhs_at(m).is_some_and(|(inp, _)| inp <= rem_b)
                });
                rhs_surplus
                    .first_admitted(
                        rhs_len,
                        (j.saturating_add(1), lo),
                        target,
                        sa,
                        comb_a_flr,
                        &rhs_at,
                    )
                    .and_then(|jw| {
                        let (wi, wf) = rhs_at(jw)?;
                        let wt = sa.checked_add(wi)?;
                        let cf = comb_a_flr.checked_add(wf)?;
                        (wt <= live_cap && target.admits_floor(U256::from(wt), cf))
                            .then_some((wt, cf))
                    })
            };
            if let Some((wt, wf)) = cand
                && best.is_none_or(|(bs, bf)| {
                    (wt, core::cmp::Reverse(wf)) < (bs, core::cmp::Reverse(bf))
                })
            {
                best = Some((wt, wf));
                live_cap = live_cap.min(wt);
            }
        }
        best
    }

    /// Recovers the exact original-order first allocation matching `(target_spent, target_floor)`
    /// for a winning constant-gas topology, guaranteeing 100% bit-exact tie-break parity.
    fn recover_exact_const_witness(
        &self,
        topo: &[usize],
        spent: u128,
        output: ProbeOutput,
        (target_spent, target_floor): (u128, U256),
        legs: &mut GridLegs,
    ) -> Option<ProbeOutput> {
        match *topo {
            [ia, ib] => {
                let (ra, rb) = (self.candidates.get(ia)?, self.candidates.get(ib)?);
                let rem_in = target_spent.checked_sub(spent)?;
                let forward =
                    self.target.reference_floor.is_zero() && ra.is_monotone && rb.is_monotone;
                let mut try_a = |pt_a: &Point| -> Option<ProbeOutput> {
                    let b_in = rem_in.checked_sub(pt_a.input)?;
                    let comb_a = add_probe(output, pt_a.output)?;
                    let b_idx = if rb.is_monotone {
                        rb.points.binary_search_by_key(&b_in, |p| p.input).ok()?
                    } else {
                        rb.points.iter().position(|p| p.input == b_in)?
                    };
                    let pt_b = rb.points.get(b_idx)?;
                    let comb = add_probe(comb_a, pt_b.output)?;
                    (comb.floor == target_floor).then(|| {
                        legs.extend_from_slice(&[(ia, pt_a.input), (ib, pt_b.input)]);
                        comb
                    })
                };
                if forward {
                    ra.points.iter().find_map(&mut try_a)
                } else {
                    ra.points.iter().rev().find_map(&mut try_a)
                }
            }
            [first, ref rest @ ..] => {
                let row = self.candidates.get(first)?;
                let rem_total = target_spent.checked_sub(spent)?;
                let tail_pair = if let &[i2, i3] = rest {
                    Some((i2, i3))
                } else {
                    None
                };
                let saved = legs.len();
                for pt in row.points.iter().rev() {
                    let Some(rem_after) = rem_total.checked_sub(pt.input) else {
                        continue;
                    };
                    let Some(comb) = add_probe(output, pt.output) else {
                        continue;
                    };
                    if let Some((i2, i3)) = tail_pair
                        && self
                            .pair_arena
                            .max_floor_within(i2, i3, rem_after)
                            .is_some_and(|f| comb.floor.saturating_add(f) < target_floor)
                    {
                        continue;
                    }
                    legs.push((first, pt.input));
                    if let Some(done) = self.recover_exact_const_witness(
                        rest,
                        spent.saturating_add(pt.input),
                        comb,
                        (target_spent, target_floor),
                        legs,
                    ) {
                        return Some(done);
                    }
                    legs.truncate(saved);
                }
                None
            }
            _ => None,
        }
    }

    fn query_const_oracle_for_topo(
        &mut self,
        topo: &[usize],
        spent: u128,
        base_floor: U256,
        live_cap: u128,
    ) -> OracleOutcome {
        let to_outcome = |opt: Option<(u128, U256)>| {
            opt.map_or(OracleOutcome::NoCover, |(s, f)| OracleOutcome::Best(s, f))
        };
        match *topo {
            [ia, ib]
                if !self.target.reference_floor.is_zero()
                    && !self.need_breach()
                    && self.candidates.get(ia).is_some_and(|r| r.is_monotone)
                    && self.candidates.get(ib).is_some_and(|r| r.is_monotone) =>
            {
                let (Some(ra), Some(rb), Some(surp)) = (
                    self.candidates.get(ia),
                    self.candidates.get(ib),
                    self.single_surplus_trees.get_mut(ib),
                ) else {
                    return OracleOutcome::Inapplicable;
                };
                to_outcome(Self::oracle_best_pair_opt(
                    self.target,
                    (spent, base_floor, live_cap),
                    (ra.points.len(), |k| {
                        ra.points.get(k).map(|p| (p.input, p.output.floor))
                    }),
                    (rb.points.len(), |k| {
                        rb.points.get(k).map(|p| (p.input, p.output.floor))
                    }),
                    surp,
                ))
            }
            [i0, i1, i2]
                if self.pair_arena.limit_opt.is_some()
                    && self.candidates.get(i0).is_some_and(|r| r.is_monotone) =>
            {
                let Some(rid) = self.pair_arena.ensure(self.candidates, i1, i2) else {
                    return OracleOutcome::Inapplicable;
                };
                let Some(r0) = self.candidates.get(i0) else {
                    return OracleOutcome::Inapplicable;
                };
                let Some(&(rs, re)) = self.pair_arena.ranges.get(rid) else {
                    return OracleOutcome::Inapplicable;
                };
                let mut dummy_surp = SurplusIndex::Unbuilt;
                let r_surp = self
                    .pair_arena
                    .surpluses
                    .get_mut(rid)
                    .unwrap_or(&mut dummy_surp);
                let storage = &self.pair_arena.storage;
                to_outcome(Self::oracle_best_pair_opt(
                    self.target,
                    (spent, base_floor, live_cap),
                    (r0.points.len(), |k| {
                        r0.points.get(k).map(|p| (p.input, p.output.floor))
                    }),
                    (re.saturating_sub(rs), |k| {
                        storage.point_at(rs.saturating_add(k))
                    }),
                    r_surp,
                ))
            }
            [i0, i1, i2, i3] if self.pair_arena.limit_opt.is_some() => {
                let (Some(lid), Some(rid)) = (
                    self.pair_arena.ensure(self.candidates, i0, i1),
                    self.pair_arena.ensure(self.candidates, i2, i3),
                ) else {
                    return OracleOutcome::Inapplicable;
                };
                let (Some(&(ls, le)), Some(&(rs, re))) = (
                    self.pair_arena.ranges.get(lid),
                    self.pair_arena.ranges.get(rid),
                ) else {
                    return OracleOutcome::Inapplicable;
                };
                let mut dummy_surp = SurplusIndex::Unbuilt;
                let r_surp = self
                    .pair_arena
                    .surpluses
                    .get_mut(rid)
                    .unwrap_or(&mut dummy_surp);
                let storage = &self.pair_arena.storage;
                to_outcome(Self::oracle_best_pair_opt(
                    self.target,
                    (spent, base_floor, live_cap),
                    (le.saturating_sub(ls), |k| {
                        storage.point_at(ls.saturating_add(k))
                    }),
                    (re.saturating_sub(rs), |k| {
                        storage.point_at(rs.saturating_add(k))
                    }),
                    r_surp,
                ))
            }
            _ => OracleOutcome::Inapplicable,
        }
    }

    fn try_solve_const_oracle(
        &mut self,
        topo: &[usize],
        spent: u128,
        output: ProbeOutput,
        state: &mut TopoCoverState,
        legs: &mut GridLegs,
    ) -> bool {
        if !state.const_gas {
            return false;
        }
        let live_cap = self.live_cap(state);
        let (opt_spent, opt_floor) =
            match self.query_const_oracle_for_topo(topo, spent, output.floor, live_cap) {
                OracleOutcome::Inapplicable => return false,
                OracleOutcome::NoCover => return !self.need_breach(),
                OracleOutcome::Best(s, f) => (s, f),
            };
        let key = (opt_spent, core::cmp::Reverse(opt_floor));
        if state
            .best_const
            .as_ref()
            .is_some_and(|b| key >= (b.0, core::cmp::Reverse(b.1.floor)))
            || (self.best.len() >= self.finalist_limit
                && self.best.last().is_some_and(|w| {
                    (U256::from(opt_spent), core::cmp::Reverse(opt_floor)) >= w.key()
                }))
        {
            return true;
        }
        let saved = legs.len();
        if let Some(comb) =
            self.recover_exact_const_witness(topo, spent, output, (opt_spent, opt_floor), legs)
        {
            self.max_out = self.max_out.max(comb.amount);
            state.update_const(opt_spent, comb, legs);
            legs.truncate(saved);
            return true;
        }
        legs.truncate(saved);
        false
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
        if matches!(topo.len(), 2..=4)
            && self.try_solve_const_oracle(topo, spent, output, state, legs)
        {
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
                && !sorted_can_cover_within(self.candidates, &rest_sorted, child_need, rem_cap)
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

    #[test]
    fn admits_floor_and_floor_rate_lb_within_match_u256_division_at_extremes() {
        let targets = [
            CoverTarget {
                demand_index: 0,
                output: U256::from(10u64),
                ceiling: U256::ZERO,
                reference_floor: U256::from(5u64),
                slippage_bps: 0,
            },
            CoverTarget {
                demand_index: 0,
                output: U256::from(10u64),
                ceiling: U256::from(100u64),
                reference_floor: U256::ZERO,
                slippage_bps: 0,
            },
            CoverTarget {
                demand_index: 0,
                output: U256::from(10u64),
                ceiling: U256::from(7u64),
                reference_floor: U256::from(23u64),
                slippage_bps: 0,
            },
            CoverTarget {
                demand_index: 0,
                output: U256::from(1u64),
                ceiling: U256::from(u128::MAX),
                reference_floor: U256::from(u128::MAX),
                slippage_bps: 0,
            },
            CoverTarget {
                demand_index: 0,
                output: U256::from(1u64),
                ceiling: U256::from(3u64),
                reference_floor: U256::MAX,
                slippage_bps: 0,
            },
        ];
        let vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(9u64),
            U256::from(10u64),
            U256::from(32u64),
            U256::from(33u64),
            U256::from(u128::MAX),
            U256::from(u128::MAX).saturating_add(U256::from(1u64)),
            U256::MAX,
        ];
        for target in targets {
            for &inp in &vals {
                for &flr in &vals {
                    let expected =
                        flr >= target.output && target.floor_at(inp).is_some_and(|rf| flr >= rf);
                    assert_eq!(
                        target.admits_floor(inp, flr),
                        expected,
                        "admits_floor mismatch: target={target:?} inp={inp} flr={flr}"
                    );
                }
            }
        }
        let rates: [Rate; 5] = [
            (U256::ZERO, 1),
            (U256::from(7u64), 3),
            (U256::from(u128::MAX), u128::MAX),
            (U256::MAX, 5),
            (U256::from(1_000_000_000_000_000_000u128), 997),
        ];
        let caps = [0u128, 1, 2, 10, 100, u128::MAX - 1, u128::MAX];
        for rate in rates {
            for &need in &vals {
                for &cap in &caps {
                    let expected = if need.is_zero() {
                        true
                    } else if rate.0.is_zero() {
                        false
                    } else {
                        u256_mul_div_floor(need, U256::from(rate.1), rate.0)
                            .is_ok_and(|lb| lb <= U256::from(cap))
                    };
                    assert_eq!(
                        floor_rate_lb_within(need, rate, cap),
                        expected,
                        "floor_rate_lb_within mismatch: need={need} rate={rate:?} cap={cap}"
                    );
                }
            }
        }
    }

    #[test]
    fn mitm_oracle_and_surplus_index_match_exhaustive_on_tight_ref_floor_4split() {
        let paths: Vec<CandidatePath> = (0..6u32).map(|i| mk_path(&[i])).collect();
        let make_case = |scale: U256, non_monotone_last: bool| -> Vec<PathPoints<'_>> {
            paths
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    let i_u128 = u128::try_from(i).unwrap_or(0);
                    let pts: Vec<Point> = (1..=10u128)
                        .map(|x| {
                            let base = x
                                .saturating_mul(20u128.saturating_sub(i_u128))
                                .saturating_sub(x.saturating_mul(x) / 2);
                            let flr = if non_monotone_last && i == 5 && x == 6 {
                                base.saturating_sub(8)
                            } else {
                                base
                            };
                            let flr_u = U256::from(flr).saturating_mul(scale);
                            Point {
                                input: x,
                                output: ProbeOutput {
                                    amount: flr_u.saturating_add(scale),
                                    floor: flr_u,
                                },
                            }
                        })
                        .collect();
                    let mut row = PathPoints::from_raw(i, p, pts).unwrap();
                    row.const_gas = true;
                    row
                })
                .collect()
        };

        for (case_idx, (scale, non_mono, ref_num, target_out_raw)) in [
            (U256::from(1u64), false, 240u64, 180u64),
            (U256::from(1u64), true, 235u64, 175u64),
            (U256::from(1u64), false, 400u64, 180u64),
            (U256::from(1u128 << 120), false, 230u64, 170u64),
        ]
        .into_iter()
        .enumerate()
        {
            let mut cands = make_case(scale, non_mono);
            let limit = 18u128;
            let target = CoverTarget {
                demand_index: 0,
                output: U256::from(target_out_raw).saturating_mul(scale),
                ceiling: U256::from(limit),
                reference_floor: U256::from(ref_num).saturating_mul(scale),
                slippage_bps: 100,
            };
            let (ref_covers, ref_max_out, ref_breach) =
                exhaustive_reference(&cands, target, limit, 4, 3, 2, u128::MAX);
            let mut cost_fn =
                |ps: &[&CandidatePath], amts: &[U256]| -> Result<U256, RoutingError> {
                    let spent: U256 = amts.iter().copied().fold(U256::ZERO, U256::saturating_add);
                    let gas = 2u128.saturating_mul(u128::try_from(ps.len()).unwrap_or(0));
                    Ok(spent.saturating_add(U256::from(gas)))
                };
            let got = run_grid_search(
                &mut cands,
                target,
                GridSearchConfig {
                    limit,
                    exact_grid: true,
                    disjoint: true,
                    max_splits: 4,
                    finalist_limit: 3,
                },
                &mut cost_fn,
            )
            .unwrap();
            assert_eq!(got.covers.len(), ref_covers.len(), "case {case_idx}");
            for (rank, (&(ref_cost, _), (shape, spent))) in
                ref_covers.iter().zip(got.covers.iter()).enumerate()
            {
                let got_cost = spent.saturating_add(U256::from(
                    2u128.saturating_mul(u128::try_from(shape.paths.len()).unwrap_or(0)),
                ));
                assert_eq!(got_cost, ref_cost, "case {case_idx} rank {rank}");
            }
            if ref_covers.is_empty() {
                assert_eq!(got.max_out, ref_max_out, "case {case_idx} max_out");
                assert_eq!(
                    got.price_breach.is_some(),
                    ref_breach,
                    "case {case_idx} breach"
                );
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential test covering sparse limit>300 MITM, I256 surplus bounds, and U256 wide pair storage"
    )]
    fn sparse_mitm_and_wide_surplus_match_exhaustive_across_large_scales() {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || -> u64 {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng
        };

        let scales: [(u128, U256); 3] = [
            // 6-dec USDC scale (compact PairStorage + i128 SurplusIndex)
            (1_000_000_000u128, U256::from(1_000_000_000u128)),
            // 18-dec WETH scale (compact PairStorage + wide I256 SurplusIndex/SurplusBounds)
            (
                100_000_000_000_000_000_000u128,
                U256::from(100_000_000_000_000_000_000u128),
            ),
            // > u128::MAX floor scale (wide U256 PairStorage + wide I256 SurplusIndex/SurplusBounds)
            (10_000u128, U256::from(1u128 << 120)),
        ];

        for case in 0..48usize {
            let (in_scale, out_scale) = scales.get(case % 3).copied().unwrap_or(scales[0]);
            let n_paths = 5usize.saturating_add(usize::try_from(next_u64() % 2).unwrap_or(0));
            let max_splits = 3usize.saturating_add(usize::try_from(next_u64() % 2).unwrap_or(0));
            let limit_units = 20u128.saturating_add(u128::from(next_u64() % 20));
            let limit = limit_units.saturating_mul(in_scale);
            let paths: Vec<CandidatePath> = (0..n_paths)
                .map(|i| mk_path(&[u32::try_from(i).unwrap_or(0)]))
                .collect();

            let mut cands = Vec::with_capacity(n_paths);
            for (idx, p) in paths.iter().enumerate() {
                let n_pts = 4usize.saturating_add(usize::try_from(next_u64() % 4).unwrap_or(0));
                let mut pts = Vec::with_capacity(n_pts);
                let mut cur_in = 0u128;
                let mut cur_out = 0u64;
                for k in 0..n_pts {
                    cur_in =
                        cur_in.saturating_add(1u128.saturating_add(u128::from(next_u64() % 3)));
                    if cur_in > limit_units {
                        break;
                    }
                    let delta = if case % 8 == 7 && idx == 0 && k == n_pts.saturating_sub(1) {
                        cur_out = cur_out.saturating_sub(2);
                        0
                    } else {
                        1u64.saturating_add(next_u64() % 7)
                    };
                    cur_out = cur_out.saturating_add(delta);
                    let amt = U256::from(cur_out).saturating_mul(out_scale);
                    let flr =
                        U256::from(cur_out.saturating_mul(97) / 100).saturating_mul(out_scale);
                    pts.push(Point {
                        input: cur_in.saturating_mul(in_scale),
                        output: ProbeOutput {
                            amount: amt,
                            floor: flr,
                        },
                    });
                }
                if let Some(mut row) = PathPoints::from_raw(idx, p, pts) {
                    row.const_gas = true;
                    cands.push(row);
                }
            }

            let target_out =
                U256::from(12u64.saturating_add(next_u64() % 40)).saturating_mul(out_scale);
            let ref_floor = match case % 3 {
                0 => U256::ZERO,
                1 => {
                    target_out.saturating_add(U256::from(next_u64() % 25).saturating_mul(out_scale))
                }
                _ => target_out.saturating_mul(U256::from(3u64)),
            };
            let target = CoverTarget {
                demand_index: 0,
                output: target_out,
                ceiling: U256::from(limit),
                reference_floor: ref_floor,
                slippage_bps: 300,
            };

            let (ref_covers, ref_max_out, ref_breach) =
                exhaustive_reference(&cands, target, limit, max_splits, 3, 0, u128::MAX);
            let mut cost_fn = |_: &[&CandidatePath], amts: &[U256]| -> Result<U256, RoutingError> {
                Ok(amts.iter().copied().fold(U256::ZERO, U256::saturating_add))
            };
            let got = run_grid_search(
                &mut cands,
                target,
                GridSearchConfig {
                    limit,
                    exact_grid: false,
                    disjoint: true,
                    max_splits,
                    finalist_limit: 3,
                },
                &mut cost_fn,
            )
            .unwrap();

            assert_eq!(got.covers.len(), ref_covers.len(), "case {case} cover len");
            for (rank, (&(ref_cost, _), (_, spent))) in
                ref_covers.iter().zip(got.covers.iter()).enumerate()
            {
                assert_eq!(*spent, ref_cost, "case {case} rank {rank} spent");
            }
            if ref_covers.is_empty() {
                assert_eq!(got.max_out, ref_max_out, "case {case} max_out");
                assert_eq!(got.price_breach.is_some(), ref_breach, "case {case} breach");
            }
        }
    }
}

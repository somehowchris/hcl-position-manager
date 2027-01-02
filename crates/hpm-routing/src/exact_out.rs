//! Exact-output solving by a least-cover search over exact-input replay (design §5.5).
//!
//! A `CoverDeficit` demand needs a known output, not a known input. The search probes a replay
//! closure at inputs in `1..=min(ceiling, u128::MAX)`, the 128-bit planning range (`E6112`), and
//! classes each probe by its result alone:
//!
//! - **short**: an output below the target, zero included (the input is too small to buy any);
//! - **covering**: an output at or above the target;
//! - **rejected**: a [trade-local](RoutingError::is_trade_local) error, meaning more than the
//!   route absorbs (a vault cap, a hydrated tick window, a reserve, an overflow) or a fault of the
//!   route that no size escapes (a paused vault, an expired market);
//! - any other error is not about the route and is returned as is.
//!
//! One bisection keeps the largest short input below the answer and the least covering or
//! rejected input above it, and closes on the least covering input in at most
//! [`MAX_BISECTION_ITERATIONS`] steps after its first probe, whatever the ceiling. Its surplus
//! over the target is below the output one more input unit buys there, so it is within 1 bp
//! whenever that step is. The spend ceiling is a bound, not an input the route must absorb.
//!
//! The answer is exact when rejections are upward-closed and the output does not fall as the
//! input grows: the least covering input, or [`RoutingError::CoverUnreachable`] with the largest
//! output any input buys. That holds for one path through pools whose exact-input replay is
//! monotone (property-tested per pool kind) and for a split over pool-disjoint paths, whose
//! highest-averages allocation never shrinks a leg. Two regimes are known exceptions, each
//! pinned by a counterexample test:
//!
//! - a stable-swap pool with a dynamic off-peg fee, once an input several times its input
//!   balance drains it to within about 0.01 % of its output balance;
//! - a stable-curve pool of the second constant-function family with reserves below one
//!   18-decimal token, where the curve math loses precision.
//!
//! Without those properties the result is still safe: a probed input that covers, never above
//! the ceiling, found by a probe sequence that depends only on the inputs. No quoter is
//! consulted: every probe is a replay.

use alloy_primitives::U256;
use hpm_kernel::{mul_div_ceil_u128, mul_div_floor_u128};

use crate::error::RoutingError;
use crate::num::u256_mul_div_ceil;

/// Most bisection steps one exact-output solve takes after its first probe.
pub const MAX_BISECTION_ITERATIONS: u32 = 128;

/// Input found for an exact-output target, with the replayed output it buys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactOutSolution {
    /// Exact input to spend; never above the spend ceiling.
    pub amount_in: U256,
    /// Replayed output of `amount_in`; never below the target.
    pub amount_out: U256,
    /// Probes after the first; at most [`MAX_BISECTION_ITERATIONS`].
    pub iterations: u32,
}

impl ExactOutSolution {
    /// Output beyond `target` (zero when the solution meets it exactly).
    #[must_use]
    pub const fn surplus(&self, target: U256) -> U256 {
        self.amount_out.saturating_sub(target)
    }
}

/// Finds the least input in `1..=max_amount_in` whose replayed output covers `amount_out`.
///
/// `replay_out` maps an input to the output of an exact-input replay. It returns `Ok` for every
/// input the route can absorb, with zero output for an input too small to buy anything, and a
/// [trade-local](RoutingError::is_trade_local) error for an input above what the route absorbs.
/// The search is clamped to the 128-bit planning range, `1..=min(max_amount_in, u128::MAX)`, and
/// takes at most [`MAX_BISECTION_ITERATIONS`] probes after its first one, at the clamped
/// ceiling. See the [module documentation](self) for when the answer is exact.
///
/// # Errors
///
/// - [`RoutingError::InvalidRequest`] if `amount_out` or `max_amount_in` is zero.
/// - [`RoutingError::CoverUnreachable`] if no probed input covers `amount_out`; it reports the
///   largest output probed, which is the largest any input buys when the replay is monotone.
/// - Any probe error that is not [trade-local](RoutingError::is_trade_local).
pub fn solve_exact_in_for_out<F>(
    amount_out: U256,
    max_amount_in: U256,
    replay_out: F,
) -> Result<ExactOutSolution, RoutingError>
where
    F: FnMut(U256) -> Result<U256, RoutingError>,
{
    match search_least_cover(amount_out, max_amount_in, None, replay_out)? {
        CoverOutcome::Covered(solution) => Ok(solution),
        CoverOutcome::Unreachable { max_out, .. } => Err(RoutingError::CoverUnreachable {
            amount_out,
            max_out,
        }),
    }
}

/// What a least-cover search found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoverOutcome {
    /// A probed input that covers the target: the least one when the replay is monotone.
    Covered(ExactOutSolution),
    /// No probed input covers the target.
    Unreachable {
        /// Largest short input probed (zero when none): the most the route absorbs when the
        /// replay is monotone.
        max_feasible_in: U256,
        /// Largest output probed.
        max_out: U256,
    },
}

/// What one replayed probe says about the target.
enum Probe {
    /// The output covers the target.
    Covers(U256),
    /// The output, possibly zero, falls short of the target.
    Short(U256),
    /// The route cannot absorb the input.
    Rejected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeStep {
    Midpoint,
    Secant,
}

#[derive(Clone, Copy)]
struct SecantState {
    short: U256,
    out_short: U256,
    upper: U256,
    out_upper: Option<U256>,
    prev_cover: Option<(U256, U256)>,
    last_eval: Option<(U256, U256)>,
    prev_eval: Option<(U256, U256)>,
    prev_gap: U256,
    last_step: ProbeStep,
    stall_count: u8,
    secant_streak: u8,
    upper_streak: u8,
    short_streak: u8,
}

impl SecantState {
    #[inline]
    fn record_eval(&mut self, x: U256, y: U256) {
        if self.last_eval.is_none_or(|(lx, _)| lx != x) {
            self.prev_eval = self.last_eval;
            self.last_eval = Some((x, y));
        }
    }

    fn next_probe(&mut self, target: U256, gap: U256, rem: usize) -> U256 {
        if let (Ok(short_u), Ok(upper_u), Ok(gap_u), Ok(prev_gap_u)) = (
            u128::try_from(self.short),
            u128::try_from(self.upper),
            u128::try_from(gap),
            u128::try_from(self.prev_gap),
        ) {
            return self.next_probe_u128(target, short_u, upper_u, gap_u, prev_gap_u, rem);
        }
        self.next_probe_u256(target, gap, rem)
    }

    #[inline]
    fn next_probe_u128(
        &mut self,
        target: U256,
        short_u: u128,
        upper_u: u128,
        gap_u: u128,
        prev_gap_u: u128,
        rem: usize,
    ) -> U256 {
        if self.last_step == ProbeStep::Secant {
            if gap_u.saturating_mul(2) > prev_gap_u {
                self.stall_count = self.stall_count.saturating_add(1);
            } else {
                self.stall_count = 0;
            }
        }
        let midpoint_u = short_u.wrapping_add(gap_u >> 1);
        let gap_bits =
            usize::try_from(128u32.saturating_sub(gap_u.saturating_sub(1).leading_zeros()))
                .unwrap_or(128);
        let exact_hit_verify =
            self.out_upper == Some(target) && rem > gap_bits && self.stall_count < 3;
        let force_midpoint =
            rem == 0 || (!exact_hit_verify && (self.stall_count >= 2 || self.secant_streak >= 12));

        let mut chosen_u = midpoint_u;
        let mut step_kind = ProbeStep::Midpoint;
        if !force_midpoint {
            let (lo_safe, hi_safe) = if rem > gap_bits {
                (short_u.saturating_add(1), upper_u.saturating_sub(1))
            } else {
                let shift = u32::try_from(rem.saturating_sub(1)).unwrap_or(127);
                let half_budget = if shift >= 128 { 0 } else { 1u128 << shift };
                (
                    upper_u
                        .saturating_sub(half_budget)
                        .max(short_u.saturating_add(1)),
                    short_u
                        .saturating_add(half_budget)
                        .min(upper_u.saturating_sub(1)),
                )
            };
            if hi_safe > lo_safe.saturating_add(1)
                && let Some(cand) = secant_estimate(self, target, U256::from(gap_u))
                && let Ok(cand_u) = u128::try_from(cand)
            {
                let clamped = cand_u.clamp(lo_safe, hi_safe);
                chosen_u = clamped;
                if clamped == cand_u && clamped != midpoint_u {
                    step_kind = ProbeStep::Secant;
                }
            }
        }
        match step_kind {
            ProbeStep::Secant => {
                self.secant_streak = self.secant_streak.saturating_add(1);
            }
            ProbeStep::Midpoint => {
                self.stall_count = 0;
                self.secant_streak = 0;
            }
        }
        self.last_step = step_kind;
        self.prev_gap = U256::from(gap_u);
        U256::from(chosen_u)
    }

    #[cold]
    fn next_probe_u256(&mut self, target: U256, gap: U256, rem: usize) -> U256 {
        let one = U256::from(1u64);
        let two = U256::from(2u64);
        if self.last_step == ProbeStep::Secant {
            if gap.saturating_mul(two) > self.prev_gap {
                self.stall_count = self.stall_count.saturating_add(1);
            } else {
                self.stall_count = 0;
            }
        }
        let midpoint = self.short.saturating_add(gap.wrapping_shr(1));
        let gap_bits = gap.saturating_sub(one).bit_len();
        let exact_hit_verify =
            self.out_upper == Some(target) && rem > gap_bits && self.stall_count < 3;
        let force_midpoint =
            rem == 0 || (!exact_hit_verify && (self.stall_count >= 2 || self.secant_streak >= 12));

        let mut chosen = midpoint;
        let mut step_kind = ProbeStep::Midpoint;
        if !force_midpoint {
            let (lo_safe, hi_safe) = if rem > gap_bits {
                (
                    self.short.saturating_add(one),
                    self.upper.saturating_sub(one),
                )
            } else {
                let half_budget = one.wrapping_shl(rem.saturating_sub(1));
                (
                    self.upper
                        .saturating_sub(half_budget)
                        .max(self.short.saturating_add(one)),
                    self.short
                        .saturating_add(half_budget)
                        .min(self.upper.saturating_sub(one)),
                )
            };
            if hi_safe > lo_safe.saturating_add(one)
                && let Some(cand) = secant_estimate(self, target, gap)
            {
                let clamped = cand.clamp(lo_safe, hi_safe);
                chosen = clamped;
                if clamped == cand && clamped != midpoint {
                    step_kind = ProbeStep::Secant;
                }
            }
        }
        match step_kind {
            ProbeStep::Secant => {
                self.secant_streak = self.secant_streak.saturating_add(1);
            }
            ProbeStep::Midpoint => {
                self.stall_count = 0;
                self.secant_streak = 0;
            }
        }
        self.last_step = step_kind;
        self.prev_gap = gap;
        chosen
    }
}

/// The search behind [`solve_exact_in_for_out`], starting at `hint` (clamped into the planning
/// range) instead of the ceiling when one is given.
///
/// Every probe lands strictly between `short`, the largest input probed short (zero before
/// any), and `upper`, the least input probed covering or rejected (`cap + 1` before any); when
/// the replay is monotone the least covering input lies in `(short, upper]`. Uses safeguarded
/// exact-integer `U256` secant-bisection constrained to preserve `gap <= 2^(rem)` at every step
/// (where `rem = ceil_log2(cap) - iterations`), guaranteeing at most `⌈log₂ cap⌉ ≤ 128` probes
/// on every monotone or non-monotone replay while converging superlinearly on smooth AMM curves.
/// A covering probe is never discarded, so a later probe can only lower the input returned.
///
/// # Errors
///
/// [`RoutingError::InvalidRequest`] for a zero target or ceiling, and any probe error that is
/// not trade-local.
pub(crate) fn search_least_cover<F>(
    target: U256,
    max_amount_in: U256,
    hint: Option<U256>,
    mut replay_out: F,
) -> Result<CoverOutcome, RoutingError>
where
    F: FnMut(U256) -> Result<U256, RoutingError>,
{
    if target.is_zero() || max_amount_in.is_zero() {
        return Err(RoutingError::InvalidRequest(
            "exact-output target and spend ceiling must be non-zero",
        ));
    }
    let one = U256::from(1u64);
    let cap = max_amount_in.min(U256::from(u128::MAX));
    let cap_bits = cap.saturating_sub(one).bit_len();
    let budget_iters = cap_bits;
    let initial_upper = cap.saturating_add(one);
    let mut state = SecantState {
        short: U256::ZERO,
        out_short: U256::ZERO,
        upper: initial_upper,
        out_upper: None,
        prev_cover: None,
        last_eval: None,
        prev_eval: None,
        prev_gap: initial_upper,
        last_step: ProbeStep::Midpoint,
        stall_count: 0,
        secant_streak: 0,
        upper_streak: 0,
        short_streak: 0,
    };
    let mut max_out = U256::ZERO;
    let mut cover: Option<(U256, U256)> = None;
    let mut probe_at = hint.map_or(cap, |hint| hint.clamp(one, cap));
    let mut probes = 0u32;
    loop {
        probes = probes.saturating_add(1);
        match classify(replay_out(probe_at), target)? {
            Probe::Covers(out) => {
                if let Some(prev_ou) = state.out_upper {
                    state.prev_cover = Some((state.upper, prev_ou));
                }
                cover = Some((probe_at, out));
                state.upper = probe_at;
                state.out_upper = Some(out);
                state.record_eval(probe_at, out);
                state.upper_streak = state.upper_streak.saturating_add(1);
                state.short_streak = 0;
            }
            Probe::Short(out) => {
                state.short = probe_at;
                state.out_short = out;
                max_out = max_out.max(out);
                if !out.is_zero() {
                    state.record_eval(probe_at, out);
                }
                state.short_streak = state.short_streak.saturating_add(1);
                state.upper_streak = 0;
            }
            Probe::Rejected => {
                state.upper = probe_at;
                state.out_upper = None;
                state.prev_cover = None;
                state.last_eval = None;
                state.prev_eval = None;
                state.upper_streak = 0;
                state.short_streak = 0;
            }
        }
        let gap = state.upper.saturating_sub(state.short);
        if gap <= one || probes > MAX_BISECTION_ITERATIONS {
            break;
        }
        let iters_done = usize::try_from(probes.saturating_sub(1)).unwrap_or(usize::MAX);
        let rem = budget_iters.saturating_sub(iters_done);
        let gap_bits = gap.saturating_sub(one).bit_len();
        probe_at = if state.out_upper.is_none()
            && state.upper == initial_upper
            && state.short < cap
            && rem > gap_bits
        {
            // Initial hint fell short and `cap` has not been tested yet: probe `cap` immediately
            // so unreachable paths terminate in 2 probes instead of ~65, and reachable paths
            // immediately gain a full `(short, cap)` bracket for secant interpolation.
            state.last_step = ProbeStep::Midpoint;
            state.prev_gap = gap;
            cap
        } else {
            state.next_probe(target, gap, rem)
        };
    }
    Ok(match cover {
        Some((amount_in, amount_out)) => CoverOutcome::Covered(ExactOutSolution {
            amount_in,
            amount_out,
            iterations: probes.saturating_sub(1),
        }),
        None => CoverOutcome::Unreachable {
            max_feasible_in: state.short,
            max_out,
        },
    })
}

#[inline]
fn fast_mul_div_ceil(a: U256, b: U256, d: U256) -> Option<U256> {
    if d.is_zero() {
        return None;
    }
    if let (Ok(au), Ok(bu), Ok(du)) = (u128::try_from(a), u128::try_from(b), u128::try_from(d))
        && let Ok(q) = mul_div_ceil_u128(au, bu, du)
    {
        return Some(U256::from(q));
    }
    u256_mul_div_ceil(a, b, d).ok()
}

/// Scales a non-zero `U256` right into `< 2^62`, returning `(scaled_u62, rshift_bits)`.
#[inline]
fn scale_u256_to_u62(v: U256) -> Option<(u64, u32)> {
    let bits = v.bit_len();
    if bits == 0 {
        return None;
    }
    let shift = bits.saturating_sub(62);
    let scaled = u64::try_from(v.wrapping_shr(shift)).ok()?;
    let shift_u32 = u32::try_from(shift).ok()?;
    if scaled == 0 {
        None
    } else {
        Some((scaled, shift_u32))
    }
}

/// Scales two non-zero `U256` values by a shared right shift so `max(a, b) < 2^62`.
#[inline]
fn scale_pair_u62(a: U256, b: U256) -> Option<(u64, u64, u32)> {
    let max_bits = a.bit_len().max(b.bit_len());
    if max_bits == 0 {
        return None;
    }
    let shift = max_bits.saturating_sub(62);
    let a_s = u64::try_from(a.wrapping_shr(shift)).ok()?;
    let b_s = u64::try_from(b.wrapping_shr(shift)).ok()?;
    let shift_u32 = u32::try_from(shift).ok()?;
    Some((a_s, b_s, shift_u32))
}

/// Exact integer Padé `[1/1]` hyperbolic inverse between `(x1, y1)` and `(x2, y2)` when
/// `0 < x1 < x2` and `0 < y1 < target < y2`.
#[inline]
fn pade_between(x1: U256, y1: U256, x2: U256, y2: U256, target: U256) -> Option<U256> {
    let x1_u128 = u128::try_from(x1).ok()?;
    let gap_u128 = u128::try_from(x2.checked_sub(x1)?).ok()?;
    let p1 = x1.checked_mul(y2)?;
    let p2 = x2.checked_mul(y1)?;
    let (p1_s, p2_s, _) = scale_pair_u62(p1, p2)?;
    if p1_s == 0 || p2_s == 0 {
        return None;
    }
    let (dlo_s, dhi_s, _) = scale_pair_u62(target.checked_sub(y1)?, y2.checked_sub(target)?)?;
    if dlo_s == 0 || dhi_s == 0 {
        return None;
    }
    let w_lo = u128::from(p1_s).wrapping_mul(u128::from(dlo_s));
    let w_hi = u128::from(p2_s).wrapping_mul(u128::from(dhi_s));
    let w_den = w_lo.checked_add(w_hi)?;
    let delta = mul_div_ceil_u128(gap_u128, w_lo, w_den).ok()?;
    x1_u128.checked_add(delta).map(U256::from)
}

/// Exact integer Padé `[1/1]` upward hyperbolic extrapolation from `(x1, y1)` and `(x2, y2)` when
/// `0 < x1 < x2` and `0 < y1 < y2 < target`.
#[inline]
fn pade_above(x1: U256, y1: U256, x2: U256, y2: U256, target: U256) -> Option<U256> {
    let x2_u128 = u128::try_from(x2).ok()?;
    let dx = x2.checked_sub(x1)?;
    let dy = y2.checked_sub(y1)?;
    let e1 = target.checked_sub(y1)?;
    let e2 = target.checked_sub(y2)?;
    if dx.is_zero() || dy.is_zero() || e2.is_zero() {
        return None;
    }
    // x(T) - x2 = x2 · (dx · y1 · (T - y2)) / (x2 · dy · T - dx · y2 · (T - y1))
    let q_a = x2.checked_mul(dy)?;
    let q_b = dx.checked_mul(y2)?;
    let (pos_term_scaled, neg_term_scaled, sq) = scale_pair_u62(q_a, q_b)?;
    let (target_scaled, gap1_scaled, sy) = scale_pair_u62(target, e1)?;
    let term_a = u128::from(pos_term_scaled).wrapping_mul(u128::from(target_scaled));
    let term_b = u128::from(neg_term_scaled).wrapping_mul(u128::from(gap1_scaled));
    let mut den_128 = term_a.checked_sub(term_b)?;
    if den_128 == 0 {
        return None;
    }

    let q_num = dx.checked_mul(y1)?;
    let (numer_prod_scaled, sqn) = scale_u256_to_u62(q_num)?;
    let (gap2_scaled, se2) = scale_u256_to_u62(e2)?;
    let num_128 = u128::from(numer_prod_scaled).wrapping_mul(u128::from(gap2_scaled));

    let num_exp = sqn.checked_add(se2)?;
    let den_exp = sq.checked_add(sy)?;
    let step = if num_exp >= den_exp {
        let lshift = num_exp.saturating_sub(den_exp);
        if lshift >= 128 {
            return None;
        }
        let num_adj = num_128.checked_shl(lshift)?;
        mul_div_ceil_u128(x2_u128, num_adj, den_128).ok()?
    } else {
        let mut rshift = den_exp.saturating_sub(num_exp);
        let dl = rshift.min(den_128.leading_zeros());
        den_128 <<= dl;
        rshift = rshift.saturating_sub(dl);
        let q = mul_div_ceil_u128(x2_u128, num_128, den_128).ok()?;
        if rshift >= 128 {
            1
        } else {
            q.wrapping_add((1u128 << rshift).wrapping_sub(1)) >> rshift
        }
    };
    x2_u128.checked_add(step).map(U256::from)
}

/// Exact integer Padé `[1/1]` hyperbolic inverse on a bracket `(x1, y1) .. (x2, y2)` with
/// `0 < x1 < x2` and `0 < y1 < target < y2` plus stall-gated Illinois damping.
#[inline]
fn pade_bracket_estimate(state: &SecantState, target: U256, gap: U256, ou: U256) -> Option<U256> {
    let short_u128 = u128::try_from(state.short).ok()?;
    let gap_u128 = u128::try_from(gap).ok()?;
    let p1 = state.short.checked_mul(ou)?;
    let p2 = state.upper.checked_mul(state.out_short)?;
    let (p1_s, p2_s, _) = scale_pair_u62(p1, p2)?;
    if p1_s == 0 || p2_s == 0 {
        return None;
    }
    let (dlo_s, dhi_s, _) = scale_pair_u62(
        target.saturating_sub(state.out_short),
        ou.saturating_sub(target),
    )?;
    if dlo_s == 0 || dhi_s == 0 {
        return None;
    }
    let mut w_lo = u128::from(p1_s).wrapping_mul(u128::from(dlo_s));
    let mut w_hi = u128::from(p2_s).wrapping_mul(u128::from(dhi_s));
    let stalling = gap.saturating_mul(U256::from(4u64)) > state.prev_gap;
    if stalling {
        if state.upper_streak >= 2 {
            let damp = u32::from(state.upper_streak.saturating_sub(1).min(4));
            w_lo = (w_lo >> damp).max(1);
        } else if state.short_streak >= 2 {
            let damp = u32::from(state.short_streak.saturating_sub(1).min(4));
            w_hi = (w_hi >> damp).max(1);
        }
    }
    let w_den = w_lo.checked_add(w_hi)?;
    let delta = mul_div_ceil_u128(gap_u128, w_lo, w_den).ok()?;
    short_u128.checked_add(delta).map(U256::from)
}

/// Cancellation-free exact integer Padé `[1/1]` hyperbolic extrapolation from two upper covers
/// `(x1, y1)` and `(x2, y2)` with `0 < x1 < x2` and `0 < target < y1 < y2`.
///
/// Uses the strictly positive algebraic identity:
/// `x1 - x(T) = x1 · (dx·y2·(y1 - T)) / (x1·dy·T + dx·y1·(y2 - T))`,
/// guaranteeing `0 < x(T) < x1` with zero subtraction cancellation and exact 1-step convergence on
/// constant-product / single-tick CLMM curves before any `short` probe is even needed.
#[inline]
fn pade_two_cover_estimate(x1: U256, y1: U256, x2: U256, y2: U256, target: U256) -> Option<U256> {
    let x1_u128 = u128::try_from(x1).ok()?;
    let dx = x2.checked_sub(x1)?;
    let dy = y2.checked_sub(y1)?;
    let e1 = y1.checked_sub(target)?;
    let e2 = y2.checked_sub(target)?;
    if dx.is_zero() || dy.is_zero() || e1.is_zero() || e2.is_zero() {
        return None;
    }

    let q_num = dx.checked_mul(y2)?;
    let q_d1 = x1.checked_mul(dy)?;
    let q_d2 = dx.checked_mul(y1)?;

    let (numer_prod_scaled, sqn) = scale_u256_to_u62(q_num)?;
    let (err1_scaled, se1) = scale_u256_to_u62(e1)?;
    let (slope_term_scaled, span_term_scaled, sq) = scale_pair_u62(q_d1, q_d2)?;
    let (target_scaled, err2_scaled, sy) = scale_pair_u62(target, e2)?;

    let num_128 = u128::from(numer_prod_scaled).wrapping_mul(u128::from(err1_scaled));
    let mut den_128 = u128::from(slope_term_scaled)
        .wrapping_mul(u128::from(target_scaled))
        .checked_add(u128::from(span_term_scaled).wrapping_mul(u128::from(err2_scaled)))?;
    if den_128 == 0 {
        return None;
    }

    let num_exp = sqn.checked_add(se1)?;
    let den_exp = sq.checked_add(sy)?;
    let step = if num_exp >= den_exp {
        let lshift = num_exp.saturating_sub(den_exp);
        if lshift >= 128 {
            return None;
        }
        let num_adj = num_128.checked_shl(lshift)?;
        if num_adj >= den_128 {
            return None;
        }
        mul_div_floor_u128(x1_u128, num_adj, den_128).ok()?
    } else {
        let mut rshift = den_exp.saturating_sub(num_exp);
        let dl = rshift.min(den_128.leading_zeros());
        den_128 <<= dl;
        rshift = rshift.saturating_sub(dl);
        let q = mul_div_floor_u128(x1_u128, num_128, den_128).ok()?;
        if rshift >= 128 { 0 } else { q >> rshift }
    };
    x1_u128.checked_sub(step).map(U256::from)
}

/// Evaluates the local two-point Padé `[1/1]` inverse on the two most recent evaluations
/// `(last_eval, prev_eval)`, returning `Some(est)` strictly inside `(short, upper)`.
#[inline]
fn pade_last_two_estimate(state: &SecantState, target: U256) -> Option<U256> {
    let (ax, ay) = state.last_eval?;
    let (bx, by) = state.prev_eval?;
    if ax == bx || ay == by {
        return None;
    }
    let ((x1, y1), (x2, y2)) = if ax < bx {
        ((ax, ay), (bx, by))
    } else {
        ((bx, by), (ax, ay))
    };
    if x1.is_zero() || y1.is_zero() || y2 <= y1 {
        return None;
    }
    let est = if y1 < target && target < y2 {
        pade_between(x1, y1, x2, y2, target)?
    } else if target < y1 {
        pade_two_cover_estimate(x1, y1, x2, y2, target)?
    } else {
        pade_above(x1, y1, x2, y2, target)?
    };
    if est > state.short && est < state.upper {
        Some(est)
    } else {
        None
    }
}

/// Exact integer `U256` Padé `[1/1]` hyperbolic + Illinois-safeguarded secant estimate (zero floats).
fn secant_estimate(state: &SecantState, target: U256, gap: U256) -> Option<U256> {
    let short = state.short;
    let out_short = state.out_short;
    let upper = state.upper;
    if state.out_upper == Some(target) {
        // Jump across a quantized output plateau (`f(x) == target`) by one output unit's width
        // estimated from the current bracket slope (or `upper / target` if `short == 0`).
        let one = U256::from(1u64);
        let unit_step = if !short.is_zero() && target > out_short {
            gap.checked_div(target.saturating_sub(out_short))
                .unwrap_or(one)
        } else {
            upper.checked_div(target).unwrap_or(one)
        }
        .max(one);
        return upper.checked_sub(unit_step);
    }
    // Primary superlinear step: local Padé [1/1] hyperbolic inverse through the two most recent
    // evaluations (avoids Regula Falsi endpoint freezing on multi-pool / StableSwap / Balancer).
    if let Some(est) = pade_last_two_estimate(state, target) {
        return Some(est);
    }
    if !short.is_zero()
        && !out_short.is_zero()
        && let Some(ou) = state.out_upper
        && ou > out_short
        && target > out_short
        && target < ou
    {
        if let Some(pade_est) = pade_bracket_estimate(state, target, gap, ou) {
            return Some(pade_est);
        }
        // Fallback linear Illinois secant when dynamic range exceeds 2^62 or products overflow U256.
        let base_lo = target.saturating_sub(out_short);
        let base_hi = ou.saturating_sub(target);
        let base_den = ou.saturating_sub(out_short);
        let (num, den) = if state.upper_streak >= 2 {
            let mult = U256::from(1u64 << state.upper_streak.saturating_sub(1).min(4));
            base_hi
                .checked_mul(mult)
                .and_then(|wh| base_lo.checked_add(wh))
                .map_or((base_lo, base_den), |d| (base_lo, d))
        } else if state.short_streak >= 2 {
            let mult = U256::from(1u64 << state.short_streak.saturating_sub(1).min(4));
            base_lo
                .checked_mul(mult)
                .and_then(|wl| wl.checked_add(base_hi).map(|d| (wl, d)))
                .unwrap_or((base_lo, base_den))
        } else {
            (base_lo, base_den)
        };
        let delta = fast_mul_div_ceil(gap, num, den)?;
        return short.checked_add(delta);
    }
    if let Some(ou) = state.out_upper
        && ou > target
    {
        if let Some((prev_x, prev_ou)) = state.prev_cover
            && prev_x > upper
            && prev_ou > ou
        {
            if let Some(pade_est) = pade_two_cover_estimate(upper, ou, prev_x, prev_ou, target)
                && pade_est > short
            {
                return Some(pade_est);
            }
            if let Some(step) = fast_mul_div_ceil(
                prev_x.saturating_sub(upper),
                ou.saturating_sub(target),
                prev_ou.saturating_sub(ou),
            ) && let Some(est) = upper.checked_sub(step)
                && est > short
            {
                return Some(est);
            }
        }
        return fast_mul_div_ceil(upper, target, ou);
    }
    if !short.is_zero() && !out_short.is_zero() && target > out_short {
        return fast_mul_div_ceil(short, target, out_short);
    }
    None
}

fn classify(replayed: Result<U256, RoutingError>, target: U256) -> Result<Probe, RoutingError> {
    match replayed {
        Ok(out) if out >= target => Ok(Probe::Covers(out)),
        Ok(out) => Ok(Probe::Short(out)),
        Err(err) if err.is_trade_local() => Ok(Probe::Rejected),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "test oracles use plain U256 and u32 operators on bounded values"
)]
mod tests {
    use core::cell::{Cell, RefCell};

    use hpm_pool_state::PoolId;
    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{ProptestConfig, proptest};

    use super::*;

    /// Constant-product output of `amount_in` with a 30 bp fee.
    fn constant_product_out(reserve_in: U256, reserve_out: U256, amount_in: U256) -> U256 {
        let fee_in = amount_in * U256::from(9_970u64);
        fee_in * reserve_out / (reserve_in * U256::from(10_000u64) + fee_in)
    }

    /// The error a capped route reports above its capacity.
    const fn over_capacity() -> RoutingError {
        RoutingError::VaultCapOrPaused { pool_id: PoolId(0) }
    }

    /// `⌈log₂ c⌉` for `c ≥ 1`.
    fn ceil_log2(c: u64) -> u32 {
        (c - 1).bit_width()
    }

    /// A monotone replay of the brute-force grid: nothing below `z`, then
    /// `⌊(x − z + o)·num/den⌋`, and rejected above `cap`.
    #[derive(Clone, Copy, Debug)]
    struct Family {
        z: u64,
        num: u64,
        den: u64,
        o: u64,
        cap: Option<u64>,
    }

    impl Family {
        const fn new(z: u64, num: u64, den: u64, o: u64, cap: Option<u64>) -> Self {
            Self {
                z,
                num,
                den,
                o,
                cap,
            }
        }

        const fn eval_opt(self, x: u64) -> Option<u64> {
            if let Some(cap) = self.cap
                && x > cap
            {
                return None;
            }
            if x < self.z {
                return Some(0);
            }
            Some((x - self.z + self.o) * self.num / self.den)
        }

        fn out(self, x: u64) -> Result<u64, RoutingError> {
            self.eval_opt(x).ok_or_else(over_capacity)
        }

        /// Least input in `1..=c` whose output covers `t`, by enumeration.
        fn least(self, t: u64, c: u64) -> Option<u64> {
            (1..=c).find(|&x| self.eval_opt(x).is_some_and(|v| v >= t))
        }

        /// Largest output of an input in `1..=c` (zero when none replays).
        fn max_out(self, c: u64) -> u64 {
            (1..=c).filter_map(|x| self.eval_opt(x)).max().unwrap_or(0)
        }

        /// Largest feasible input in `1..=c` (zero when none replays).
        fn capacity(self, c: u64) -> u64 {
            (1..=c)
                .rev()
                .find(|&x| self.eval_opt(x).is_some())
                .unwrap_or(0)
        }
    }

    /// Precomputed brute-force oracle table over `1..=max_c` for one [`Family`].
    ///
    /// Evaluates `family.eval_opt(x)` once per `x in 1..=max_c` so sweeping all `(c, t, hint)`
    /// pairs checks against the exact brute-force enumeration without redundant O(N) scans or
    /// error-string allocations.
    struct FamilyOracle {
        family: Family,
        outs: Vec<Option<u64>>,
        prefix_max_out: Vec<u64>,
        prefix_capacity: Vec<u64>,
        first_cover_small: Vec<Option<u64>>,
    }

    impl FamilyOracle {
        fn build(family: Family, max_c: u64, max_small_target: u64) -> Self {
            let cap_len = usize::try_from(max_c).expect("small brute-force domain") + 1;
            let mut outs = Vec::with_capacity(cap_len);
            let mut prefix_max_out = Vec::with_capacity(cap_len);
            let mut prefix_capacity = Vec::with_capacity(cap_len);
            outs.push(None);
            prefix_max_out.push(0);
            prefix_capacity.push(0);
            let mut cur_max = 0u64;
            let mut cur_cap = 0u64;
            for x in 1..=max_c {
                let out = family.eval_opt(x);
                if let Some(v) = out {
                    cur_max = cur_max.max(v);
                    cur_cap = x;
                }
                outs.push(out);
                prefix_max_out.push(cur_max);
                prefix_capacity.push(cur_cap);
            }
            let small_len = usize::try_from(max_small_target).expect("small target bound") + 1;
            let mut first_cover_small = Vec::with_capacity(small_len);
            first_cover_small.push(None);
            for t in 1..=max_small_target {
                let first = (1..=max_c).find(|&x| {
                    usize::try_from(x)
                        .ok()
                        .and_then(|idx| outs.get(idx).copied())
                        .flatten()
                        .is_some_and(|v| v >= t)
                });
                first_cover_small.push(first);
            }
            Self {
                family,
                outs,
                prefix_max_out,
                prefix_capacity,
                first_cover_small,
            }
        }

        fn max_out(&self, c: u64) -> u64 {
            usize::try_from(c)
                .ok()
                .and_then(|idx| self.prefix_max_out.get(idx).copied())
                .unwrap_or_else(|| self.family.max_out(c))
        }

        fn capacity(&self, c: u64) -> u64 {
            usize::try_from(c)
                .ok()
                .and_then(|idx| self.prefix_capacity.get(idx).copied())
                .unwrap_or_else(|| self.family.capacity(c))
        }

        fn least(&self, t: u64, c: u64) -> Option<u64> {
            if let Ok(t_idx) = usize::try_from(t)
                && let Some(&first_opt) = self.first_cover_small.get(t_idx)
            {
                return first_opt.filter(|&x| x <= c);
            }
            (1..=c).find(|&x| {
                usize::try_from(x)
                    .ok()
                    .and_then(|idx| self.outs.get(idx).copied())
                    .flatten()
                    .is_some_and(|v| v >= t)
            })
        }
    }

    /// Runs the search on `family` (the public solve without a hint, the crate search with one)
    /// and checks it against the brute-force reference.
    fn check_family(family: Family, t: u64, c: u64, hint: Option<u64>) -> Result<(), String> {
        check_family_with_reference(
            family,
            t,
            c,
            hint,
            family.least(t, c),
            family.max_out(c),
            family.capacity(c),
        )
    }

    fn check_family_with_reference(
        family: Family,
        t: u64,
        c: u64,
        hint: Option<u64>,
        expected_least: Option<u64>,
        expected_max_out: u64,
        expected_capacity: u64,
    ) -> Result<(), String> {
        let calls = Cell::new(0u32);
        let replay = |x: U256| {
            calls.set(calls.get() + 1);
            let x = u64::try_from(x).map_err(|_| RoutingError::MathOverflow)?;
            family.out(x).map(U256::from)
        };
        let (target, ceiling) = (U256::from(t), U256::from(c));
        let result = hint.map_or_else(
            || solve_exact_in_for_out(target, ceiling, replay).map(CoverOutcome::Covered),
            |hint| search_least_cover(target, ceiling, Some(U256::from(hint)), replay),
        );
        let context = || format!("{family:?} t={t} c={c} hint={hint:?}: {result:?}");
        let bound = ceil_log2(c);
        match (expected_least, &result) {
            (Some(least), Ok(CoverOutcome::Covered(solution))) => {
                let out = family
                    .eval_opt(least)
                    .ok_or_else(|| format!("expected least {least} rejected: {}", context()))?;
                if (solution.amount_in, solution.amount_out) != (U256::from(least), U256::from(out))
                {
                    return Err(format!(
                        "not the least covering input {least}: {}",
                        context()
                    ));
                }
                if solution.iterations > bound || calls.get() != solution.iterations + 1 {
                    return Err(format!(
                        "{} calls over the bound: {}",
                        calls.get(),
                        context()
                    ));
                }
            }
            (
                None,
                Err(RoutingError::CoverUnreachable {
                    amount_out,
                    max_out,
                }),
            ) => {
                if *amount_out != target || *max_out != U256::from(expected_max_out) {
                    return Err(format!("wrong unreachable report: {}", context()));
                }
                if calls.get() > 1 + bound {
                    return Err(format!(
                        "{} calls over the bound: {}",
                        calls.get(),
                        context()
                    ));
                }
            }
            (
                None,
                Ok(CoverOutcome::Unreachable {
                    max_feasible_in,
                    max_out,
                }),
            ) => {
                if *max_feasible_in != U256::from(expected_capacity)
                    || *max_out != U256::from(expected_max_out)
                {
                    return Err(format!("wrong capacity {expected_capacity}: {}", context()));
                }
                if calls.get() > 1 + bound {
                    return Err(format!(
                        "{} calls over the bound: {}",
                        calls.get(),
                        context()
                    ));
                }
            }
            _ => return Err(format!("disagrees with the reference: {}", context())),
        }
        Ok(())
    }

    #[test]
    fn exact_out_bisection_finds_the_least_covering_input_of_a_linear_replay() {
        // out = 3 * in / 2: the least input covering 3_000_000 is 2_000_000.
        let target = U256::from(3_000_000u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000_000_000u64), |x| {
            Ok(x * U256::from(3u64) / U256::from(2u64))
        })
        .expect("covered");
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (U256::from(2_000_000u64), target),
            "the least covering input, exactly"
        );
        assert!(
            solution.iterations <= MAX_BISECTION_ITERATIONS,
            "{solution:?}"
        );
    }

    #[test]
    fn exact_out_bisection_covers_120k_within_one_bp_on_a_pool() {
        // 6-decimal stable pool, 20M deep on each side: cover 120,000 with at most 12 surplus.
        let reserve = U256::from(20_000_000u64) * U256::from(1_000_000u64);
        let target = U256::from(120_000u64) * U256::from(1_000_000u64);
        let ceiling = U256::from(1_000_000u64) * U256::from(1_000_000u64);
        let solution = solve_exact_in_for_out(target, ceiling, |x| {
            Ok(constant_product_out(reserve, reserve, x))
        })
        .expect("covered");
        assert!(solution.amount_out >= target, "covers the target");
        assert!(
            solution.surplus(target) <= U256::from(12_000_000u64),
            "at most 12 units of surplus"
        );
        assert!(
            constant_product_out(reserve, reserve, solution.amount_in - U256::from(1u64)) < target,
            "the least covering input"
        );
        assert!(solution.amount_in <= ceiling, "never above the ceiling");
        assert!(
            solution.iterations <= MAX_BISECTION_ITERATIONS,
            "{solution:?}"
        );
    }

    #[test]
    fn exact_out_bisection_closes_within_128_steps_on_a_128_bit_ceiling() {
        let target = U256::from(10u64).pow(U256::from(30u64));
        let calls = Cell::new(0u32);
        let solution = solve_exact_in_for_out(target, U256::from(u128::MAX), |x| {
            calls.set(calls.get() + 1);
            Ok(x)
        })
        .expect("covered");
        assert!(
            solution.iterations <= MAX_BISECTION_ITERATIONS,
            "{solution:?}"
        );
        assert_eq!(
            calls.get(),
            solution.iterations + 1,
            "one replay per step plus the first probe"
        );
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (target, target),
            "the identity closes on the target itself"
        );
    }

    #[test]
    fn exact_out_retains_cap_bits_probe_bound_above_256() {
        // Regression test (A-08): for ceiling = 512, target = 1, f(x) = floor(x / 512),
        // ceil_log2(512) = 9, so search must finish in <= 9 probes after the initial probe.
        let ceiling = U256::from(512u64);
        let target = U256::from(1u64);
        let calls = Cell::new(0u32);
        let solution = solve_exact_in_for_out(target, ceiling, |x| {
            calls.set(calls.get() + 1);
            Ok(x / ceiling)
        })
        .expect("512 covers target 1");
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (ceiling, target),
            "least covering input for floor(x / 512) >= 1 is 512"
        );
        assert!(
            solution.iterations <= 9,
            "ceiling=512 must take <= cap_bits (9) probes after initial probe, took {}",
            solution.iterations
        );
        assert_eq!(
            calls.get(),
            solution.iterations + 1,
            "total probes must equal iterations + 1"
        );

        // Also check step functions at larger ceilings > 256 (powers of two and non-powers of two).
        for cap_u64 in [257u64, 512, 1_000, 1_024, 65_536, 1_000_000] {
            let cap = U256::from(cap_u64);
            let bound = ceil_log2(cap_u64);
            let sol = solve_exact_in_for_out(U256::from(1u64), cap, |x| Ok(x / cap))
                .expect("step function covers at cap");
            assert_eq!(sol.amount_in, cap, "exact least cover for cap={cap_u64}");
            assert!(
                sol.iterations <= bound,
                "cap={cap_u64} took {} iterations > ceil_log2={bound}",
                sol.iterations
            );
        }
    }

    #[test]
    fn exact_out_bisection_clamps_the_ceiling_to_the_planning_range() {
        // A ceiling of 2^252 is clamped to u128::MAX: a target above the planning range is
        // unreachable after one probe, and one inside it closes exactly.
        let calls = Cell::new(0u32);
        let counted = |x: U256| {
            calls.set(calls.get() + 1);
            Ok(x)
        };
        let target = U256::from(10u64).pow(U256::from(40u64));
        let err = solve_exact_in_for_out(target, U256::MAX >> 4, counted)
            .expect_err("10^40 is beyond the 128-bit planning range");
        assert!(
            matches!(err, RoutingError::CoverUnreachable { max_out, .. } if max_out == U256::from(u128::MAX)),
            "{err}"
        );
        assert!(
            calls.get() <= MAX_BISECTION_ITERATIONS + 1,
            "{} calls",
            calls.get()
        );

        let target = U256::from(10u64).pow(U256::from(30u64));
        let solution =
            solve_exact_in_for_out(target, U256::MAX >> 4, Ok).expect("inside the planning range");
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (target, target),
            "exact"
        );
        assert!(
            solution.iterations <= MAX_BISECTION_ITERATIONS,
            "{solution:?}"
        );
    }

    #[test]
    fn exact_out_bisection_returns_the_least_input_when_one_unit_exceeds_the_tolerance() {
        // Each input unit buys 1_000 output: the bracket closes on the least covering input.
        let target = U256::from(5_500u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000u64), |x| {
            Ok(x * U256::from(1_000u64))
        })
        .expect("covered");
        assert_eq!(solution.amount_in, U256::from(6u64), "{solution:?}");
        assert_eq!(solution.amount_out, U256::from(6_000u64), "{solution:?}");
    }

    #[test]
    fn exact_out_bisection_treats_zero_output_as_short() {
        // Inputs below 100 produce no output: a value, not a rejection.
        let target = U256::from(150u64);
        let solution = solve_exact_in_for_out(target, U256::from(1_000u64), |x| {
            Ok(if x < U256::from(100u64) {
                U256::ZERO
            } else {
                x
            })
        })
        .expect("covered");
        assert_eq!(solution.amount_in, target, "{solution:?}");
    }

    #[test]
    fn exact_out_p1_1_plateau_closes_on_the_least_covering_input() {
        // GPT review P1-1: one share for every deposit in 200..=399. The ceiling covers with
        // no surplus, yet 200 is the least covering input.
        let shares = |x: U256| Ok(x / U256::from(200u64));
        let solution =
            solve_exact_in_for_out(U256::from(1u64), U256::from(399u64), shares).expect("covered");
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (U256::from(200u64), U256::from(1u64)),
            "{solution:?}"
        );
    }

    #[test]
    fn exact_out_p1_2_capped_plateau_covers_below_every_ceiling() {
        // GPT review P1-2: the first share comes at 200 and deposits above 200 are rejected.
        // Undersized and over-capacity probes are told apart, so every ceiling finds 200.
        let capped = |x: U256| {
            if x > U256::from(200u64) {
                Err(over_capacity())
            } else {
                Ok(x / U256::from(200u64))
            }
        };
        for ceiling in [
            U256::from(200u64),
            U256::from(399u64),
            U256::from(u128::MAX),
        ] {
            let calls = Cell::new(0u32);
            let solution = solve_exact_in_for_out(U256::from(1u64), ceiling, |x| {
                calls.set(calls.get() + 1);
                capped(x)
            })
            .expect("200 covers");
            assert_eq!(
                (solution.amount_in, solution.amount_out),
                (U256::from(200u64), U256::from(1u64)),
                "ceiling {ceiling}: {solution:?}"
            );
            assert!(
                calls.get() <= MAX_BISECTION_ITERATIONS + 1,
                "{} calls",
                calls.get()
            );
        }
    }

    #[test]
    fn exact_out_codex_5p_vault_covers_between_its_share_price_and_its_cap() {
        // Codex thread 5p: total_assets 600, total_supply 1, max_deposit 700, ceiling 1000.
        // One share costs 600; deposits above 700 are rejected.
        let vault = Family::new(0, 1, 600, 0, Some(700));
        let solution = solve_exact_in_for_out(U256::from(1u64), U256::from(1_000u64), |x| {
            let x = u64::try_from(x).map_err(|_| RoutingError::MathOverflow)?;
            vault.out(x).map(U256::from)
        })
        .expect("600..=700 covers");
        assert_eq!(
            (solution.amount_in, solution.amount_out),
            (U256::from(600u64), U256::from(1u64)),
            "{solution:?}"
        );
    }

    #[test]
    fn exact_out_bisection_searches_below_a_ceiling_the_route_cannot_absorb() {
        // 1:1 output up to 1_000; above that the route rejects the input (a tick window or a
        // vault cap), so the ceiling itself is no covering bound.
        let cap = U256::from(1_000u64);
        let capped = |x: U256| if x > cap { Err(over_capacity()) } else { Ok(x) };
        for ceiling in [1_001u64, 1_000_000, u64::MAX] {
            let target = U256::from(600u64);
            let solution =
                solve_exact_in_for_out(target, U256::from(ceiling), capped).expect("covered");
            assert_eq!(solution.amount_in, target, "ceiling {ceiling}");
            assert_eq!(solution.amount_out, target, "ceiling {ceiling}");
        }
        let solution = solve_exact_in_for_out(U256::from(990u64), U256::from(1_000_000u64), capped)
            .expect("covered just below the cap");
        assert_eq!(solution.amount_in, U256::from(990u64), "{solution:?}");
        // A target above what the route absorbs reports the largest output it found.
        let err = solve_exact_in_for_out(U256::from(5_000u64), U256::from(1_000_000u64), capped)
            .expect_err("more than the route absorbs");
        assert!(
            matches!(err, RoutingError::CoverUnreachable { max_out, .. } if max_out == cap),
            "{err}"
        );
        // A route that rejects every input reports nothing bought.
        let err = solve_exact_in_for_out(U256::from(5u64), U256::from(1_000u64), |_| {
            Err(RoutingError::Infeasible("no output".to_owned()))
        })
        .expect_err("nothing replays");
        assert!(
            matches!(err, RoutingError::CoverUnreachable { max_out, .. } if max_out.is_zero()),
            "{err}"
        );
    }

    #[test]
    fn exact_out_bisection_propagates_request_faults_and_rejects_bad_inputs() {
        let fatal = solve_exact_in_for_out(U256::from(10u64), U256::from(1_000u64), |x| {
            if x < U256::from(1_000u64) {
                Err(RoutingError::InvalidSnapshot("corrupt"))
            } else {
                Ok(x)
            }
        })
        .expect_err("a snapshot fault is not a short probe");
        assert!(matches!(fatal, RoutingError::InvalidSnapshot(_)), "{fatal}");

        let unreachable = solve_exact_in_for_out(U256::from(2_000u64), U256::from(1_000u64), Ok)
            .expect_err("the ceiling buys too little");
        assert!(
            matches!(unreachable, RoutingError::CoverUnreachable { .. }),
            "{unreachable}"
        );
        assert!(unreachable.is_trade_local(), "{unreachable}");

        for (target, ceiling) in [(0u64, 1u64), (1, 0)] {
            let err = solve_exact_in_for_out(U256::from(target), U256::from(ceiling), Ok)
                .expect_err("zero target or ceiling");
            assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
        }
    }

    /// The reviewer shapes, identity, `3x/2` from 7 and `1000x` capped at 50.
    const NAMED_FAMILIES: [Family; 6] = [
        Family::new(0, 1, 200, 0, None),
        Family::new(0, 1, 200, 0, Some(200)),
        Family::new(0, 1, 600, 0, Some(700)),
        Family::new(0, 1, 1, 0, None),
        Family::new(7, 3, 2, 0, None),
        Family::new(0, 1_000, 1, 0, Some(50)),
    ];

    /// Brute-force domain of the differential tests.
    const N: u64 = 256;

    #[test]
    fn exact_out_search_matches_brute_force_on_the_named_families() {
        let oracles: Vec<FamilyOracle> = NAMED_FAMILIES
            .iter()
            .copied()
            .map(|family| FamilyOracle::build(family, N, 64))
            .collect();
        let workers = std::thread::available_parallelism()
            .map_or(1, core::num::NonZeroUsize::get)
            .min(16);
        let jobs: Vec<(usize, u64, u64)> = {
            let slices_per_family = (workers.div_ceil(NAMED_FAMILIES.len())).max(1);
            let step = N
                .div_ceil(u64::try_from(slices_per_family).unwrap_or(1))
                .max(1);
            let mut out = Vec::with_capacity(NAMED_FAMILIES.len() * slices_per_family);
            for f_idx in 0..NAMED_FAMILIES.len() {
                let mut start = 1u64;
                while start <= N {
                    let end = start.saturating_add(step - 1).min(N);
                    out.push((f_idx, start, end));
                    start = end.saturating_add(1);
                }
            }
            out
        };
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        let oracles_ref = oracles.as_slice();
        let jobs_ref = jobs.as_slice();
        let worker_count = workers.min(jobs.len().max(1));

        let per_worker: Vec<Vec<(usize, Vec<String>)>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let job_idx = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(f_idx, c_start, c_end)) = jobs_ref.get(job_idx) else {
                            break;
                        };
                        let oracle = oracles_ref.get(f_idx).expect("valid named family oracle");
                        let family = oracle.family;
                        let mut job_failures = Vec::new();
                        for c in c_start..=c_end {
                            let most = oracle.max_out(c);
                            let capacity = oracle.capacity(c);
                            let targets = (1..=64u64).chain([
                                most.saturating_sub(1).max(1),
                                most.max(1),
                                most + 1,
                            ]);
                            for t in targets {
                                let expected_least = oracle.least(t, c);
                                for hint in [None, Some(c / 3)] {
                                    if let Err(failure) = check_family_with_reference(
                                        family,
                                        t,
                                        c,
                                        hint,
                                        expected_least,
                                        most,
                                        capacity,
                                    ) {
                                        job_failures.push(failure);
                                    }
                                }
                            }
                        }
                        if !job_failures.is_empty() {
                            local.push((job_idx, job_failures));
                        }
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("exact_out family worker panicked"))
                .collect()
        });

        let mut ordered_failures: Vec<(usize, Vec<String>)> =
            per_worker.into_iter().flatten().collect();
        ordered_failures.sort_by_key(|(job_idx, _)| *job_idx);
        let failures: Vec<String> = ordered_failures
            .into_iter()
            .flat_map(|(_, chunk)| chunk)
            .collect();
        assert!(
            failures.is_empty(),
            "{} disagreements, first: {:?}",
            failures.len(),
            failures.first()
        );
    }

    #[test]
    fn family_oracle_matches_direct_brute_force_enumeration() {
        for family in NAMED_FAMILIES {
            let oracle = FamilyOracle::build(family, N, 64);
            for c in [1u64, 2, 17, 50, 51, 128, 200, 201, N] {
                assert_eq!(oracle.max_out(c), family.max_out(c), "{family:?} c={c}");
                assert_eq!(oracle.capacity(c), family.capacity(c), "{family:?} c={c}");
                let most = family.max_out(c);
                for t in [
                    1u64,
                    2,
                    17,
                    64,
                    most.saturating_sub(1).max(1),
                    most.max(1),
                    most + 1,
                ] {
                    assert_eq!(
                        oracle.least(t, c),
                        family.least(t, c),
                        "{family:?} c={c} t={t}"
                    );
                }
            }
        }
    }

    #[test]
    fn exact_out_u128_max_and_power_of_two_ceilings_match_least_cover_parity() {
        // Test power-of-two / 2^k - 1 / 2^k - 2 ceilings where `hi_safe <= lo_safe + 1`
        // holds across every tight bisection step, plus normal caps and `u128::MAX`.
        let reserve_in = U256::from(20_000_000u64) * U256::from(1_000_000u64);
        let reserve_out = U256::from(20_000_000u64) * U256::from(1_000_000u64);
        let cp = |x: U256| constant_product_out(reserve_in, reserve_out, x);

        let caps = [
            U256::from(1u64),
            U256::from(2u64),
            U256::from(3u64),
            U256::from(4u64),
            U256::from(7u64),
            U256::from(8u64),
            U256::from(255u64),
            U256::from(256u64),
            U256::from(1_000_000u64) * U256::from(1_000_000u64),
            (U256::from(1u64) << 64) - U256::from(2u64),
            U256::from(u64::MAX),
            U256::from(1u64) << 64,
            U256::from(u128::MAX) - U256::from(1u64),
            U256::from(u128::MAX),
        ];

        // 1. Constant-product pool across normal caps and `u128::MAX`: verify exact least cover.
        let target_cp = U256::from(120_000u64) * U256::from(1_000_000u64);
        let norm_cap = U256::from(1_000_000u64) * U256::from(1_000_000u64);
        let norm_sol =
            solve_exact_in_for_out(target_cp, norm_cap, |x| Ok(cp(x))).expect("normal cap covers");
        let max_sol = solve_exact_in_for_out(target_cp, U256::from(u128::MAX), |x| Ok(cp(x)))
            .expect("u128::MAX ceiling covers");
        assert_eq!(
            (norm_sol.amount_in, norm_sol.amount_out),
            (max_sol.amount_in, max_sol.amount_out),
            "u128::MAX and normal cap must find the identical least covering input"
        );
        assert!(max_sol.amount_out >= target_cp, "covers target");
        assert!(
            cp(max_sol.amount_in - U256::from(1u64)) < target_cp,
            "strictly least covering input"
        );
        assert!(
            max_sol.iterations <= MAX_BISECTION_ITERATIONS,
            "respects 128-iteration ceiling"
        );

        // 2. Identity & unreachable targets across all tight-bracket caps (`hi_safe <= lo_safe + 1`).
        for cap in caps {
            let cap_bits = u32::try_from(cap.saturating_sub(U256::from(1u64)).bit_len())
                .unwrap_or(MAX_BISECTION_ITERATIONS);
            let test_targets = [
                U256::from(1u64),
                cap.wrapping_shr(1).max(U256::from(1u64)),
                cap,
            ];
            for target in test_targets {
                let sol = solve_exact_in_for_out(target, cap, Ok).expect("identity covers");
                assert_eq!(
                    (sol.amount_in, sol.amount_out),
                    (target, target),
                    "exact least cover for cap={cap}, target={target}"
                );
                assert!(
                    sol.iterations <= cap_bits,
                    "iterations {} > cap_bits {cap_bits} for cap={cap}",
                    sol.iterations
                );
            }

            let too_high = cap.saturating_add(U256::from(1u64));
            let err = solve_exact_in_for_out(too_high, cap, Ok).expect_err("above cap");
            assert!(
                matches!(err, RoutingError::CoverUnreachable { amount_out, max_out }
                    if amount_out == too_high && max_out == cap),
                "unexpected error for cap={cap}: {err}"
            );
        }
    }

    #[test]
    fn exact_out_tight_bracket_next_probe_skips_secant_jitter() {
        // Direct tight-bracket check on `SecantState::next_probe` where `hi_safe == lo_safe + 1`:
        // must select exact midpoint directly without invoking 512-bit secant divisions.
        let mut tight_state = SecantState {
            short: U256::ZERO,
            out_short: U256::ZERO,
            upper: U256::from(u128::MAX),
            out_upper: Some(U256::from(u128::MAX)),
            prev_cover: None,
            last_eval: None,
            prev_eval: None,
            prev_gap: U256::from(u128::MAX),
            last_step: ProbeStep::Midpoint,
            stall_count: 0,
            secant_streak: 0,
            upper_streak: 1,
            short_streak: 0,
        };
        let gap = tight_state.upper.saturating_sub(tight_state.short);
        let expected_mid = tight_state.short.saturating_add(gap.wrapping_shr(1));
        let probe = tight_state.next_probe(U256::from(10u64).pow(U256::from(30u64)), gap, 128);
        assert_eq!(
            probe, expected_mid,
            "tight bracket (hi_safe == lo_safe + 1) must select exact midpoint"
        );
        assert!(
            tight_state.last_step == ProbeStep::Midpoint,
            "tight bracket must classify step as Midpoint, not Secant"
        );

        // Tight 3-point bracket (`gap == 3`, `rem > gap_bits`, so `lo_safe = 11, hi_safe = 12 == lo_safe + 1`).
        let mut small_tight = SecantState {
            short: U256::from(10u64),
            out_short: U256::from(10u64),
            upper: U256::from(13u64),
            out_upper: Some(U256::from(13u64)),
            prev_cover: None,
            last_eval: None,
            prev_eval: None,
            prev_gap: U256::from(6u64),
            last_step: ProbeStep::Midpoint,
            stall_count: 0,
            secant_streak: 0,
            upper_streak: 1,
            short_streak: 0,
        };
        let small_probe = small_tight.next_probe(U256::from(12u64), U256::from(3u64), 10);
        assert_eq!(
            small_probe,
            U256::from(11u64),
            "gap=3 tight bracket must select midpoint 11"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_exact_out_search_matches_brute_force_on_the_grid(
            z in proptest::sample::select(vec![0u64, 1, 7, 200]),
            ratio in proptest::sample::select(vec![(1u64, 1u64), (3, 2), (1_000, 1), (1, 200), (1, 600), (7, 13)]),
            offset_top in proptest::bool::ANY,
            cap in proptest::sample::select(vec![None, Some(1u64), Some(50), Some(199), Some(200), Some(255)]),
            c in 1u64..=N,
            t in 1u64..=1_024,
            hint in proptest::option::of(0u64..=2 * N),
        ) {
            let (num, den) = ratio;
            let family = Family::new(z, num, den, if offset_top { den - 1 } else { 0 }, cap);
            let checked = check_family(family, t, c, hint);
            assert!(checked.is_ok(), "{checked:?}");
        }

        #[test]
        fn prop_exact_out_bisection_closes_on_the_least_covering_constant_product_input(
            reserve_in in 1_000_000u128..u128::from(u64::MAX),
            reserve_out in 1_000_000u128..u128::from(u64::MAX),
            target_permyriad in 1u64..5_000u64,
            ceiling_scale in 1u64..64u64,
        ) {
            let (r_in, r_out) = (U256::from(reserve_in), U256::from(reserve_out));
            // Targets up to half the output reserve; a ceiling up to 64 times the input reserve.
            let target = r_out * U256::from(target_permyriad) / U256::from(10_000u64);
            let ceiling = r_in * U256::from(ceiling_scale);
            let cp = |x| constant_product_out(r_in, r_out, x);
            match solve_exact_in_for_out(target, ceiling, |x| Ok(cp(x))) {
                Ok(solution) => {
                    assert!(solution.iterations <= MAX_BISECTION_ITERATIONS, "{solution:?}");
                    assert!(solution.amount_in <= ceiling, "{solution:?}");
                    assert_eq!(solution.amount_out, cp(solution.amount_in), "{solution:?}");
                    assert!(solution.amount_out >= target, "{solution:?}");
                    assert!(
                        cp(solution.amount_in - U256::from(1u64)) < target,
                        "the least covering input: {solution:?}"
                    );
                }
                Err(err) => {
                    assert!(matches!(err, RoutingError::CoverUnreachable { .. }), "{err}");
                    assert!(cp(ceiling) < target, "{err}");
                }
            }
        }

        #[test]
        fn prop_exact_out_search_is_safe_and_deterministic_on_non_monotone_replays(
            table in prop_vec(proptest::option::weighted(0.8, 0u64..64), 64),
            t in 1u64..64,
            c in 1u64..=64,
        ) {
            // An arbitrary table: values in any order, rejections anywhere.
            let run = || {
                let probed = RefCell::new(Vec::new());
                let result = solve_exact_in_for_out(U256::from(t), U256::from(c), |x| {
                    let x = u64::try_from(x).map_err(|_| RoutingError::MathOverflow)?;
                    probed.borrow_mut().push(x);
                    let cell = usize::try_from(x - 1).ok().and_then(|i| table.get(i).copied());
                    cell.flatten().map(U256::from).ok_or_else(over_capacity)
                });
                (result, probed.into_inner())
            };
            let (first, probes) = run();
            let (second, probes_again) = run();
            assert_eq!(format!("{first:?}"), format!("{second:?}"), "deterministic result");
            assert_eq!(probes, probes_again, "deterministic probe sequence");
            assert!(
                probes.len() <= usize::try_from(1 + ceil_log2(c)).unwrap_or(usize::MAX),
                "{} probes",
                probes.len()
            );
            let value = |x: u64| usize::try_from(x - 1).ok().and_then(|i| table.get(i).copied()).flatten();
            match first {
                Ok(solution) => {
                    let x = u64::try_from(solution.amount_in).expect("small");
                    assert!(x <= c && probes.contains(&x), "a probed input under the ceiling");
                    assert!(value(x).is_some_and(|v| v >= t), "it covers the target");
                }
                Err(err) => {
                    assert!(matches!(err, RoutingError::CoverUnreachable { .. }), "{err}");
                    assert!(
                        probes.iter().all(|&x| value(x).is_none_or(|v| v < t)),
                        "no probed input covered"
                    );
                }
            }
        }
    }
}

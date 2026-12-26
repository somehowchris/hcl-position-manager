//! Kernel D: exact policy math for desired-state planning
//! (`openspec/changes/declarative-desired-state/design.md` §5.6).
//!
//! Pure, allocation-free `u128` predicates and splits that the planner's diff and policy
//! evaluation build on:
//!
//! - [`split_exact_u128`] turns positive weights into exact amounts (floors, remainder to the last
//!   entry), and [`check_exact_allocation`] validates explicit amounts before they are bound.
//! - [`deviation_exceeds`] and [`share_within_tolerance`] decide tolerance bands as exact 256-bit
//!   cross products, so no fractional basis point is lost to truncation.
//! - [`verify_round_conservation`] checks that a bucket round moves or carries every unit it
//!   received, and [`evaluate_time_gate`] opens a cooldown gate at `last + cooldown`.
//! - [`fee_drag_within_bps`] and [`compound_threshold_met`] decide whether acting on a value is
//!   worth its cost, again without division or square roots; [`min_economic_amount`] is the exact
//!   ceiling-division dual of the fee-drag check.
//!
//! Every function is a free function over `u64`/`u128` with a canonical loop shape, mirrored with
//! Pearlite contracts in `verification/creusot/src/kernel_d_policy_math.rs` and proven in
//! `verification/smt/kernel_d_policy_math.smt2`.

use crate::allocation_and_rewrites::{pro_rata_allocate_u128, verify_claim_attribution};
use crate::fixed_point::{
    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,
};

/// Outcome of validating explicit allocation amounts against their total before binding.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed exact-allocation validation outcome ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExactAllocationCheck {
    /// `0 < len <= max_entries`, every amount is non-zero and the amounts sum to the total.
    Exact,
    /// No amount was given.
    Empty,
    /// More amounts than `max_entries`.
    TooManyEntries,
    /// At least one amount is zero.
    ZeroEntry,
    /// The amounts sum to a `u128` other than the total.
    SumMismatch,
    /// The sum of the amounts exceeds `u128::MAX`, so it cannot equal any total.
    Overflow,
}

/// Whether a cooldown-gated action may proceed at the observed time.
#[expect(clippy::exhaustive_enums, reason = "closed time-gate outcome ontology")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeGate {
    /// `now >= last + cooldown`: the action may proceed.
    Open,
    /// `now < last + cooldown`: the action is deferred.
    Deferred {
        /// The first time at which the gate opens (`last + cooldown`, after `now`).
        earliest_secs: u64,
    },
}

/// Compares exact 256-bit unsigned values: `(a_hi, a_lo) <= (b_hi, b_lo)`.
///
/// Mirror image of the private `risk_guards::ge_u256_pair`:
/// `le_u256_pair(a, b) == ge_u256_pair(b, a)`.
#[inline]
const fn le_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && a.1 <= b.1)
}

/// Exact sum `a + b` as a 256-bit `(hi, lo)` pair with `hi ∈ {0, 1}`.
#[inline]
const fn add_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let (lo, carried) = a.overflowing_add(b);
    let hi: u128 = if carried { 1 } else { 0 };
    (hi, lo)
}

/// Returns `true` iff some entry of `values` is zero.
fn contains_zero_u128(values: &[u128]) -> bool {
    for &value in values {
        if value == 0 {
            return true;
        }
    }
    false
}

/// Splits `total` exactly across positive `weights`, writing one amount per weight into `out`.
///
/// Every entry but the last receives its floor share `⌊total · wᵢ / W⌋` (`W = Σ weights`); the
/// last entry receives its floor share plus the remainder `total − Σ floors`, which is smaller than
/// `weights.len()`. Hence `Σ out == total` and no unit is lost or created. The order of `weights`
/// is the rounding order, so callers pass entries in their canonical (declaration) order.
///
/// Only entries `0..n − 1` can show a zero floor share: the remainder can lift a last entry whose
/// floor share is zero (`[9_999, 1]` of `2` gives `[1, 1]`). A caller that rejects zero floor shares
/// checks the last entry's floor `⌊total · w_last / W⌋ > 0` itself.
///
/// Rounding bound: every entry but the last is less than one unit below its exact share
/// `total · wᵢ / W`, and the last is at most `n − 1` units above it. So for basis-point shares that
/// sum to `10_000`, every entry satisfies `share_within_tolerance(out[i], total, wᵢ, tolerance_bps)`
/// (see [`share_within_tolerance`]) whenever `total · tolerance_bps >= (n − 1) · 10_000`; a
/// narrower band may reject the split's own rounding.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidInput`] if `weights` is empty, holds a zero weight, or differs
/// in length from `out`, and [`KernelMathError::Overflow`] if `Σ weights` exceeds `u128::MAX`. The
/// contents of `out` are unspecified on error.
pub fn split_exact_u128(
    total: u128,
    weights: &[u128],
    out: &mut [u128],
) -> Result<(), KernelMathError> {
    if contains_zero_u128(weights) {
        return Err(KernelMathError::InvalidInput);
    }
    let residual = pro_rata_allocate_u128(total, weights, out)?;
    let Some(last_index) = out.len().checked_sub(1) else {
        return Err(KernelMathError::InvalidInput);
    };
    let Some(last) = out.get_mut(last_index) else {
        return Err(KernelMathError::InvalidInput);
    };
    *last = last
        .checked_add(residual)
        .ok_or(KernelMathError::Overflow)?;
    Ok(())
}

/// Validates explicit allocation `amounts` against `total` before they are bound into a call.
///
/// The checks run in this order and the first failure is reported: at least one entry
/// ([`ExactAllocationCheck::Empty`]), at most `max_entries` entries
/// ([`ExactAllocationCheck::TooManyEntries`]), no zero entry
/// ([`ExactAllocationCheck::ZeroEntry`]), and `Σ amounts == total` exactly
/// ([`ExactAllocationCheck::Overflow`], [`ExactAllocationCheck::SumMismatch`]).
///
/// `max_entries` is the cap the caller read from its source of truth at plan time; this kernel
/// holds no such constant.
#[must_use]
pub fn check_exact_allocation(
    total: u128,
    amounts: &[u128],
    max_entries: usize,
) -> ExactAllocationCheck {
    if amounts.is_empty() {
        return ExactAllocationCheck::Empty;
    }
    if amounts.len() > max_entries {
        return ExactAllocationCheck::TooManyEntries;
    }
    if contains_zero_u128(amounts) {
        return ExactAllocationCheck::ZeroEntry;
    }
    match verify_claim_attribution(total, amounts) {
        Ok(0) => ExactAllocationCheck::Exact,
        Err(KernelMathError::Overflow) => ExactAllocationCheck::Overflow,
        Ok(_)
        | Err(
            KernelMathError::Underflow
            | KernelMathError::DivisionByZero
            | KernelMathError::InvalidBps
            | KernelMathError::InvalidInput,
        ) => ExactAllocationCheck::SumMismatch,
    }
}

/// Whether `observed` lies outside the tolerance band around `target` by enough to act on:
/// `|observed − target| · 10⁴ > target · tolerance_bps` and `|observed − target| >= min_change`.
///
/// The comparison is an exact 256-bit cross product, so a deviation of a fraction of a basis point
/// above the tolerance is never truncated away. A zero `target` turns every non-zero `observed`
/// into a deviation (subject to `min_change`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `tolerance_bps > 10_000`.
pub fn deviation_exceeds(
    observed: u128,
    target: u128,
    tolerance_bps: u32,
    min_change: u128,
) -> Result<bool, KernelMathError> {
    if tolerance_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let change = observed.abs_diff(target);
    if change < min_change {
        return Ok(false);
    }
    let scaled_change = mul_u128_wide(change, u128::from(BPS_DENOMINATOR));
    let allowed = mul_u128_wide(target, u128::from(tolerance_bps));
    Ok(!le_u256_pair(scaled_change, allowed))
}

/// Whether `amount` is `share_bps` of `total` within `tolerance_bps`, both in basis points of
/// `total`: `|amount · 10⁴ − total · share_bps| <= total · tolerance_bps`.
///
/// Evaluated as the closed band `total · (share − tol)⁺ <= amount · 10⁴ <= total · (share + tol)`
/// over exact 256-bit products, which is the same inequality without a signed difference.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `share_bps` or `tolerance_bps` exceeds `10_000`.
pub fn share_within_tolerance(
    amount: u128,
    total: u128,
    share_bps: u32,
    tolerance_bps: u32,
) -> Result<bool, KernelMathError> {
    if share_bps > BPS_DENOMINATOR || tolerance_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let scaled_amount = mul_u128_wide(amount, u128::from(BPS_DENOMINATOR));
    let lower = mul_u128_wide(total, u128::from(share_bps.saturating_sub(tolerance_bps)));
    let upper = mul_u128_wide(total, u128::from(share_bps.saturating_add(tolerance_bps)));
    Ok(le_u256_pair(lower, scaled_amount) && le_u256_pair(scaled_amount, upper))
}

/// Checks one bucket round: every unit `received` was either moved (one entry per leg or
/// action) or carried to the next round, exactly: `received == Σ moved + carried` (`INV-POL-02`).
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if `Σ moved` exceeds `u128::MAX`,
/// [`KernelMathError::Underflow`] if `Σ moved > received`, and [`KernelMathError::InvalidInput`]
/// if `received − Σ moved != carried`.
pub fn verify_round_conservation(
    received: u128,
    moved: &[u128],
    carried: u128,
) -> Result<(), KernelMathError> {
    let residual = verify_claim_attribution(received, moved)?;
    if residual == carried {
        Ok(())
    } else {
        Err(KernelMathError::InvalidInput)
    }
}

/// Evaluates a cooldown gate: [`TimeGate::Open`] iff `now_secs >= last_secs + cooldown_secs`,
/// otherwise [`TimeGate::Deferred`] with the earliest opening time `last_secs + cooldown_secs`.
///
/// `now_secs` is the pinned block's timestamp (the plan's only clock). The gate is monotone in
/// `now_secs`, so a gate that is open at the pinned block stays open at inclusion.
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if `last_secs + cooldown_secs` exceeds `u64::MAX`.
pub fn evaluate_time_gate(
    now_secs: u64,
    last_secs: u64,
    cooldown_secs: u64,
) -> Result<TimeGate, KernelMathError> {
    let earliest_secs = last_secs
        .checked_add(cooldown_secs)
        .ok_or(KernelMathError::Overflow)?;
    if now_secs >= earliest_secs {
        Ok(TimeGate::Open)
    } else {
        Ok(TimeGate::Deferred { earliest_secs })
    }
}

/// Whether paying `cost_base` to act on `value_base` keeps the fee drag within `max_bps`:
/// `cost · 10⁴ <= value · max_bps`, over exact 256-bit products (no division; `INV-POL-01`).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_bps > 10_000`.
pub fn fee_drag_within_bps(
    value_base: u128,
    cost_base: u128,
    max_bps: u32,
) -> Result<bool, KernelMathError> {
    if max_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    let scaled_cost = mul_u128_wide(cost_base, u128::from(BPS_DENOMINATOR));
    let allowed = mul_u128_wide(value_base, u128::from(max_bps));
    Ok(le_u256_pair(scaled_cost, allowed))
}

/// The smallest value whose fee drag at cost `cost_base` stays within `max_bps`:
/// `⌈cost · 10⁴ / max_bps⌉`, and `0` at zero cost, where every value is economic.
///
/// For every valid `max_bps`, `0` included, `fee_drag_within_bps(value, cost, max_bps)` holds
/// exactly when `value >= min_economic_amount(cost, max_bps)`, and never when the minimum is
/// [`KernelMathError::Overflow`]; a value below the minimum is dust and is carried.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_bps > 10_000`, and
/// [`KernelMathError::Overflow`] if no `u128` value is economic: the minimum exceeds `u128::MAX`,
/// or `max_bps == 0` (no fee drag is allowed) with a positive cost.
pub fn min_economic_amount(cost_base: u128, max_bps: u32) -> Result<u128, KernelMathError> {
    if max_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if cost_base == 0 {
        return Ok(0);
    }
    if max_bps == 0 {
        return Err(KernelMathError::Overflow);
    }
    checked_mul_div_u128(
        cost_base,
        u128::from(BPS_DENOMINATOR),
        u128::from(max_bps),
        Rounding::Up,
    )
}

/// Second-order optimal compounding threshold: `accrued² >= cost · (2 · principal + cost)`.
///
/// True when the reward `accrued_base` has reached `√(2 · cost · principal + cost²)`, the point
/// at which paying `cost_base` to compound it into `principal_base` pays off. This is exactly the
/// inequality, so at zero cost it holds for every reward, zero included; a caller that needs a
/// reward to exist checks `accrued_base > 0` itself.
///
/// Evaluated without division or square roots over exact 256-bit limb pairs. The right side needs
/// up to 258 bits; when it exceeds 256 bits the result is `false`, which is exact because
/// `accrued² < 2²⁵⁶`.
#[must_use]
pub const fn compound_threshold_met(
    accrued_base: u128,
    cost_base: u128,
    principal_base: u128,
) -> bool {
    // factor = 2 · principal + cost = factor_hi · 2¹²⁸ + factor_lo, with factor_hi <= 2.
    let (doubled_hi, doubled_lo) = add_u128_wide(principal_base, principal_base);
    let (carry_hi, factor_lo) = add_u128_wide(doubled_lo, cost_base);
    let factor_hi = doubled_hi.wrapping_add(carry_hi);
    // cost · factor = cost · factor_lo + (cost · factor_hi) · 2¹²⁸; either overflow puts the
    // threshold at or above 2²⁵⁶, beyond any square of a u128.
    let (product_hi, product_lo) = mul_u128_wide(cost_base, factor_lo);
    let Some(spill) = cost_base.checked_mul(factor_hi) else {
        return false;
    };
    let Some(threshold_hi) = product_hi.checked_add(spill) else {
        return false;
    };
    le_u256_pair(
        (threshold_hi, product_lo),
        mul_u128_wide(accrued_base, accrued_base),
    )
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroUsize;
    use std::thread;
    use std::vec;
    use std::vec::Vec;

    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };
    use proptest::test_runner::{RngAlgorithm, TestCaseError, TestRng, TestRunner};

    use self::reference::U512;
    use super::{
        ExactAllocationCheck, KernelMathError, TimeGate, check_exact_allocation,
        compound_threshold_met, deviation_exceeds, evaluate_time_gate, fee_drag_within_bps,
        min_economic_amount, share_within_tolerance, split_exact_u128, verify_round_conservation,
    };

    /// Example 04's share vectors (basis points of the stake) and the cap of 20 entries.
    const SHARE_VECTORS: [&[u128]; 3] = [&[2084, 2084, 2084, 2083, 1665], &[2000; 5], &[10_000]];
    const MAX_ENTRIES: usize = 20;

    fn split(total: u128, weights: &[u128]) -> Result<Vec<u128>, KernelMathError> {
        let mut out = vec![0u128; weights.len()];
        split_exact_u128(total, weights, &mut out).map(|()| out)
    }

    /// `share * weight_sum <= total * weight < (share + 1) * weight_sum` in exact 512-bit math.
    fn is_floor_share(total: u128, weight: u128, weight_sum: u128, share: u128) -> bool {
        let scaled = U512::from(total).mul(U512::from(weight));
        let low = U512::from(share).mul(U512::from(weight_sum));
        let high = U512::from(share)
            .add(U512::from(1))
            .mul(U512::from(weight_sum));
        low <= scaled && scaled < high
    }

    #[test]
    fn split_exact_example_vectors_sum_to_total() {
        let stake = 1_234_567_890_123_456_789_000u128;
        for weights in SHARE_VECTORS {
            let out = split(stake, weights).unwrap();
            assert_eq!(
                out.iter().copied().try_fold(0u128, u128::checked_add),
                Some(stake),
                "split of {weights:?} must conserve the stake"
            );
            assert_eq!(
                check_exact_allocation(stake, &out, MAX_ENTRIES),
                ExactAllocationCheck::Exact
            );
        }
        assert_eq!(split(10_000, SHARE_VECTORS[0]).unwrap(), SHARE_VECTORS[0]);
        assert_eq!(split(7, &[1, 1, 1]).unwrap(), [2, 2, 3]);
        assert_eq!(split(0, &[3, 5]).unwrap(), [0, 0]);
    }

    #[test]
    fn split_exact_lifts_only_a_last_zero_floor() {
        // The remainder lifts a last entry whose floor share is zero: 1 bp of 2 units gets 1.
        assert_eq!(split(2, &[9_999, 1]).unwrap(), [1, 1]);
        assert_eq!(
            check_exact_allocation(2, &[1, 1], MAX_ENTRIES),
            ExactAllocationCheck::Exact
        );
        // The same weights in the other order show the zero floor share.
        assert_eq!(split(2, &[1, 9_999]).unwrap(), [0, 2]);
        assert_eq!(
            check_exact_allocation(2, &[0, 2], MAX_ENTRIES),
            ExactAllocationCheck::ZeroEntry
        );
        // Example 04's vector on 100 units: the 16.65 % entry takes the remainder of 4.
        assert_eq!(split(100, SHARE_VECTORS[0]).unwrap(), [20; 5]);
    }

    #[test]
    fn split_exact_rounding_can_fall_outside_a_narrow_band() {
        let shares = [2_084u32, 2_084, 2_084, 2_083, 1_665];
        let weights = shares.map(u128::from);
        // Every entry is off its exact share by a fraction of a unit, so a zero tolerance
        // rejects all five entries of the split.
        let total = 1_234_567_890_123_456_789_007u128;
        let out = split(total, &weights).unwrap();
        for (&amount, &share) in out.iter().zip(&shares) {
            assert_eq!(share_within_tolerance(amount, total, share, 0), Ok(false));
        }
        // 100 units at 1 bp is below the bound (100 · 1 < 4 · 10⁴): every entry is outside.
        let out = split(100, &weights).unwrap();
        for (&amount, &share) in out.iter().zip(&shares) {
            assert_eq!(share_within_tolerance(amount, 100, share, 1), Ok(false));
        }
        // Above the bound (40_007 · 1 >= 4 · 10⁴) every entry is inside, although the last one
        // takes a remainder of 2 units.
        let out = split(40_007, &weights).unwrap();
        assert_eq!(out, [8_337, 8_337, 8_337, 8_333, 6_663]);
        for (&amount, &share) in out.iter().zip(&shares) {
            assert_eq!(share_within_tolerance(amount, 40_007, share, 1), Ok(true));
            assert_eq!(share_within_tolerance(amount, 40_007, share, 0), Ok(false));
        }
    }

    #[test]
    fn split_exact_rejects_bad_weights() {
        let mut out = [0u128; 2];
        assert_eq!(
            split_exact_u128(100, &[1, 0], &mut out),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            split_exact_u128(100, &[], &mut []),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            split_exact_u128(100, &[1, 2, 3], &mut out),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            split_exact_u128(100, &[u128::MAX, 1], &mut out),
            Err(KernelMathError::Overflow)
        );
        let mut wide = [0u128; 2];
        assert_eq!(
            split_exact_u128(u128::MAX, &[u128::MAX - 1, 1], &mut wide),
            Ok(())
        );
        assert_eq!(wide, [u128::MAX - 1, 1]);
    }

    #[test]
    fn exact_allocation_accepts_example_vectors() {
        for amounts in SHARE_VECTORS {
            assert_eq!(
                check_exact_allocation(10_000, amounts, MAX_ENTRIES),
                ExactAllocationCheck::Exact,
                "{amounts:?}"
            );
        }
    }

    #[test]
    fn exact_allocation_rejects_revert_cases() {
        // One unit short of the total.
        assert_eq!(
            check_exact_allocation(10_000, &[2084, 2084, 2084, 2083, 1664], MAX_ENTRIES),
            ExactAllocationCheck::SumMismatch
        );
        // One unit over the total.
        assert_eq!(
            check_exact_allocation(10_000, &[2084, 2084, 2084, 2083, 1666], MAX_ENTRIES),
            ExactAllocationCheck::SumMismatch
        );
        // A zero entry, even when the sum is exact.
        assert_eq!(
            check_exact_allocation(10_000, &[2084, 2084, 2084, 2083, 1665, 0], MAX_ENTRIES),
            ExactAllocationCheck::ZeroEntry
        );
        // 21 entries against a cap of 20, even when the sum is exact (20 · 476 + 480).
        let mut too_many = [476u128; 21];
        if let Some(last) = too_many.last_mut() {
            *last = 480;
        }
        assert_eq!(
            check_exact_allocation(10_000, &too_many, MAX_ENTRIES),
            ExactAllocationCheck::TooManyEntries
        );
        assert_eq!(
            check_exact_allocation(10_000, &too_many, 21),
            ExactAllocationCheck::Exact
        );
        assert_eq!(
            check_exact_allocation(10_000, &[], MAX_ENTRIES),
            ExactAllocationCheck::Empty
        );
        assert_eq!(
            check_exact_allocation(u128::MAX, &[u128::MAX, 1], MAX_ENTRIES),
            ExactAllocationCheck::Overflow
        );
        assert_eq!(
            check_exact_allocation(5, &[5], 0),
            ExactAllocationCheck::TooManyEntries
        );
    }

    /// `SumMismatch` names a sum that fits `u128`; once the entry checks pass, a sum beyond
    /// `u128::MAX` is `Overflow` whatever the total (VC-D03).
    #[test]
    fn exact_allocation_overflow_is_never_a_sum_mismatch() {
        for total in [0, 1, u128::MAX - 1, u128::MAX] {
            for amounts in [&[u128::MAX, 1][..], &[1, 1, u128::MAX], &[u128::MAX; 20]] {
                assert_eq!(
                    check_exact_allocation(total, amounts, MAX_ENTRIES),
                    ExactAllocationCheck::Overflow,
                    "{total} {amounts:?}"
                );
            }
        }
        // A sum of exactly `u128::MAX` fits: a mismatch or an exact split, never an overflow.
        assert_eq!(
            check_exact_allocation(u128::MAX - 1, &[u128::MAX - 1, 1], MAX_ENTRIES),
            ExactAllocationCheck::SumMismatch
        );
        assert_eq!(
            check_exact_allocation(u128::MAX, &[u128::MAX - 1, 1], MAX_ENTRIES),
            ExactAllocationCheck::Exact
        );
    }

    #[test]
    fn deviation_exceeds_band_edges() {
        // target 1_000 with 100 bps tolerance: the band is ±10 exactly.
        assert_eq!(deviation_exceeds(1_010, 1_000, 100, 0), Ok(false));
        assert_eq!(deviation_exceeds(990, 1_000, 100, 0), Ok(false));
        assert_eq!(deviation_exceeds(1_011, 1_000, 100, 0), Ok(true));
        assert_eq!(deviation_exceeds(989, 1_000, 100, 0), Ok(true));
        // A fraction of a basis point above the band is a deviation (no truncation).
        assert_eq!(deviation_exceeds(100_001, 100_000, 0, 0), Ok(true));
        assert_eq!(deviation_exceeds(1_000_011, 1_000_000, 0, 0), Ok(true));
        // The minimum change gates small but out-of-band deviations.
        assert_eq!(deviation_exceeds(1_011, 1_000, 100, 11), Ok(true));
        assert_eq!(deviation_exceeds(1_011, 1_000, 100, 12), Ok(false));
        assert_eq!(deviation_exceeds(1_000, 1_000, 0, 0), Ok(false));
        // A zero target: any non-zero observation deviates, whatever the tolerance.
        assert_eq!(deviation_exceeds(1, 0, 10_000, 0), Ok(true));
        assert_eq!(deviation_exceeds(0, 0, 10_000, 0), Ok(false));
        // Full width: a 100 % tolerance admits a drop to zero, 99.99 % does not.
        assert_eq!(deviation_exceeds(0, u128::MAX, 10_000, 0), Ok(false));
        assert_eq!(deviation_exceeds(0, u128::MAX, 9_999, 0), Ok(true));
        assert_eq!(deviation_exceeds(u128::MAX, 0, 10_000, u128::MAX), Ok(true));
        assert_eq!(
            deviation_exceeds(1, 1, 10_001, 0),
            Err(KernelMathError::InvalidBps)
        );
    }

    #[test]
    fn share_within_tolerance_band_edges() {
        // 20.84 % of 10_000 with a 1 bp tolerance: [2_083, 2_085].
        assert_eq!(share_within_tolerance(2_084, 10_000, 2_084, 0), Ok(true));
        assert_eq!(share_within_tolerance(2_085, 10_000, 2_084, 0), Ok(false));
        assert_eq!(share_within_tolerance(2_085, 10_000, 2_084, 1), Ok(true));
        assert_eq!(share_within_tolerance(2_083, 10_000, 2_084, 1), Ok(true));
        assert_eq!(share_within_tolerance(2_086, 10_000, 2_084, 1), Ok(false));
        assert_eq!(share_within_tolerance(2_082, 10_000, 2_084, 1), Ok(false));
        // Fractional: 1 of 3 is 3_333.33.. bps, off a 3_333 bps share by 1/3 bp.
        assert_eq!(share_within_tolerance(1, 3, 3_333, 0), Ok(false));
        assert_eq!(share_within_tolerance(1, 3, 3_333, 1), Ok(true));
        // A band narrower than one unit can be empty: 1 bp of 1 with no tolerance.
        assert_eq!(share_within_tolerance(0, 1, 1, 0), Ok(false));
        assert_eq!(share_within_tolerance(1, 1, 1, 0), Ok(false));
        // A tolerance wider than the share admits zero.
        assert_eq!(share_within_tolerance(0, 10_000, 1, 2), Ok(true));
        assert_eq!(share_within_tolerance(0, 0, 2_084, 0), Ok(true));
        assert_eq!(share_within_tolerance(1, 0, 2_084, 10_000), Ok(false));
        assert_eq!(
            share_within_tolerance(u128::MAX, u128::MAX, 10_000, 0),
            Ok(true)
        );
        assert_eq!(
            share_within_tolerance(1, 1, 10_001, 0),
            Err(KernelMathError::InvalidBps)
        );
        assert_eq!(
            share_within_tolerance(1, 1, 0, 10_001),
            Err(KernelMathError::InvalidBps)
        );
    }

    #[test]
    fn round_conservation_is_exact() {
        assert_eq!(verify_round_conservation(1_000, &[600, 300], 100), Ok(()));
        assert_eq!(verify_round_conservation(1_000, &[], 1_000), Ok(()));
        assert_eq!(verify_round_conservation(0, &[], 0), Ok(()));
        // One unit lost or created.
        assert_eq!(
            verify_round_conservation(1_000, &[600, 300], 99),
            Err(KernelMathError::InvalidInput)
        );
        assert_eq!(
            verify_round_conservation(1_000, &[600, 300], 101),
            Err(KernelMathError::InvalidInput)
        );
        // Moving more than was received.
        assert_eq!(
            verify_round_conservation(1_000, &[600, 401], 0),
            Err(KernelMathError::Underflow)
        );
        assert_eq!(
            verify_round_conservation(u128::MAX, &[u128::MAX, 1], 0),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            verify_round_conservation(u128::MAX, &[u128::MAX - 7], 7),
            Ok(())
        );
    }

    #[test]
    fn time_gate_cooldown_edges() {
        // A 47 h (169_200 s) cooldown after an allocation at `last`.
        const COOLDOWN: u64 = 169_200;
        let last = 1_793_901_600u64;
        let earliest = last + COOLDOWN;
        assert_eq!(
            evaluate_time_gate(earliest - 1, last, COOLDOWN),
            Ok(TimeGate::Deferred {
                earliest_secs: earliest
            })
        );
        assert_eq!(
            evaluate_time_gate(earliest, last, COOLDOWN),
            Ok(TimeGate::Open)
        );
        assert_eq!(
            evaluate_time_gate(earliest + 1, last, COOLDOWN),
            Ok(TimeGate::Open)
        );
        assert_eq!(
            evaluate_time_gate(last, last, COOLDOWN),
            Ok(TimeGate::Deferred {
                earliest_secs: earliest
            })
        );
        // No cooldown: open from `last` on; a `last` in the future defers until it.
        assert_eq!(evaluate_time_gate(last, last, 0), Ok(TimeGate::Open));
        assert_eq!(
            evaluate_time_gate(last - 1, last, 0),
            Ok(TimeGate::Deferred {
                earliest_secs: last
            })
        );
        assert_eq!(
            evaluate_time_gate(u64::MAX, u64::MAX, 1),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            evaluate_time_gate(u64::MAX, u64::MAX - COOLDOWN, COOLDOWN),
            Ok(TimeGate::Open)
        );
    }

    #[test]
    fn fee_drag_and_minimum_boundaries() {
        // Cost 15 at a 300 bps (3 %) cap: the minimum economic value is exactly 500.
        assert_eq!(min_economic_amount(15, 300), Ok(500));
        assert_eq!(fee_drag_within_bps(500, 15, 300), Ok(true));
        assert_eq!(fee_drag_within_bps(499, 15, 300), Ok(false));
        // A fractional minimum rounds up: 10·10⁴ / 3 = 33_333.33…
        assert_eq!(min_economic_amount(10, 3), Ok(33_334));
        assert_eq!(fee_drag_within_bps(33_334, 10, 3), Ok(true));
        assert_eq!(fee_drag_within_bps(33_333, 10, 3), Ok(false));
        // Zero cost is always economic; a 100 % cap needs value >= cost.
        assert_eq!(min_economic_amount(0, 1), Ok(0));
        assert_eq!(fee_drag_within_bps(0, 0, 0), Ok(true));
        assert_eq!(min_economic_amount(7, 10_000), Ok(7));
        assert_eq!(fee_drag_within_bps(6, 7, 10_000), Ok(false));
        // A zero cap admits no positive cost (no u128 value is economic) and any zero cost.
        assert_eq!(fee_drag_within_bps(u128::MAX, 1, 0), Ok(false));
        assert_eq!(min_economic_amount(1, 0), Err(KernelMathError::Overflow));
        assert_eq!(
            min_economic_amount(u128::MAX, 0),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(min_economic_amount(0, 0), Ok(0));
        assert_eq!(fee_drag_within_bps(u128::MAX, 0, 0), Ok(true));
        // The minimum can exceed every u128 value.
        assert_eq!(
            min_economic_amount(u128::MAX, 1),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(fee_drag_within_bps(u128::MAX, u128::MAX, 1), Ok(false));
        assert_eq!(fee_drag_within_bps(u128::MAX, u128::MAX, 10_000), Ok(true));
        assert_eq!(
            fee_drag_within_bps(1, 1, 10_001),
            Err(KernelMathError::InvalidBps)
        );
        assert_eq!(
            min_economic_amount(1, 10_001),
            Err(KernelMathError::InvalidBps)
        );
    }

    #[test]
    fn compound_threshold_edges() {
        // cost 3, principal 12: 3·(24 + 3) = 81 = 9².
        assert!(compound_threshold_met(9, 3, 12));
        assert!(!compound_threshold_met(8, 3, 12));
        // Zero cost: the inequality holds for every reward, zero included (the caller decides
        // whether a reward exists); zero reward with positive cost: never.
        assert!(compound_threshold_met(0, 0, u128::MAX));
        assert!(!compound_threshold_met(0, 1, 0));
        // Zero principal: the reward must cover the cost itself.
        assert!(compound_threshold_met(5, 5, 0));
        assert!(!compound_threshold_met(4, 5, 0));
        // At u128::MAX the right side 3·MAX² needs 258 bits: false, as the reference confirms.
        assert!(!compound_threshold_met(u128::MAX, u128::MAX, u128::MAX));
        assert!(!threshold_reference(u128::MAX, u128::MAX, u128::MAX));
        // 2·principal + cost carries into bit 128 while the product still fits: MAX² vs 1·(2^128 + …).
        assert!(compound_threshold_met(u128::MAX, 1, u128::MAX));
        assert!(threshold_reference(u128::MAX, 1, u128::MAX));
        // The largest cost that a full reward still covers with zero principal is the reward.
        assert!(compound_threshold_met(u128::MAX, u128::MAX, 0));
        assert!(!compound_threshold_met(u128::MAX - 1, u128::MAX, 0));
    }

    /// Positive weights whose sum cannot overflow (at most 24 entries below `2^100`), mixed with
    /// small basis-point weights.
    fn positive_weights() -> impl Strategy<Value = Vec<u128>> {
        prop_vec(1u128..=(1u128 << 100), 1..=24)
    }

    fn bps_weights() -> impl Strategy<Value = Vec<u128>> {
        prop_vec(1u128..=10_000, 1..=20)
    }

    /// Full-range `u128` values mixed with small values and values next to `u128::MAX`.
    fn edge_u128() -> impl Strategy<Value = u128> {
        const SMALL_BAND: u128 = 1_000_001;
        (0u8..5, any::<u128>()).prop_map(|(bucket, raw)| match bucket {
            0 => raw,
            1 => raw.checked_rem(SMALL_BAND).unwrap_or(0),
            2 => u128::MAX.saturating_sub(raw.checked_rem(SMALL_BAND).unwrap_or(0)),
            3 => 0,
            _ => u128::MAX,
        })
    }

    /// Valid basis points with both ends weighted.
    fn valid_bps() -> impl Strategy<Value = u32> {
        prop_oneof![0u32..=10_000, Just(0), Just(10_000)]
    }

    /// `|a − b|` in exact 512-bit math.
    fn abs_diff_512(a: U512, b: U512) -> U512 {
        a.checked_sub(b)
            .or_else(|| b.checked_sub(a))
            .unwrap_or_else(|| U512::from(0))
    }

    fn deviation_reference(
        observed: u128,
        target: u128,
        tolerance_bps: u32,
        min_change: u128,
    ) -> bool {
        let change = abs_diff_512(U512::from(observed), U512::from(target));
        let scaled_change = change.mul(U512::from(10_000));
        let allowed = U512::from(target).mul(U512::from(u128::from(tolerance_bps)));
        scaled_change > allowed && change >= U512::from(min_change)
    }

    fn share_reference(amount: u128, total: u128, share_bps: u32, tolerance_bps: u32) -> bool {
        let scaled_amount = U512::from(amount).mul(U512::from(10_000));
        let expected = U512::from(total).mul(U512::from(u128::from(share_bps)));
        let allowed = U512::from(total).mul(U512::from(u128::from(tolerance_bps)));
        abs_diff_512(scaled_amount, expected) <= allowed
    }

    /// `accrued² >= cost · (2 · principal + cost)` in exact 512-bit math.
    fn threshold_reference(accrued: u128, cost: u128, principal: u128) -> bool {
        let reward_squared = U512::from(accrued).mul(U512::from(accrued));
        let factor = U512::from(principal)
            .add(U512::from(principal))
            .add(U512::from(cost));
        reward_squared >= U512::from(cost).mul(factor)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn prop_split_exact_conserves_floors_and_remainder(
            total in any::<u128>(),
            weights in positive_weights(),
        ) {
            let out = split(total, &weights).unwrap();
            let weight_sum = weights.iter().copied().try_fold(0u128, u128::checked_add).unwrap();
            prop_assert_eq!(out.iter().copied().try_fold(0u128, u128::checked_add), Some(total));

            let (last_out, head_out) = out.split_last().unwrap();
            let (last_weight, head_weights) = weights.split_last().unwrap();
            for (&share, &weight) in head_out.iter().zip(head_weights) {
                prop_assert!(is_floor_share(total, weight, weight_sum, share));
            }
            // The last entry is its floor share plus a remainder smaller than the entry count.
            let entries = u128::try_from(weights.len()).unwrap();
            let floor_last = (0..entries)
                .filter_map(|r| last_out.checked_sub(r))
                .find(|&candidate| is_floor_share(total, *last_weight, weight_sum, candidate));
            prop_assert!(floor_last.is_some(), "last entry must be floor + remainder < n");
        }

        #[test]
        fn prop_split_exact_within_tolerance_above_the_rounding_bound(
            cuts in prop_vec(1u32..10_000, 0..=19),
            total in prop_oneof![0u128..=2_000_000, any::<u128>()],
            tolerance_bps in prop_oneof![0u32..=20, valid_bps()],
        ) {
            // Basis-point shares summing to 10_000: the gaps between distinct cut points.
            let mut points = cuts;
            points.sort_unstable();
            points.dedup();
            points.push(10_000);
            let shares: Vec<u32> = points
                .iter()
                .scan(0u32, |previous, &point| {
                    let share = point.checked_sub(*previous).unwrap();
                    *previous = point;
                    Some(share)
                })
                .collect();
            let weights: Vec<u128> = shares.iter().copied().map(u128::from).collect();
            let out = split(total, &weights).unwrap();
            let entries_less_one = u128::try_from(shares.len()).unwrap().checked_sub(1).unwrap();
            let band = U512::from(total).mul(U512::from(u128::from(tolerance_bps)));
            if band >= U512::from(entries_less_one).mul(U512::from(10_000)) {
                for (&amount, &share) in out.iter().zip(&shares) {
                    prop_assert_eq!(
                        share_within_tolerance(amount, total, share, tolerance_bps),
                        Ok(true)
                    );
                }
            }
        }

        #[test]
        fn prop_split_exact_then_check_is_exact(
            total in 1u128..=u128::MAX,
            weights in bps_weights(),
        ) {
            let out = split(total, &weights).unwrap();
            let verdict = check_exact_allocation(total, &out, weights.len());
            if out.contains(&0) {
                prop_assert_eq!(verdict, ExactAllocationCheck::ZeroEntry);
            } else {
                prop_assert_eq!(verdict, ExactAllocationCheck::Exact);
            }
        }

        #[test]
        fn prop_exact_allocation_matches_reference(
            amounts in prop_vec(prop_oneof![0u128..=2, 1u128..=(1u128 << 124), any::<u128>()], 0..=24),
            max_entries in 0usize..=24,
            nudge in 0u8..=3,
            random_total in any::<u128>(),
        ) {
            let sum = amounts
                .iter()
                .fold(U512::from(0), |acc, &amount| acc.add(U512::from(amount)));
            // Aim the total at the exact sum, one unit off it, or anywhere.
            let exact_sum = amounts.iter().copied().try_fold(0u128, u128::checked_add);
            let total = match (exact_sum, nudge) {
                (Some(exact), 0) => exact,
                (Some(exact), 1) => exact.wrapping_add(1),
                (Some(exact), 2) => exact.wrapping_sub(1),
                _ => random_total,
            };
            let expected = if amounts.is_empty() {
                ExactAllocationCheck::Empty
            } else if amounts.len() > max_entries {
                ExactAllocationCheck::TooManyEntries
            } else if amounts.contains(&0) {
                ExactAllocationCheck::ZeroEntry
            } else if sum > U512::from(u128::MAX) {
                ExactAllocationCheck::Overflow
            } else if sum == U512::from(total) {
                ExactAllocationCheck::Exact
            } else {
                ExactAllocationCheck::SumMismatch
            };
            prop_assert_eq!(check_exact_allocation(total, &amounts, max_entries), expected);
        }

        /// With the entry checks passed, the verdict is `Overflow` iff the exact sum exceeds
        /// `u128::MAX`, even against a total equal to the sum wrapped modulo 2¹²⁸.
        #[test]
        fn prop_exact_allocation_overflow_iff_unrepresentable_sum(
            amounts in prop_vec(
                prop_oneof![1u128..=1_000_000, (u128::MAX >> 2)..=u128::MAX, 1u128..=u128::MAX],
                1..=MAX_ENTRIES,
            ),
            aim_at_wrapped_sum in any::<bool>(),
            random_total in edge_u128(),
        ) {
            let sum = amounts
                .iter()
                .fold(U512::from(0), |acc, &amount| acc.add(U512::from(amount)));
            let wrapped_sum = amounts.iter().fold(0u128, |acc, &amount| acc.wrapping_add(amount));
            let total = if aim_at_wrapped_sum { wrapped_sum } else { random_total };
            let verdict = check_exact_allocation(total, &amounts, MAX_ENTRIES);
            if sum > U512::from(u128::MAX) {
                prop_assert_eq!(verdict, ExactAllocationCheck::Overflow);
            } else if sum == U512::from(total) {
                prop_assert_eq!(verdict, ExactAllocationCheck::Exact);
            } else {
                prop_assert_eq!(verdict, ExactAllocationCheck::SumMismatch);
            }
        }

        #[test]
        fn prop_deviation_exceeds_matches_512_bit_reference(
            observed in edge_u128(),
            target in edge_u128(),
            tolerance_bps in valid_bps(),
            min_change in edge_u128(),
        ) {
            prop_assert_eq!(
                deviation_exceeds(observed, target, tolerance_bps, min_change),
                Ok(deviation_reference(observed, target, tolerance_bps, min_change))
            );
        }

        #[test]
        fn prop_deviation_exceeds_at_band_edge(
            target in 0u128..=(1u128 << 110),
            tolerance_bps in valid_bps(),
            above in any::<bool>(),
            nudge in 0u128..=2,
        ) {
            // The band half-width is ⌊target · tol / 10⁴⌋; probe just inside and just outside.
            let half_width = target.checked_mul(u128::from(tolerance_bps)).unwrap() / 10_000;
            let change = half_width.checked_add(nudge).unwrap();
            let observed = if above {
                target.checked_add(change).unwrap()
            } else {
                target.saturating_sub(change)
            };
            let expected = deviation_reference(observed, target, tolerance_bps, 0);
            prop_assert_eq!(deviation_exceeds(observed, target, tolerance_bps, 0), Ok(expected));
            if observed.abs_diff(target) == change {
                prop_assert_eq!(expected, nudge > 0);
            }
        }

        #[test]
        fn prop_share_within_tolerance_matches_512_bit_reference(
            amount in edge_u128(),
            total in edge_u128(),
            share_bps in valid_bps(),
            tolerance_bps in valid_bps(),
        ) {
            prop_assert_eq!(
                share_within_tolerance(amount, total, share_bps, tolerance_bps),
                Ok(share_reference(amount, total, share_bps, tolerance_bps))
            );
        }

        #[test]
        fn prop_share_within_tolerance_at_band_edges(
            total in 0u128..=(1u128 << 110),
            share_bps in valid_bps(),
            tolerance_bps in 0u32..=100,
            lower_edge in any::<bool>(),
            outside in any::<bool>(),
        ) {
            // Band edges in amount units: ⌈total·(s − t)⁺ / 10⁴⌉ and ⌊total·(s + t) / 10⁴⌋.
            let low_bps = u128::from(share_bps.saturating_sub(tolerance_bps));
            let high_bps = u128::from(share_bps.checked_add(tolerance_bps).unwrap());
            let low = total.checked_mul(low_bps).unwrap().div_ceil(10_000);
            let high = total.checked_mul(high_bps).unwrap() / 10_000;
            let amount = match (lower_edge, outside) {
                (true, false) => low,
                (true, true) => low.saturating_sub(1),
                (false, false) => high,
                (false, true) => high.checked_add(1).unwrap(),
            };
            let expected = share_reference(amount, total, share_bps, tolerance_bps);
            prop_assert_eq!(
                share_within_tolerance(amount, total, share_bps, tolerance_bps),
                Ok(expected)
            );
            // The band can be empty when it is narrower than one unit (`low > high`).
            if !outside {
                prop_assert_eq!(expected, low <= high, "a non-empty band contains its edges");
            }
        }

        #[test]
        fn prop_tolerance_rejects_invalid_bps(
            value in any::<u128>(),
            invalid_bps in 10_001u32..=u32::MAX,
            valid in valid_bps(),
        ) {
            prop_assert_eq!(
                deviation_exceeds(value, value, invalid_bps, 0),
                Err(KernelMathError::InvalidBps)
            );
            prop_assert_eq!(
                share_within_tolerance(value, value, invalid_bps, valid),
                Err(KernelMathError::InvalidBps)
            );
            prop_assert_eq!(
                share_within_tolerance(value, value, valid, invalid_bps),
                Err(KernelMathError::InvalidBps)
            );
        }

        #[test]
        fn prop_round_conservation_iff_exact(
            moved in prop_vec(prop_oneof![0u128..=1_000, 0u128..=(1u128 << 120), any::<u128>()], 0..=16),
            carried in edge_u128(),
            nudge in 0u8..=3,
            random_received in any::<u128>(),
        ) {
            let moved_sum = moved
                .iter()
                .fold(U512::from(0), |acc, &amount| acc.add(U512::from(amount)));
            let exact = moved
                .iter()
                .copied()
                .try_fold(carried, u128::checked_add);
            let received = match (exact, nudge) {
                (Some(exact), 0) => exact,
                (Some(exact), 1) => exact.wrapping_add(1),
                (Some(exact), 2) => exact.wrapping_sub(1),
                _ => random_received,
            };
            let expected = if moved_sum > U512::from(u128::MAX) {
                Err(KernelMathError::Overflow)
            } else if moved_sum > U512::from(received) {
                Err(KernelMathError::Underflow)
            } else if moved_sum.add(U512::from(carried)) == U512::from(received) {
                Ok(())
            } else {
                Err(KernelMathError::InvalidInput)
            };
            prop_assert_eq!(verify_round_conservation(received, &moved, carried), expected);
        }

        #[test]
        fn prop_time_gate_opens_at_last_plus_cooldown(
            now_secs in any::<u64>(),
            last_secs in any::<u64>(),
            cooldown_secs in prop_oneof![0u64..=400_000, any::<u64>()],
        ) {
            let earliest = u128::from(last_secs)
                .checked_add(u128::from(cooldown_secs))
                .unwrap();
            let expected = match u64::try_from(earliest) {
                Err(_) => Err(KernelMathError::Overflow),
                Ok(earliest_secs) if now_secs >= earliest_secs => Ok(TimeGate::Open),
                Ok(earliest_secs) => Ok(TimeGate::Deferred { earliest_secs }),
            };
            prop_assert_eq!(evaluate_time_gate(now_secs, last_secs, cooldown_secs), expected);
        }

        #[test]
        fn prop_time_gate_is_monotone_in_now(
            now_secs in any::<u64>(),
            later_by in any::<u64>(),
            last_secs in 0u64..=(1u64 << 62),
            cooldown_secs in 0u64..=(1u64 << 62),
        ) {
            let later = now_secs.saturating_add(later_by);
            if evaluate_time_gate(now_secs, last_secs, cooldown_secs) == Ok(TimeGate::Open) {
                prop_assert_eq!(evaluate_time_gate(later, last_secs, cooldown_secs), Ok(TimeGate::Open));
            }
        }

        #[test]
        fn prop_fee_drag_matches_reference_and_minimum(
            value in edge_u128(),
            cost in edge_u128(),
            max_bps in valid_bps(),
        ) {
            let scaled_cost = U512::from(cost).mul(U512::from(10_000));
            let allowed = U512::from(value).mul(U512::from(u128::from(max_bps)));
            let within = scaled_cost <= allowed;
            prop_assert_eq!(fee_drag_within_bps(value, cost, max_bps), Ok(within));
            // Duality for every valid cap, zero included: within the drag cap iff at or above the
            // minimum economic amount, and never when no u128 value is economic.
            match min_economic_amount(cost, max_bps) {
                Ok(minimum) => prop_assert_eq!(within, value >= minimum),
                Err(KernelMathError::Overflow) => prop_assert!(!within),
                Err(other) => prop_assert!(false, "unexpected error {other:?}"),
            }
        }

        #[test]
        fn prop_min_economic_amount_is_tight(
            cost in 0u128..=(1u128 << 100),
            max_bps in 1u32..=10_000,
        ) {
            let minimum = min_economic_amount(cost, max_bps).unwrap();
            prop_assert_eq!(fee_drag_within_bps(minimum, cost, max_bps), Ok(true));
            if let Some(below) = minimum.checked_sub(1) {
                prop_assert_eq!(fee_drag_within_bps(below, cost, max_bps), Ok(false));
            }
        }

        #[test]
        fn prop_economics_reject_invalid_bps(
            value in any::<u128>(),
            invalid_bps in 10_001u32..=u32::MAX,
        ) {
            prop_assert_eq!(
                fee_drag_within_bps(value, value, invalid_bps),
                Err(KernelMathError::InvalidBps)
            );
            prop_assert_eq!(
                min_economic_amount(value, invalid_bps),
                Err(KernelMathError::InvalidBps)
            );
        }
    }

    /// Runs `total_cases` full `proptest` cases (including shrinking) across up to 10 bounded
    /// threads using disjoint deterministic `ChaCha` seeds.
    fn run_parallel_proptest<S, SF, F>(total_cases: u32, seed_tag: u64, strategy_fn: SF, check: F)
    where
        S: Strategy,
        S::Value: Send,
        SF: Fn() -> S + Sync,
        F: Fn(S::Value) -> Result<(), TestCaseError> + Sync,
    {
        const MAX_WORKERS: usize = 10;
        let workers_usize = thread::available_parallelism()
            .map_or(1, NonZeroUsize::get)
            .min(MAX_WORKERS);
        let workers = u32::try_from(workers_usize)
            .unwrap_or(1)
            .min(total_cases.max(1))
            .max(1);
        let base_cases = total_cases.checked_div(workers).unwrap_or(total_cases);
        let extra_cases = total_cases.checked_rem(workers).unwrap_or(0);
        let strategy_ref = &strategy_fn;
        let check_ref = &check;

        let outcomes = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(usize::try_from(workers).unwrap_or(1));
            for worker_idx in 0..workers {
                let cases = if worker_idx < extra_cases {
                    base_cases.saturating_add(1)
                } else {
                    base_cases
                };
                handles.push(scope.spawn(move || {
                    let [t0, t1, t2, t3, t4, t5, t6, t7] = seed_tag.to_le_bytes();
                    let [w0, w1, w2, w3, w4, w5, w6, w7] = u64::from(worker_idx).to_le_bytes();
                    let seed = [
                        t0, t1, t2, t3, t4, t5, t6, t7, w0, w1, w2, w3, w4, w5, w6, w7, 0x5a, 0xa5,
                        0x3c, 0xc3, 0x96, 0x69, 0xf0, 0x0f, t7, t6, t5, t4, w3, w2, w1, w0,
                    ];
                    let config = ProptestConfig {
                        cases,
                        failure_persistence: None,
                        ..ProptestConfig::default()
                    };
                    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &seed);
                    let mut runner = TestRunner::new_with_rng(config, rng);
                    let res = runner.run(&strategy_ref(), check_ref);
                    (worker_idx, res)
                }));
            }
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });

        for (worker_idx, res) in outcomes {
            assert!(
                res.is_ok(),
                "parallel proptest worker {worker_idx} failed: {res:?}"
            );
        }
    }

    #[test]
    fn prop_compound_threshold_matches_512_bit_reference() {
        run_parallel_proptest(
            100_000,
            0x4850_4d5f_4354_5f31,
            || (edge_u128(), edge_u128(), edge_u128()),
            |(accrued, cost, principal)| {
                prop_assert_eq!(
                    compound_threshold_met(accrued, cost, principal),
                    threshold_reference(accrued, cost, principal)
                );
                Ok(())
            },
        );
    }

    #[test]
    fn prop_compound_threshold_at_exact_root() {
        run_parallel_proptest(
            100_000,
            0x4850_4d5f_4354_5f32,
            || (0u128..=(1u128 << 60), 0u128..=(1u128 << 60), 0u128..=2),
            |(cost, principal, nudge)| {
                // Below 2^122 the threshold fits u128, so its integer square root is the exact edge:
                // ⌈√rhs⌉ is the smallest reward that meets it.
                let rhs = cost
                    .checked_mul(principal.checked_mul(2).unwrap().checked_add(cost).unwrap())
                    .unwrap();
                let root = rhs.isqrt();
                let edge = if root.checked_mul(root).unwrap() == rhs {
                    root
                } else {
                    root.checked_add(1).unwrap()
                };
                let accrued = edge.checked_add(nudge).unwrap().saturating_sub(1);
                prop_assert_eq!(
                    compound_threshold_met(accrued, cost, principal),
                    accrued >= edge
                );
                prop_assert_eq!(
                    compound_threshold_met(accrued, cost, principal),
                    threshold_reference(accrued, cost, principal)
                );
                Ok(())
            },
        );
    }

    /// Independent 512-bit reference arithmetic for the property tests of this module.
    mod reference {
        use core::cmp::Ordering;

        /// Little-endian 512-bit unsigned integer; operations truncate at 512 bits, which no test
        /// input reaches. Arithmetic is by method rather than by `Add`/`Mul` impls, because this
        /// crate denies `clippy::arithmetic_side_effects`, which flags operators on custom types.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) struct U512([u64; 8]);

        /// Splits `value` into its low and high 64-bit halves without division or casts.
        #[inline]
        const fn halves(value: u128) -> (u64, u64) {
            let [
                b0,
                b1,
                b2,
                b3,
                b4,
                b5,
                b6,
                b7,
                b8,
                b9,
                b10,
                b11,
                b12,
                b13,
                b14,
                b15,
            ] = value.to_le_bytes();
            (
                u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
                u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
            )
        }

        #[inline]
        const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
            let (ab, c1) = a.overflowing_add(b);
            let (sum, c2) = ab.overflowing_add(carry);
            (sum, if c1 || c2 { 1 } else { 0 })
        }

        #[inline]
        const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
            let (ab, b1) = a.overflowing_sub(b);
            let (diff, b2) = ab.overflowing_sub(borrow);
            (diff, if b1 || b2 { 1 } else { 0 })
        }

        #[inline]
        fn mul_acc(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
            // a·b + acc + carry <= (2⁶⁴ − 1)² + 2·(2⁶⁴ − 1) = 2¹²⁸ − 1, so the sum never wraps.
            let wide = u128::from(a)
                .wrapping_mul(u128::from(b))
                .wrapping_add(u128::from(acc))
                .wrapping_add(u128::from(carry));
            halves(wide)
        }

        impl From<u128> for U512 {
            #[inline]
            fn from(value: u128) -> Self {
                let (low, high) = halves(value);
                Self([low, high, 0, 0, 0, 0, 0, 0])
            }
        }

        impl U512 {
            /// Exact sum (mod `2^512`), unrolled across all 8 limbs.
            #[inline]
            pub(super) const fn add(self, rhs: Self) -> Self {
                let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0;
                let [b0, b1, b2, b3, b4, b5, b6, b7] = rhs.0;
                let (r0, c) = adc(a0, b0, 0);
                let (r1, c) = adc(a1, b1, c);
                let (r2, c) = adc(a2, b2, c);
                let (r3, c) = adc(a3, b3, c);
                let (r4, c) = adc(a4, b4, c);
                let (r5, c) = adc(a5, b5, c);
                let (r6, c) = adc(a6, b6, c);
                let (r7, _) = adc(a7, b7, c);
                Self([r0, r1, r2, r3, r4, r5, r6, r7])
            }

            /// Exact product (mod `2^512`), schoolbook over 64-bit limbs skipping zero limbs.
            #[expect(
                clippy::too_many_lines,
                reason = "unrolled zero-limb-skipping 8x8 schoolbook multiply avoids debug iterator overhead and slice indexing"
            )]
            pub(super) fn mul(self, rhs: Self) -> Self {
                let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0;
                let [b0, b1, b2, b3, b4, b5, b6, b7] = rhs.0;
                let mut r0 = 0u64;
                let mut r1 = 0u64;
                let mut r2 = 0u64;
                let mut r3 = 0u64;
                let mut r4 = 0u64;
                let mut r5 = 0u64;
                let mut r6 = 0u64;
                let mut r7 = 0u64;
                let b_hi_nonzero = (b3 | b4 | b5 | b6 | b7) != 0;

                if a0 != 0 {
                    let (v, c) = mul_acc(r0, a0, b0, 0);
                    r0 = v;
                    let (v, c) = mul_acc(r1, a0, b1, c);
                    r1 = v;
                    let (v, c) = mul_acc(r2, a0, b2, c);
                    r2 = v;
                    if b_hi_nonzero || c != 0 {
                        let (v, c) = mul_acc(r3, a0, b3, c);
                        r3 = v;
                        let (v, c) = mul_acc(r4, a0, b4, c);
                        r4 = v;
                        let (v, c) = mul_acc(r5, a0, b5, c);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a0, b6, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a0, b7, c);
                        r7 = v;
                    }
                }
                if a1 != 0 {
                    let (v, c) = mul_acc(r1, a1, b0, 0);
                    r1 = v;
                    let (v, c) = mul_acc(r2, a1, b1, c);
                    r2 = v;
                    let (v, c) = mul_acc(r3, a1, b2, c);
                    r3 = v;
                    if b_hi_nonzero || c != 0 {
                        let (v, c) = mul_acc(r4, a1, b3, c);
                        r4 = v;
                        let (v, c) = mul_acc(r5, a1, b4, c);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a1, b5, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a1, b6, c);
                        r7 = v;
                    }
                }
                if (a2 | a3 | a4 | a5 | a6 | a7) != 0 {
                    if a2 != 0 {
                        let (v, c) = mul_acc(r2, a2, b0, 0);
                        r2 = v;
                        let (v, c) = mul_acc(r3, a2, b1, c);
                        r3 = v;
                        let (v, c) = mul_acc(r4, a2, b2, c);
                        r4 = v;
                        let (v, c) = mul_acc(r5, a2, b3, c);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a2, b4, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a2, b5, c);
                        r7 = v;
                    }
                    if a3 != 0 {
                        let (v, c) = mul_acc(r3, a3, b0, 0);
                        r3 = v;
                        let (v, c) = mul_acc(r4, a3, b1, c);
                        r4 = v;
                        let (v, c) = mul_acc(r5, a3, b2, c);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a3, b3, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a3, b4, c);
                        r7 = v;
                    }
                    if a4 != 0 {
                        let (v, c) = mul_acc(r4, a4, b0, 0);
                        r4 = v;
                        let (v, c) = mul_acc(r5, a4, b1, c);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a4, b2, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a4, b3, c);
                        r7 = v;
                    }
                    if a5 != 0 {
                        let (v, c) = mul_acc(r5, a5, b0, 0);
                        r5 = v;
                        let (v, c) = mul_acc(r6, a5, b1, c);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a5, b2, c);
                        r7 = v;
                    }
                    if a6 != 0 {
                        let (v, c) = mul_acc(r6, a6, b0, 0);
                        r6 = v;
                        let (v, _) = mul_acc(r7, a6, b1, c);
                        r7 = v;
                    }
                    if a7 != 0 {
                        r7 = r7.wrapping_add(a7.wrapping_mul(b0));
                    }
                }
                Self([r0, r1, r2, r3, r4, r5, r6, r7])
            }

            /// Exact difference, or `None` if `rhs > self`.
            #[inline]
            pub(super) const fn checked_sub(self, rhs: Self) -> Option<Self> {
                let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0;
                let [b0, b1, b2, b3, b4, b5, b6, b7] = rhs.0;
                let (r0, br) = sbb(a0, b0, 0);
                let (r1, br) = sbb(a1, b1, br);
                let (r2, br) = sbb(a2, b2, br);
                let (r3, br) = sbb(a3, b3, br);
                let (r4, br) = sbb(a4, b4, br);
                let (r5, br) = sbb(a5, b5, br);
                let (r6, br) = sbb(a6, b6, br);
                let (r7, br) = sbb(a7, b7, br);
                if br != 0 {
                    return None;
                }
                Some(Self([r0, r1, r2, r3, r4, r5, r6, r7]))
            }
        }

        impl Ord for U512 {
            #[inline]
            fn cmp(&self, other: &Self) -> Ordering {
                let [a0, a1, a2, a3, a4, a5, a6, a7] = self.0;
                let [b0, b1, b2, b3, b4, b5, b6, b7] = other.0;
                a7.cmp(&b7)
                    .then_with(|| a6.cmp(&b6))
                    .then_with(|| a5.cmp(&b5))
                    .then_with(|| a4.cmp(&b4))
                    .then_with(|| a3.cmp(&b3))
                    .then_with(|| a2.cmp(&b2))
                    .then_with(|| a1.cmp(&b1))
                    .then_with(|| a0.cmp(&b0))
            }
        }

        impl PartialOrd for U512 {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        #[test]
        fn u512_arithmetic() {
            let max = U512::from(u128::MAX);
            let one = U512::from(1);
            // (2^128 − 1)² = 2^256 − 2^129 + 1.
            let square = max.mul(max);
            assert_eq!(square, U512([1, 0, u64::MAX - 1, u64::MAX, 0, 0, 0, 0]));
            assert_eq!(max.add(one), U512([0, 0, 1, 0, 0, 0, 0, 0]));
            assert_eq!(max.add(one).checked_sub(one), Some(max));
            assert_eq!(one.checked_sub(max), None);
            assert!(square > max && one < max);
            // High-limb product check: 2^128 * 2^192 = 2^320 (limb 5 = 1).
            let pow128 = U512([0, 0, 1, 0, 0, 0, 0, 0]);
            let pow192 = U512([0, 0, 0, 1, 0, 0, 0, 0]);
            assert_eq!(pow128.mul(pow192), U512([0, 0, 0, 0, 0, 1, 0, 0]));
        }
    }
}

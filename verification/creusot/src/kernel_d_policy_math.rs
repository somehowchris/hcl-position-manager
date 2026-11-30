//! Kernel D — Exact Policy Math for Desired-State Planning
//! (`openspec/changes/declarative-desired-state/design.md` §5.6).
//!
//! Mirrors `crates/hpm-kernel/src/policy_math.rs` with exact algorithmic body parity, complete
//! `creusot-contracts 0.8.0` Pearlite contracts (`#[ensures]`, `#[invariant]`, `#[variant]`,
//! `#[logic(open)]`) and ZERO `#[trusted]` escapes.

use creusot_contracts::prelude::*;

use crate::kernel_a_fixed_point_guards::{
    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,
};
use crate::kernel_b_allocation_nav::{pro_rata_allocate_u128, verify_claim_attribution};

/// Outcome of validating explicit allocation amounts against their total before binding.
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

/// Unbounded mathematical sum of `values`: Kernel B's `sum_seq`, re-exposed here because
/// `#[logic]` items are erased on stable, so a `use` of them would not resolve there.
#[logic(open)]
pub fn sum_seq(values: Seq<u128>) -> Int {
    pearlite! { crate::kernel_b_allocation_nav::sum_seq(values) }
}

/// Every entry of `values` is non-zero.
#[logic(open)]
pub fn all_positive(values: Seq<u128>) -> bool {
    pearlite! { forall<k: Int> 0 <= k && k < values.len() ==> values[k]@ > 0 }
}

/// `share` is the floor of `total · weight / weight_sum`.
#[logic(open)]
pub fn is_floor_share(total: Int, weight: Int, weight_sum: Int, share: Int) -> bool {
    pearlite! {
        share * weight_sum <= total * weight && total * weight < (share + 1) * weight_sum
    }
}

/// Compares exact 256-bit unsigned values: `(a_hi, a_lo) <= (b_hi, b_lo)`.
///
/// Mirror image of the private `ge_u256_pair` of Kernel A's guards: `le(a, b) == ge(b, a)`.
#[ensures(result == (
    crate::kernel_a_fixed_point_guards::u256_pair_val(a)
        <= crate::kernel_a_fixed_point_guards::u256_pair_val(b)
))]
#[inline]
const fn le_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 < b.0 || (a.0 == b.0 && a.1 <= b.1)
}

/// Exact sum `a + b` as a 256-bit `(hi, lo)` pair with `hi ∈ {0, 1}`.
#[ensures(crate::kernel_a_fixed_point_guards::u256_pair_val(result) == a@ + b@)]
#[ensures(result.0@ <= 1)]
#[inline]
const fn add_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let (lo, carried) = a.overflowing_add(b);
    let hi: u128 = if carried { 1 } else { 0 };
    (hi, lo)
}

/// Returns `true` iff some entry of `values` is zero.
#[ensures(result == !all_positive(values@))]
fn contains_zero_u128(values: &[u128]) -> bool {
    let mut i: usize = 0;

    #[invariant(i@ <= values@.len())]
    #[invariant(all_positive(values@.subsequence(0, i@)))]
    #[variant(values@.len() - i@)]
    while i < values.len() {
        let Some(&value) = values.get(i) else {
            return false;
        };
        if value == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Splits `total` exactly across positive `weights`: floor shares for every entry but the last,
/// which also receives the remainder (`< weights.len()`), so `Σ out == total`. Only entries
/// `0..n − 1` can show a zero floor share; the remainder can lift the last one.
#[ensures((^out)@.len() == out@.len())]
#[ensures(match result {
    Ok(()) =>
        weights@.len() > 0
        && weights@.len() == out@.len()
        && all_positive(weights@)
        && sum_seq(weights@) <= u128::MAX@
        && sum_seq((^out)@) == total@
        && (forall<k: Int> 0 <= k && k < weights@.len() - 1 ==>
            is_floor_share(total@, weights@[k]@, sum_seq(weights@), (^out)@[k]@))
        && (exists<r: Int> 0 <= r && r < weights@.len()
            && is_floor_share(
                total@,
                weights@[weights@.len() - 1]@,
                sum_seq(weights@),
                (^out)@[weights@.len() - 1]@ - r
            )),
    Err(KernelMathError::InvalidInput) =>
        weights@.len() == 0 || weights@.len() != out@.len() || !all_positive(weights@),
    Err(KernelMathError::Overflow) => sum_seq(weights@) > u128::MAX@,
    Err(_) => false,
})]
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
#[ensures((result == ExactAllocationCheck::Exact) == (
    amounts@.len() > 0
    && amounts@.len() <= max_entries@
    && all_positive(amounts@)
    && sum_seq(amounts@) == total@
))]
#[ensures(match result {
    ExactAllocationCheck::Exact => true,
    ExactAllocationCheck::Empty => amounts@.len() == 0,
    ExactAllocationCheck::TooManyEntries => amounts@.len() > max_entries@,
    ExactAllocationCheck::ZeroEntry =>
        amounts@.len() > 0 && amounts@.len() <= max_entries@ && !all_positive(amounts@),
    ExactAllocationCheck::SumMismatch =>
        amounts@.len() > 0
        && amounts@.len() <= max_entries@
        && all_positive(amounts@)
        && sum_seq(amounts@) <= u128::MAX@
        && sum_seq(amounts@) != total@,
    ExactAllocationCheck::Overflow =>
        amounts@.len() > 0
        && amounts@.len() <= max_entries@
        && all_positive(amounts@)
        && sum_seq(amounts@) > u128::MAX@,
})]
#[ensures((
    amounts@.len() > 0
    && amounts@.len() <= max_entries@
    && all_positive(amounts@)
    && sum_seq(amounts@) > u128::MAX@
) ==> result == ExactAllocationCheck::Overflow)]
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
#[ensures(tolerance_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(tolerance_bps@ <= BPS_DENOMINATOR@ ==> result == Ok(
    observed@.abs_diff(target@) * BPS_DENOMINATOR@ > target@ * tolerance_bps@
    && observed@.abs_diff(target@) >= min_change@
))]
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

/// Whether `amount` is `share_bps` of `total` within `tolerance_bps`:
/// `|amount · 10⁴ − total · share_bps| <= total · tolerance_bps`, evaluated as the closed band
/// `total · (share − tol)⁺ <= amount · 10⁴ <= total · (share + tol)`.
#[ensures((share_bps@ > BPS_DENOMINATOR@ || tolerance_bps@ > BPS_DENOMINATOR@)
    ==> result == Err(KernelMathError::InvalidBps))]
#[ensures((share_bps@ <= BPS_DENOMINATOR@ && tolerance_bps@ <= BPS_DENOMINATOR@) ==> result == Ok(
    (amount@ * BPS_DENOMINATOR@).abs_diff(total@ * share_bps@) <= total@ * tolerance_bps@
))]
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

/// Checks one bucket round: every unit `received` was either moved or carried, exactly:
/// `received == Σ moved + carried` (`INV-POL-02`).
#[ensures((result == Ok(())) == (sum_seq(moved@) + carried@ == received@))]
#[ensures(match result {
    Ok(()) => sum_seq(moved@) + carried@ == received@,
    Err(KernelMathError::Overflow) => sum_seq(moved@) > u128::MAX@,
    Err(KernelMathError::Underflow) =>
        sum_seq(moved@) <= u128::MAX@ && sum_seq(moved@) > received@,
    Err(KernelMathError::InvalidInput) =>
        sum_seq(moved@) <= received@ && sum_seq(moved@) + carried@ != received@,
    Err(_) => false,
})]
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

/// Evaluates a cooldown gate: `Open` iff `now_secs >= last_secs + cooldown_secs`, otherwise
/// `Deferred` with the earliest opening time `last_secs + cooldown_secs`.
#[ensures(last_secs@ + cooldown_secs@ <= u64::MAX@
    ==> (result == Ok(TimeGate::Open)) == (now_secs@ >= last_secs@ + cooldown_secs@))]
#[ensures(match result {
    Ok(TimeGate::Open) => last_secs@ + cooldown_secs@ <= now_secs@,
    Ok(TimeGate::Deferred { earliest_secs }) =>
        earliest_secs@ == last_secs@ + cooldown_secs@ && earliest_secs@ > now_secs@,
    Err(KernelMathError::Overflow) => last_secs@ + cooldown_secs@ > u64::MAX@,
    Err(_) => false,
})]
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
#[ensures(max_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(max_bps@ <= BPS_DENOMINATOR@ ==> result == Ok(
    cost_base@ * BPS_DENOMINATOR@ <= value_base@ * max_bps@
))]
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
/// `⌈cost · 10⁴ / max_bps⌉`, and `0` at zero cost. `Overflow` means no `u128` value is economic
/// (the minimum exceeds `u128::MAX`, or `max_bps == 0` with a positive cost), so the function is
/// the exact dual of `fee_drag_within_bps` for every valid `max_bps` (VC-D09).
#[ensures(match result {
    Ok(minimum) =>
        max_bps@ <= BPS_DENOMINATOR@
        && ((cost_base@ == 0 && minimum@ == 0)
            || crate::kernel_a_fixed_point_guards::mul_div_bounds(
                cost_base@ * BPS_DENOMINATOR@,
                max_bps@,
                minimum@,
                Rounding::Up
            )),
    Err(KernelMathError::InvalidBps) => max_bps@ > BPS_DENOMINATOR@,
    Err(KernelMathError::Overflow) =>
        max_bps@ <= BPS_DENOMINATOR@
        && cost_base@ > 0
        && cost_base@ * BPS_DENOMINATOR@ > u128::MAX@ * max_bps@,
    Err(_) => false,
})]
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

/// Second-order optimal compounding threshold: `accrued² >= cost · (2 · principal + cost)`,
/// evaluated over exact 256-bit limb pairs; a right side beyond 256 bits gives `false`, which is
/// exact because `accrued² < 2²⁵⁶`. At zero cost it holds for every reward, zero included.
#[ensures(result == (
    accrued_base@ * accrued_base@ >= cost_base@ * (2 * principal_base@ + cost_base@)
))]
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

//! Kernel D — Exact Policy Math for Desired-State Planning (`design.md` §5.6).
//!
//! Mirrors `crates/hpm-kernel/src/policy_math.rs` with exact algorithmic body parity, complete
//! `creusot-contracts 0.8.0` Pearlite contracts (`#[ensures]`, `#[invariant]`, `#[variant]`,
//! `#[logic(open)]`) and ZERO `#[trusted]` escapes.

use creusot_contracts::prelude::*;

use crate::kernel_a_fixed_point_guards::KernelMathError;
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
    /// The amounts do not sum to the total.
    SumMismatch,
    /// The sum of the amounts exceeds `u128::MAX`, so it cannot equal any total.
    Overflow,
}

/// Unbounded mathematical sum of `values` (Kernel B's `sum_seq`).
#[logic(open)]
pub fn seq_sum(values: Seq<u128>) -> Int {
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
/// which also receives the remainder (`< weights.len()`), so `Σ out == total`.
#[ensures((^out)@.len() == out@.len())]
#[ensures(match result {
    Ok(()) =>
        weights@.len() > 0
        && weights@.len() == out@.len()
        && all_positive(weights@)
        && seq_sum(weights@) <= u128::MAX@
        && seq_sum((^out)@) == total@
        && (forall<k: Int> 0 <= k && k < weights@.len() - 1 ==>
            is_floor_share(total@, weights@[k]@, seq_sum(weights@), (^out)@[k]@))
        && (exists<r: Int> 0 <= r && r < weights@.len()
            && is_floor_share(
                total@,
                weights@[weights@.len() - 1]@,
                seq_sum(weights@),
                (^out)@[weights@.len() - 1]@ - r,
            )),
    Err(KernelMathError::InvalidInput) =>
        weights@.len() == 0 || weights@.len() != out@.len() || !all_positive(weights@),
    Err(KernelMathError::Overflow) => seq_sum(weights@) > u128::MAX@,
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
    && seq_sum(amounts@) == total@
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
        && seq_sum(amounts@) != total@,
    ExactAllocationCheck::Overflow =>
        amounts@.len() > 0
        && amounts@.len() <= max_entries@
        && all_positive(amounts@)
        && seq_sum(amounts@) > u128::MAX@,
})]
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
        Ok(residual) => {
            if residual == 0 {
                ExactAllocationCheck::Exact
            } else {
                ExactAllocationCheck::SumMismatch
            }
        }
        Err(KernelMathError::Overflow) => ExactAllocationCheck::Overflow,
        Err(_) => ExactAllocationCheck::SumMismatch,
    }
}

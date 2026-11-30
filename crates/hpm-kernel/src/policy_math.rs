//! Kernel D: exact policy math for desired-state planning (`design.md` §5.6).
//!
//! Pure, allocation-free `u128` predicates and splits that the planner's diff and policy
//! evaluation build on:
//!
//! - [`split_exact_u128`] turns positive weights into exact amounts (floors, remainder to the last
//!   entry), and [`check_exact_allocation`] validates explicit amounts before they are bound.
//!
//! Every function is a free function over `u64`/`u128` with a canonical loop shape, mirrored with
//! Pearlite contracts in `verification/creusot/src/kernel_d_policy_math.rs` and proven in
//! `verification/smt/kernel_d_policy_math.smt2`.

use crate::allocation_and_rewrites::{pro_rata_allocate_u128, verify_claim_attribution};
use crate::fixed_point::KernelMathError;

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
    /// The amounts do not sum to the total.
    SumMismatch,
    /// The sum of the amounts exceeds `u128::MAX`, so it cannot equal any total.
    Overflow,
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

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use proptest::collection::vec as prop_vec;
    use proptest::prelude::{
        ProptestConfig, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::reference::U512;
    use super::{ExactAllocationCheck, KernelMathError, check_exact_allocation, split_exact_u128};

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
    fn policy_math_split_exact_example_vectors_sum_to_total() {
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
    fn policy_math_split_exact_rejects_bad_weights() {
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
    fn policy_math_exact_allocation_accepts_example_vectors() {
        for amounts in SHARE_VECTORS {
            assert_eq!(
                check_exact_allocation(10_000, amounts, MAX_ENTRIES),
                ExactAllocationCheck::Exact,
                "{amounts:?}"
            );
        }
    }

    #[test]
    fn policy_math_exact_allocation_rejects_revert_cases() {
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

    /// Positive weights whose sum cannot overflow (at most 24 entries below `2^100`), mixed with
    /// small basis-point weights.
    fn positive_weights() -> impl Strategy<Value = Vec<u128>> {
        prop_vec(1u128..=(1u128 << 100), 1..=24)
    }

    fn bps_weights() -> impl Strategy<Value = Vec<u128>> {
        prop_vec(1u128..=10_000, 1..=20)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn policy_math_prop_split_exact_conserves_floors_and_remainder(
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
        fn policy_math_prop_split_exact_then_check_is_exact(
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
        fn policy_math_prop_exact_allocation_matches_reference(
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
    }
}

/// Independent 512-bit reference arithmetic for the property tests of this module.
#[cfg(test)]
mod reference {
    use core::cmp::Ordering;

    /// Little-endian 512-bit unsigned integer; operations truncate at 512 bits, which no test
    /// input reaches.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct U512([u64; 8]);

    /// Splits `value` into its low and high 64-bit halves.
    fn halves(value: u128) -> (u64, u64) {
        let low = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(u64::MAX);
        let high = u64::try_from(value >> 64).unwrap_or(u64::MAX);
        (low, high)
    }

    impl From<u128> for U512 {
        fn from(value: u128) -> Self {
            let (low, high) = halves(value);
            Self([low, high, 0, 0, 0, 0, 0, 0])
        }
    }

    impl U512 {
        /// Exact sum (mod `2^512`).
        pub(super) fn add(self, rhs: Self) -> Self {
            let mut limbs = [0u64; 8];
            let mut carry = 0u128;
            for ((slot, &a), &b) in limbs.iter_mut().zip(&self.0).zip(&rhs.0) {
                let wide = u128::from(a)
                    .wrapping_add(u128::from(b))
                    .wrapping_add(carry);
                let (low, high) = halves(wide);
                *slot = low;
                carry = u128::from(high);
            }
            Self(limbs)
        }

        /// Exact difference, or `None` if `rhs > self`.
        pub(super) fn checked_sub(self, rhs: Self) -> Option<Self> {
            if rhs > self {
                return None;
            }
            let mut limbs = [0u64; 8];
            let mut borrow = false;
            for ((slot, &a), &b) in limbs.iter_mut().zip(&self.0).zip(&rhs.0) {
                let (partial, borrow_a) = a.overflowing_sub(b);
                let (limb, borrow_b) = partial.overflowing_sub(u64::from(borrow));
                *slot = limb;
                borrow = borrow_a || borrow_b;
            }
            Some(Self(limbs))
        }

        /// Exact product (mod `2^512`), schoolbook over 64-bit limbs.
        pub(super) fn mul(self, rhs: Self) -> Self {
            let mut limbs = [0u64; 8];
            for (i, &a) in self.0.iter().enumerate() {
                let mut carry = 0u128;
                for (slot, &b) in limbs.iter_mut().skip(i).zip(&rhs.0) {
                    // a·b + slot + carry < 2^128 because every term is below 2^64 · 2^64.
                    let wide = u128::from(a)
                        .wrapping_mul(u128::from(b))
                        .wrapping_add(u128::from(*slot))
                        .wrapping_add(carry);
                    let (low, high) = halves(wide);
                    *slot = low;
                    carry = u128::from(high);
                }
            }
            Self(limbs)
        }
    }

    impl Ord for U512 {
        fn cmp(&self, other: &Self) -> Ordering {
            self.0.iter().rev().cmp(other.0.iter().rev())
        }
    }

    impl PartialOrd for U512 {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }

    #[test]
    fn policy_math_reference_u512_arithmetic() {
        let max = U512::from(u128::MAX);
        let one = U512::from(1);
        // (2^128 − 1)² = 2^256 − 2^129 + 1.
        let square = max.mul(max);
        assert_eq!(square, U512([1, 0, u64::MAX - 1, u64::MAX, 0, 0, 0, 0]));
        assert_eq!(max.add(one), U512([0, 0, 1, 0, 0, 0, 0, 0]));
        assert_eq!(max.add(one).checked_sub(one), Some(max));
        assert_eq!(one.checked_sub(max), None);
        assert!(square > max && one < max);
    }
}

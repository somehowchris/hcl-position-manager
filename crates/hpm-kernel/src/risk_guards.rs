//! Zero-truncation cross-multiplied slippage, scam/drain, spread, and health-factor guards.
//!
//! Every guard avoids integer-division truncation bypasses by comparing exact wide cross-products
//! (`loss * 10_000 > pre * max_bps`), guaranteeing an attacker cannot sneak fractional basis points
//! past a risk mandate.

use crate::fixed_point::{
    BPS_DENOMINATOR, KernelMathError, Rounding, checked_mul_div_u128, mul_u128_wide,
};

/// Compares exact 256-bit unsigned values `(a_hi, a_lo)` and `(b_hi, b_lo)`.
#[inline]
const fn gt_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 > b.1)
}

/// Compares `(a_hi, a_lo) >= (b_hi, b_lo)`.
#[inline]
const fn ge_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 >= b.1)
}

/// Exact cross-multiplied scam/drain check over `u64` base-currency balances.
///
/// Returns `Ok(true)` (BREACH / BLOCK) iff `post_base < pre_base` AND
/// `(pre_base - post_base) * 10_000 > pre_base * max_drain_bps`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_drain_bps > 10_000`.
pub fn exceeds_drain_guard(
    pre_base: u64,
    post_base: u64,
    max_drain_bps: u32,
) -> Result<bool, KernelMathError> {
    if max_drain_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if post_base >= pre_base {
        return Ok(false);
    }
    let loss = u128::from(pre_base.wrapping_sub(post_base));
    let lhs = loss.wrapping_mul(u128::from(BPS_DENOMINATOR));
    let rhs = u128::from(pre_base).wrapping_mul(u128::from(max_drain_bps));
    Ok(lhs > rhs)
}

/// Exact cross-multiplied scam/drain check over `u128` base-currency balances using exact 256-bit
/// products (zero truncation bypass, zero overflow).
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_drain_bps > 10_000`.
pub fn exceeds_drain_guard_u128(
    pre_base: u128,
    post_base: u128,
    max_drain_bps: u32,
) -> Result<bool, KernelMathError> {
    if max_drain_bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    if post_base >= pre_base {
        return Ok(false);
    }
    let loss = pre_base.wrapping_sub(post_base);
    let lhs = mul_u128_wide(loss, u128::from(BPS_DENOMINATOR));
    let rhs = mul_u128_wide(pre_base, u128::from(max_drain_bps));
    Ok(gt_u256_pair(lhs, rhs))
}

/// Exact cross-multiplied slippage guard over `u128` expected vs. actual output amounts.
///
/// Returns `Ok(true)` (BREACH) iff `actual_out < expected_out` AND
/// `(expected_out - actual_out) * 10_000 > expected_out * max_slippage_bps`.
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `max_slippage_bps > 10_000`.
pub fn exceeds_slippage_guard_u128(
    expected_out: u128,
    actual_out: u128,
    max_slippage_bps: u32,
) -> Result<bool, KernelMathError> {
    exceeds_drain_guard_u128(expected_out, actual_out, max_slippage_bps)
}

/// Computes the dual-valuation market inefficiency / exit-friction spread in basis points,
/// rounded conservatively [`Rounding::Up`]:
/// `ceil(max(0, onchain_mark - swap_realizable) * 10_000 / onchain_mark)`.
///
/// Returns `Ok(0)` when `swap_realizable >= onchain_mark` or when `onchain_mark == 0` and
/// `swap_realizable == 0`.
///
/// # Errors
///
/// Returns [`KernelMathError::Overflow`] if the basis-point result exceeds `u32::MAX`.
pub fn inefficiency_gap_bps_u128(
    onchain_mark: u128,
    swap_realizable: u128,
) -> Result<u32, KernelMathError> {
    if onchain_mark == 0 || swap_realizable >= onchain_mark {
        return Ok(0);
    }
    let gap = onchain_mark.wrapping_sub(swap_realizable);
    let bps = checked_mul_div_u128(gap, u128::from(BPS_DENOMINATOR), onchain_mark, Rounding::Up)?;
    u32::try_from(bps).map_err(|_| KernelMathError::Overflow)
}

/// Checks whether `collateral / debt >= min_bps / 10_000` using exact 256-bit cross-multiplication.
///
/// Zero debt (`debt == 0`) explicitly returns `Ok(true)` (`Health::NoDebt` — never division by
/// zero or synthetic infinity).
///
/// # Errors
///
/// Infallible for all valid `u128` collateral/debt and `u32` `min_bps`; returns `Result` for
/// signature uniformity across kernel guards.
pub fn health_ratio_ge_bps(
    collateral: u128,
    debt: u128,
    min_bps: u32,
) -> Result<bool, KernelMathError> {
    if debt == 0 {
        return Ok(true);
    }
    let lhs = mul_u128_wide(collateral, u128::from(BPS_DENOMINATOR));
    let rhs = mul_u128_wide(debt, u128::from(min_bps));
    Ok(ge_u256_pair(lhs, rhs))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop_assert_eq, proptest};

    use super::{
        KernelMathError, exceeds_drain_guard, exceeds_drain_guard_u128,
        exceeds_slippage_guard_u128, health_ratio_ge_bps, inefficiency_gap_bps_u128,
    };

    /// The largest `k` with `10_000 * k <= u128::MAX`.
    const MAX_K: u128 = u128::MAX.wrapping_div(10_000);

    /// `value * factor` for `factor <= 10_000 < 2^14`, exact, as a `(high, low)` pair in base
    /// `2^64`. Independent of `mul_u128_wide`: both partial products stay below `2^78`.
    fn scaled_by(value: u128, factor: u32) -> (u128, u128) {
        let factor = u128::from(factor);
        let low = (value & u128::from(u64::MAX)).wrapping_mul(factor);
        let high = (value >> 64).wrapping_mul(factor).wrapping_add(low >> 64);
        (high, low & u128::from(u64::MAX))
    }

    /// The drain guard's definition in exact arithmetic:
    /// `post < pre && (pre - post) * 10_000 > pre * max_bps`.
    fn drain_reference(pre: u128, post: u128, max_bps: u32) -> bool {
        post < pre && scaled_by(pre.wrapping_sub(post), 10_000) > scaled_by(pre, max_bps)
    }

    #[test]
    fn drain_guard_catches_fractional_bps_without_truncation_bypass() {
        // pre = 100_000, max_drain = 75 bps -> exact allowed loss = 750.
        // Loss of 750 is within bound (false); loss of 751 is 75.1 bps -> BREACH (true)!
        // A broken truncated division `(751 * 10_000) / 100_000 == 75` would miss this!
        assert_eq!(exceeds_drain_guard(100_000, 99_250, 75), Ok(false));
        assert_eq!(exceeds_drain_guard(100_000, 99_249, 75), Ok(true));
        assert_eq!(exceeds_drain_guard(100_000, 105_000, 75), Ok(false));
        assert_eq!(
            exceeds_drain_guard(100_000, 99_000, 10_001),
            Err(KernelMathError::InvalidBps)
        );
    }

    #[test]
    fn drain_and_slippage_u128_high_values_no_overflow() {
        let pre = u128::MAX;
        let post = u128::MAX - 1;
        // 1 wei loss at max u128 vs 0 bps cap -> breach!
        assert_eq!(exceeds_drain_guard_u128(pre, post, 0), Ok(true));
        // 1 wei loss vs 1 bps cap -> safe!
        assert_eq!(exceeds_slippage_guard_u128(pre, post, 1), Ok(false));
    }

    #[test]
    fn drain_and_slippage_u128_boundary_is_not_a_breach() {
        // A loss of exactly `max_bps` (loss * 10_000 == pre * max_bps) is within the guard; one
        // more unit of loss breaches it. A `>=` comparison would block the boundary itself.
        assert_eq!(exceeds_drain_guard_u128(10_000, 9_999, 1), Ok(false));
        assert_eq!(exceeds_drain_guard_u128(10_000, 9_998, 1), Ok(true));
        assert_eq!(exceeds_slippage_guard_u128(10_000, 9_999, 1), Ok(false));
        assert_eq!(exceeds_slippage_guard_u128(10_000, 9_998, 1), Ok(true));
        assert_eq!(exceeds_drain_guard(10_000, 9_999, 1), Ok(false));
        assert_eq!(exceeds_drain_guard(10_000, 9_998, 1), Ok(true));
        // The same boundary where both products need the high limb.
        let k = MAX_K;
        let pre = k.checked_mul(10_000).unwrap();
        let post = pre.checked_sub(k.checked_mul(75).unwrap()).unwrap();
        assert_eq!(exceeds_drain_guard_u128(pre, post, 75), Ok(false));
        assert_eq!(
            exceeds_drain_guard_u128(pre, post.checked_sub(1).unwrap(), 75),
            Ok(true)
        );
        // Losing everything at a 100 % cap is the boundary, never a breach.
        assert_eq!(exceeds_drain_guard_u128(u128::MAX, 0, 10_000), Ok(false));
        assert_eq!(exceeds_slippage_guard_u128(u128::MAX, 0, 10_000), Ok(false));
    }

    #[test]
    fn inefficiency_spread_rounds_up_conservatively() {
        // 100_000 mark vs 91_200 unwind => 8_800 / 100_000 => exactly 880 bps.
        assert_eq!(inefficiency_gap_bps_u128(100_000, 91_200), Ok(880));
        // 1 wei gap out of 100_000 rounds conservatively UP to 1 bps.
        assert_eq!(inefficiency_gap_bps_u128(100_000, 99_999), Ok(1));
        assert_eq!(inefficiency_gap_bps_u128(100_000, 100_000), Ok(0));
        assert_eq!(inefficiency_gap_bps_u128(100_000, 101_000), Ok(0));
    }

    #[test]
    fn health_ratio_no_debt_and_boundary() {
        assert_eq!(health_ratio_ge_bps(0, 0, 15_000), Ok(true));
        assert_eq!(health_ratio_ge_bps(150, 100, 15_000), Ok(true));
        assert_eq!(health_ratio_ge_bps(149, 100, 15_000), Ok(false));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        #[test]
        fn prop_drain_and_slippage_guards_match_exact_reference(
            pre in any::<u128>(),
            post in any::<u128>(),
            pre_u64 in any::<u64>(),
            post_u64 in any::<u64>(),
            max_bps in 0u32..=10_000,
        ) {
            let expected = Ok(drain_reference(pre, post, max_bps));
            prop_assert_eq!(exceeds_drain_guard_u128(pre, post, max_bps), expected);
            prop_assert_eq!(exceeds_slippage_guard_u128(pre, post, max_bps), expected);
            prop_assert_eq!(
                exceeds_drain_guard(pre_u64, post_u64, max_bps),
                Ok(drain_reference(u128::from(pre_u64), u128::from(post_u64), max_bps))
            );
        }

        #[test]
        fn prop_drain_and_slippage_boundary_is_strict(
            k in 1u128..=MAX_K,
            max_bps in 0u32..=10_000,
        ) {
            // `pre = 10_000 * k` and `loss = k * max_bps` put `loss * 10_000` exactly on
            // `pre * max_bps`: not a breach; one more unit of loss is.
            let pre = k.checked_mul(10_000).unwrap();
            let post = pre.checked_sub(k.checked_mul(u128::from(max_bps)).unwrap()).unwrap();
            prop_assert_eq!(exceeds_drain_guard_u128(pre, post, max_bps), Ok(false));
            prop_assert_eq!(exceeds_slippage_guard_u128(pre, post, max_bps), Ok(false));
            if let Some(below) = post.checked_sub(1) {
                prop_assert_eq!(exceeds_drain_guard_u128(pre, below, max_bps), Ok(true));
                prop_assert_eq!(exceeds_slippage_guard_u128(pre, below, max_bps), Ok(true));
            }
        }
    }
}

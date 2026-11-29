//! Kernel A — Fixed-Point `mul_div` (`u64` / `u128`) & Zero-Truncation Risk Guards (`SPEC-04 §5`).
//!
//! Mirrors `crates/hpm-kernel/src/fixed_point.rs` and `crates/hpm-kernel/src/risk_guards.rs`
//! with exact algorithmic body parity (including normalized 2-digit base-`2^64` Knuth Algorithm D
//! in `div_u256_by_u128_unchecked_bounds` + `div_step_knuth`), complete `creusot-contracts 0.8.0`
//! Pearlite contracts (`#[requires]`, `#[ensures]`, `#[invariant]`, `#[variant]`, `#[logic(open)]`),
//! and ZERO `#[trusted]` escapes (`ACCT-004`).

use creusot_contracts::prelude::*;

/// Basis-point denominator (`10_000` bps = `100%`).
pub const BPS_DENOMINATOR: u32 = 10_000;

/// Explicit rounding direction required on every fixed-point division.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounding {
    /// Round toward zero (conservative for payouts and realizable valuations).
    Down,
    /// Round away from zero (conservative for costs, liabilities, and loss bounds).
    Up,
}

/// Pure, allocation-free kernel error taxonomy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelMathError {
    /// Attempted division or modulo by zero.
    DivisionByZero,
    /// Exact mathematical result exceeded the target integer bit width.
    Overflow,
    /// Exact mathematical subtraction or conservation check went negative.
    Underflow,
    /// Basis-point fraction exceeded `BPS_DENOMINATOR` (`10_000`).
    InvalidBps,
    /// Structural precondition failure (e.g., mismatched slice lengths or conservation mismatch).
    InvalidInput,
}

/// Logical constant `2^63` (MSB threshold for normalized Knuth 64-bit divisor limb).
#[logic(open)]
pub fn pow2_63() -> Int {
    pearlite! { 9223372036854775808 }
}

/// Logical constant `2^64`.
#[logic(open)]
pub fn pow2_64() -> Int {
    pearlite! { 18446744073709551616 }
}

/// Logical constant `2^128`.
#[logic(open)]
pub fn pow2_128() -> Int {
    pearlite! { pow2_64() * pow2_64() }
}

/// Exact unbounded mathematical value of a 256-bit `(hi, lo)` pair: `hi * 2^128 + lo`.
#[logic(open)]
pub fn u256_pair_val(pair: (u128, u128)) -> Int {
    pearlite! { pair.0@ * pow2_128() + pair.1@ }
}

/// Exact mathematical value of `a * b` checked against floor/ceil inequalities.
#[logic(open)]
pub fn mul_div_bounds(num: Int, den: Int, q: Int, rounding: Rounding) -> bool {
    pearlite! {
        den > 0 && match rounding {
            Rounding::Down => q * den <= num && num < (q + 1) * den,
            Rounding::Up => (q == 0 && num == 0)
                || ((q - 1) * den < num && num <= q * den),
        }
    }
}

/// Exact checked `a * b / d` over `u64` using an exact `u128` intermediate (`DEF-LS-01`).
#[ensures(d@ == 0 ==> result == Err(KernelMathError::DivisionByZero))]
#[ensures(match result {
    Ok(q) => mul_div_bounds(a@ * b@, d@, q@, rounding),
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && match rounding {
        Rounding::Down => a@ * b@ >= (u64::MAX@ + 1) * d@,
        Rounding::Up => a@ * b@ > u64::MAX@ * d@,
    },
    Err(_) => false,
})]
pub fn checked_mul_div_u64(
    a: u64,
    b: u64,
    d: u64,
    rounding: Rounding,
) -> Result<u64, KernelMathError> {
    if d == 0 {
        return Err(KernelMathError::DivisionByZero);
    }
    let prod = u128::from(a).wrapping_mul(u128::from(b));
    let den = u128::from(d);
    let q = prod
        .checked_div(den)
        .ok_or(KernelMathError::DivisionByZero)?;
    let rem = prod
        .checked_rem(den)
        .ok_or(KernelMathError::DivisionByZero)?;
    let rounded = match rounding {
        Rounding::Down => q,
        Rounding::Up => {
            if rem == 0 {
                q
            } else {
                q.checked_add(1).ok_or(KernelMathError::Overflow)?
            }
        }
    };
    u64::try_from(rounded).map_err(|_| KernelMathError::Overflow)
}

/// Floor-rounded `a * b / d` over `u64`.
#[ensures(match result {
    Ok(q) => d@ > 0 && q@ * d@ <= a@ * b@ && a@ * b@ < (q@ + 1) * d@,
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && a@ * b@ >= (u64::MAX@ + 1) * d@,
    Err(_) => false,
})]
pub fn mul_div_floor_u64(a: u64, b: u64, d: u64) -> Result<u64, KernelMathError> {
    checked_mul_div_u64(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)` over `u64` (`DEF-LS-01`).
#[ensures(match result {
    Ok(q) => d@ > 0 && ((q@ == 0 && a@ * b@ == 0) || ((q@ - 1) * d@ < a@ * b@ && a@ * b@ <= q@ * d@)),
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && a@ * b@ > u64::MAX@ * d@,
    Err(_) => false,
})]
pub fn mul_div_ceil_u64(a: u64, b: u64, d: u64) -> Result<u64, KernelMathError> {
    checked_mul_div_u64(a, b, d, Rounding::Up)
}

/// Exact wide product `a * b` returning `(hi, lo)` such that `hi * 2^128 + lo == a * b`.
#[ensures(u256_pair_val(result) == a@ * b@)]
#[inline]
pub(crate) const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    const LO_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    let a_lo = a & LO_MASK;
    let a_hi = a >> 64;
    let b_lo = b & LO_MASK;
    let b_hi = b >> 64;

    let ll = a_lo.wrapping_mul(b_lo);
    let lh = a_lo.wrapping_mul(b_hi);
    let hl = a_hi.wrapping_mul(b_lo);
    let hh = a_hi.wrapping_mul(b_hi);

    let (mid1, c1) = lh.overflowing_add(ll >> 64);
    let (mid, c2) = mid1.overflowing_add(hl);
    let lo = (ll & LO_MASK) | (mid << 64);
    let carry1: u128 = if c1 { 1 } else { 0 };
    let carry2: u128 = if c2 { 1 } else { 0 };
    let carry_hi = (carry1 << 64).wrapping_add(carry2 << 64);
    let hi = hh.wrapping_add(mid >> 64).wrapping_add(carry_hi);
    (hi, lo)
}

/// Divides exact 256-bit `(hi, lo)` by `d` assuming `d > 0` and `hi < d`.
///
/// Exact mirror of production's normalized 2-digit base-`2^64` Knuth Algorithm D
/// (`crates/hpm-kernel/src/fixed_point.rs:149-191`), with ZERO `#[trusted]` escapes.
#[requires(d@ > 0)]
#[requires(hi@ < d@)]
#[ensures(result.0@ * d@ + result.1@ == hi@ * pow2_128() + lo@)]
#[ensures(0 <= result.1@ && result.1@ < d@)]
#[inline]
fn div_u256_by_u128_unchecked_bounds(hi: u128, lo: u128, d: u128) -> (u128, u128) {
    const BASE64_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    if hi == 0 {
        let quot = lo.checked_div(d).unwrap_or(0);
        let rem = lo.checked_rem(d).unwrap_or(0);
        return (quot, rem);
    }

    let shift = d.leading_zeros();
    let norm_div = d.wrapping_shl(shift);
    let (top_word, low_word) = if shift == 0 {
        (hi, lo)
    } else {
        let inv_shift = 128u32.wrapping_sub(shift);
        (
            hi.wrapping_shl(shift) | lo.wrapping_shr(inv_shift),
            lo.wrapping_shl(shift),
        )
    };

    let div_hi = norm_div >> 64;
    let div_lo = norm_div & BASE64_MASK;
    let mid_half = low_word >> 64;
    let low_half = low_word & BASE64_MASK;

    let (quot_hi, _) = div_step_knuth(top_word, mid_half, div_hi, div_lo);
    let rem_after_hi = (top_word << 64)
        .wrapping_add(mid_half)
        .wrapping_sub(quot_hi.wrapping_mul(norm_div));

    let (quot_lo, _) = div_step_knuth(rem_after_hi, low_half, div_hi, div_lo);
    let rem_norm = (rem_after_hi << 64)
        .wrapping_add(low_half)
        .wrapping_sub(quot_lo.wrapping_mul(norm_div));

    let quot = (quot_hi << 64) | quot_lo;
    let rem = rem_norm.wrapping_shr(shift);
    (quot, rem)
}

/// One Knuth Algorithm D base-`2^64` division step computing `(q_digit, rhat)`.
///
/// Exact mirror of `crates/hpm-kernel/src/fixed_point.rs:195-209`.
/// Knuth TAOCP Vol. 2 Theorem B guarantees the correction loop executes at most 2 times
/// and returns the exact 64-bit Euclidean quotient digit `0 <= q < 2^64`.
#[requires(d1@ >= pow2_63() && d1@ < pow2_64())]
#[requires(d0@ < pow2_64())]
#[requires(u_lo@ < pow2_64())]
#[requires(u_hi@ < d1@ * pow2_64() + d0@)]
#[ensures(result.0@ < pow2_64())]
#[ensures(result.0@ * (d1@ * pow2_64() + d0@) <= u_hi@ * pow2_64() + u_lo@)]
#[ensures(u_hi@ * pow2_64() + u_lo@ < (result.0@ + 1) * (d1@ * pow2_64() + d0@))]
#[inline]
fn div_step_knuth(u_hi: u128, u_lo: u128, d1: u128, d0: u128) -> (u128, u128) {
    const BASE: u128 = 1u128 << 64;
    let mut q = u_hi.checked_div(d1).unwrap_or(BASE.wrapping_sub(1));
    let mut rhat = u_hi.checked_rem(d1).unwrap_or(0);

    #[invariant(q@ * d1@ + rhat@ == u_hi@)]
    #[invariant(rhat@ < pow2_64())]
    #[invariant(q@ <= pow2_64() + 1)]
    #[invariant((q@ + 1) * (d1@ * pow2_64() + d0@) > u_hi@ * pow2_64() + u_lo@)]
    #[variant(q@)]
    while q >= BASE || q.wrapping_mul(d0) > (rhat << 64).wrapping_add(u_lo) {
        q = q.wrapping_sub(1);
        let (next_rhat, overflow) = rhat.overflowing_add(d1);
        rhat = next_rhat;
        if overflow || rhat >= BASE {
            break;
        }
    }
    (q, rhat)
}

/// Exact checked `a * b / d` over `u128` using an exact 256-bit `(hi, lo)` intermediate.
#[ensures(d@ == 0 ==> result == Err(KernelMathError::DivisionByZero))]
#[ensures(match result {
    Ok(q) => mul_div_bounds(a@ * b@, d@, q@, rounding),
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && match rounding {
        Rounding::Down => a@ * b@ >= pow2_128() * d@,
        Rounding::Up => a@ * b@ > u128::MAX@ * d@,
    },
    Err(_) => false,
})]
pub fn checked_mul_div_u128(
    a: u128,
    b: u128,
    d: u128,
    rounding: Rounding,
) -> Result<u128, KernelMathError> {
    if d == 0 {
        return Err(KernelMathError::DivisionByZero);
    }
    let (hi, lo) = mul_u128_wide(a, b);
    if hi >= d {
        return Err(KernelMathError::Overflow);
    }
    let (q, rem) = div_u256_by_u128_unchecked_bounds(hi, lo, d);
    match rounding {
        Rounding::Down => Ok(q),
        Rounding::Up => {
            if rem == 0 {
                Ok(q)
            } else {
                q.checked_add(1).ok_or(KernelMathError::Overflow)
            }
        }
    }
}

/// Floor-rounded `a * b / d` over `u128`.
#[ensures(match result {
    Ok(q) => d@ > 0 && q@ * d@ <= a@ * b@ && a@ * b@ < (q@ + 1) * d@,
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && a@ * b@ >= pow2_128() * d@,
    Err(_) => false,
})]
pub fn mul_div_floor_u128(a: u128, b: u128, d: u128) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)` over `u128`.
#[ensures(match result {
    Ok(q) => d@ > 0 && ((q@ == 0 && a@ * b@ == 0) || ((q@ - 1) * d@ < a@ * b@ && a@ * b@ <= q@ * d@)),
    Err(KernelMathError::DivisionByZero) => d@ == 0,
    Err(KernelMathError::Overflow) => d@ > 0 && a@ * b@ > u128::MAX@ * d@,
    Err(_) => false,
})]
pub fn mul_div_ceil_u128(a: u128, b: u128, d: u128) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(a, b, d, Rounding::Up)
}

/// Compares exact 256-bit unsigned values `(a_hi, a_lo)` and `(b_hi, b_lo)`.
#[ensures(result == (u256_pair_val(a) > u256_pair_val(b)))]
#[inline]
const fn gt_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 > b.1)
}

/// Compares `(a_hi, a_lo) >= (b_hi, b_lo)`.
#[ensures(result == (u256_pair_val(a) >= u256_pair_val(b)))]
#[inline]
const fn ge_u256_pair(a: (u128, u128), b: (u128, u128)) -> bool {
    a.0 > b.0 || (a.0 == b.0 && a.1 >= b.1)
}

/// Exact cross-multiplied scam/drain check over `u64` base-currency balances (zero truncation).
#[ensures(max_drain_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(max_drain_bps@ <= BPS_DENOMINATOR@ ==> result == Ok(
    post_base@ < pre_base@
    && (pre_base@ - post_base@) * BPS_DENOMINATOR@ > pre_base@ * max_drain_bps@
))]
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
#[ensures(max_drain_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(max_drain_bps@ <= BPS_DENOMINATOR@ ==> result == Ok(
    post_base@ < pre_base@
    && (pre_base@ - post_base@) * BPS_DENOMINATOR@ > pre_base@ * max_drain_bps@
))]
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
#[ensures(max_slippage_bps@ > BPS_DENOMINATOR@ ==> result == Err(KernelMathError::InvalidBps))]
#[ensures(max_slippage_bps@ <= BPS_DENOMINATOR@ ==> result == Ok(
    actual_out@ < expected_out@
    && (expected_out@ - actual_out@) * BPS_DENOMINATOR@ > expected_out@ * max_slippage_bps@
))]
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
#[ensures((onchain_mark@ == 0 || swap_realizable@ >= onchain_mark@) ==> result == Ok(0u32))]
#[ensures((onchain_mark@ > 0 && swap_realizable@ < onchain_mark@) ==> match result {
    Ok(gap_bps) =>
        1 <= gap_bps@
        && gap_bps@ <= BPS_DENOMINATOR@
        && (gap_bps@ - 1) * onchain_mark@ < (onchain_mark@ - swap_realizable@) * BPS_DENOMINATOR@
        && (onchain_mark@ - swap_realizable@) * BPS_DENOMINATOR@ <= gap_bps@ * onchain_mark@,
    Err(_) => false,
})]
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
/// Zero debt (`debt == 0`) explicitly returns `Ok(true)`.
#[ensures(result == Ok(
    debt@ == 0 || collateral@ * BPS_DENOMINATOR@ >= debt@ * min_bps@
))]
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

//! Checked fixed-point `mul_div`, basis-point scaling, and exact GCD routines.
//!
//! All functions operate over unsigned integers with exact wide intermediates (`u128` for `u64`,
//! 256-bit `(hi, lo)` for `u128`, 512-bit `[u64; 8]` for 4-limb `u256`), guaranteeing zero panics,
//! zero silent truncation, and exact `DEF-LS-01` rounding boundaries.

use core::fmt;

/// Basis-point denominator (`10_000` bps = `100%`).
pub const BPS_DENOMINATOR: u32 = 10_000;

/// Little-endian 4-limb unsigned 256-bit integer matching `ruint::Uint<256, 4>::as_limbs()`.
pub type U256Limbs = [u64; 4];

/// Explicit rounding direction required on every fixed-point division.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed mathematical rounding ontology with exactly two directions"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounding {
    /// Round toward zero (conservative for payouts and realizable valuations).
    Down,
    /// Round away from zero (conservative for costs, liabilities, and loss bounds).
    Up,
}

/// Pure, allocation-free kernel error taxonomy.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Creusot-verified kernel error ontology"
)]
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

impl fmt::Display for KernelMathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DivisionByZero => f.write_str("division by zero"),
            Self::Overflow => f.write_str("arithmetic overflow"),
            Self::Underflow => f.write_str("arithmetic underflow"),
            Self::InvalidBps => f.write_str("basis points exceeded 10_000"),
            Self::InvalidInput => f.write_str("invalid kernel input"),
        }
    }
}

/// Exact checked `a * b / d` over `u64` using an exact `u128` intermediate.
///
/// Enforces the exact `DEF-LS-01` boundary:
/// - `Rounding::Down`: returns `Ok(q)` iff `q * d <= a * b < (q + 1) * d` and `q <= u64::MAX`.
/// - `Rounding::Up`: returns `Ok(q)` iff `(q == 0 && a * b == 0) || ((q - 1) * d < a * b <= q * d)`
///   and `q <= u64::MAX`; returns `Err(KernelMathError::Overflow)` iff `a * b > u64::MAX * d`.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if the
/// rounded mathematical quotient exceeds `u64::MAX`.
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
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if the
/// quotient exceeds `u64::MAX`.
pub fn mul_div_floor_u64(a: u64, b: u64, d: u64) -> Result<u64, KernelMathError> {
    checked_mul_div_u64(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)` over `u64`.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if
/// `a * b > u64::MAX * d`.
pub fn mul_div_ceil_u64(a: u64, b: u64, d: u64) -> Result<u64, KernelMathError> {
    checked_mul_div_u64(a, b, d, Rounding::Up)
}

/// Exact wide product `a * b` returning `(hi, lo)` such that `a * b == hi * 2^128 + lo`.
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
/// Returns `(quotient, remainder)` where `quotient * d + remainder == hi * 2^128 + lo` and
/// `0 <= remainder < d`. Uses fast normalized 2-digit base-`2^64` Knuth division.
#[inline]
fn div_u256_by_u128_unchecked_bounds(hi: u128, lo: u128, d: u128) -> (u128, u128) {
    const BASE64_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF;
    if hi == 0 {
        // Fast path: single hardware/compiler u128 division.
        let quot = lo.checked_div(d).unwrap_or(0);
        let rem = lo.checked_rem(d).unwrap_or(0);
        return (quot, rem);
    }

    // Normalize divisor so its MSB is set (shift in 0..128).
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

    // Step 1: high 64-bit quotient digit from (top_word, mid_half) / norm_div.
    let (quot_hi, _) = div_step_knuth(top_word, mid_half, div_hi, div_lo);
    let rem_after_hi = (top_word << 64)
        .wrapping_add(mid_half)
        .wrapping_sub(quot_hi.wrapping_mul(norm_div));

    // Step 2: low 64-bit quotient digit from (rem_after_hi, low_half) / norm_div.
    let (quot_lo, _) = div_step_knuth(rem_after_hi, low_half, div_hi, div_lo);
    let rem_norm = (rem_after_hi << 64)
        .wrapping_add(low_half)
        .wrapping_sub(quot_lo.wrapping_mul(norm_div));

    let quot = (quot_hi << 64) | quot_lo;
    let rem = rem_norm.wrapping_shr(shift);
    (quot, rem)
}

/// One Knuth Algorithm D base-`2^64` division step computing `(q_digit, rhat)`.
#[inline]
fn div_step_knuth(u_hi: u128, u_lo: u128, d1: u128, d0: u128) -> (u128, u128) {
    const BASE: u128 = 1u128 << 64;
    let mut q = u_hi.checked_div(d1).unwrap_or(BASE.wrapping_sub(1));
    let mut rhat = u_hi.checked_rem(d1).unwrap_or(0);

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
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if the
/// rounded mathematical quotient exceeds `u128::MAX`.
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
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if the
/// quotient exceeds `u128::MAX`.
pub fn mul_div_floor_u128(a: u128, b: u128, d: u128) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)` over `u128`.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == 0`, or [`KernelMathError::Overflow`] if
/// `a * b > u128::MAX * d`.
pub fn mul_div_ceil_u128(a: u128, b: u128, d: u128) -> Result<u128, KernelMathError> {
    checked_mul_div_u128(a, b, d, Rounding::Up)
}

/// Compares two little-endian 4-limb 256-bit integers.
#[inline]
const fn cmp_u256(a: U256Limbs, b: U256Limbs) -> core::cmp::Ordering {
    if a[3] != b[3] {
        return if a[3] < b[3] {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        };
    }
    if a[2] != b[2] {
        return if a[2] < b[2] {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        };
    }
    if a[1] != b[1] {
        return if a[1] < b[1] {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        };
    }
    if a[0] < b[0] {
        core::cmp::Ordering::Less
    } else if a[0] > b[0] {
        core::cmp::Ordering::Greater
    } else {
        core::cmp::Ordering::Equal
    }
}

/// Returns `true` iff all 4 limbs are zero.
#[inline]
const fn is_zero_u256(a: U256Limbs) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

/// Adds `1` to a 4-limb 256-bit integer without any `as` cast.
#[inline]
const fn checked_inc_u256_strict(a: U256Limbs) -> Option<U256Limbs> {
    let (l0, c0) = a[0].overflowing_add(1);
    let (l1, c1) = a[1].overflowing_add(if c0 { 1 } else { 0 });
    let (l2, c2) = a[2].overflowing_add(if c1 { 1 } else { 0 });
    let (l3, c3) = a[3].overflowing_add(if c2 { 1 } else { 0 });
    if c3 { None } else { Some([l0, l1, l2, l3]) }
}

/// Subtracts `b` from `a` returning `(diff, borrow)`.
#[inline]
const fn sub_u256_borrow(a: U256Limbs, b: U256Limbs) -> (U256Limbs, bool) {
    let (d0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (d1, b1b) = t1.overflowing_sub(if b0 { 1 } else { 0 });
    let b1 = b1a || b1b;
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (d2, b2b) = t2.overflowing_sub(if b1 { 1 } else { 0 });
    let b2 = b2a || b2b;
    let (t3, b3a) = a[3].overflowing_sub(b[3]);
    let (d3, b3b) = t3.overflowing_sub(if b2 { 1 } else { 0 });
    ([d0, d1, d2, d3], b3a || b3b)
}

/// Shifts a 4-limb 256-bit integer left by 1 bit, inserting `carry_in` at bit 0 and returning
/// `(shifted, carry_out)`.
#[inline]
const fn shl1_u256(a: U256Limbs, carry_in: u64) -> (U256Limbs, bool) {
    let c0 = a[0] >> 63;
    let c1 = a[1] >> 63;
    let c2 = a[2] >> 63;
    let c3 = a[3] >> 63;
    (
        [
            (a[0] << 1) | carry_in,
            (a[1] << 1) | c0,
            (a[2] << 1) | c1,
            (a[3] << 1) | c2,
        ],
        c3 != 0,
    )
}

/// Shifts a 4-limb 256-bit integer right by 1 bit.
#[inline]
const fn shr1_u256(a: U256Limbs) -> U256Limbs {
    [
        (a[0] >> 1) | (a[1] << 63),
        (a[1] >> 1) | (a[2] << 63),
        (a[2] >> 1) | (a[3] << 63),
        a[3] >> 1,
    ]
}

/// Exact 4-limb x 4-limb -> 8-limb little-endian schoolbook product.
#[inline]
fn mul_u256_wide(lhs: U256Limbs, rhs: U256Limbs) -> [u64; 8] {
    let mut out = [0u64; 8];
    let mut idx_a = 0usize;
    while idx_a < 4 {
        let limb_a = match lhs.get(idx_a) {
            Some(&val) => u128::from(val),
            None => 0,
        };
        let mut carry = 0u128;
        let mut idx_b = 0usize;
        while idx_b < 4 {
            let limb_b = match rhs.get(idx_b) {
                Some(&val) => u128::from(val),
                None => 0,
            };
            let out_idx = idx_a.wrapping_add(idx_b);
            let existing = match out.get(out_idx) {
                Some(&val) => u128::from(val),
                None => 0,
            };
            let sum = limb_a
                .wrapping_mul(limb_b)
                .wrapping_add(existing)
                .wrapping_add(carry);
            if let Some(slot) = out.get_mut(out_idx) {
                *slot = u64::try_from(sum & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
            }
            carry = sum >> 64;
            idx_b = idx_b.wrapping_add(1);
        }
        let carry_idx = idx_a.wrapping_add(4);
        if let Some(slot) = out.get_mut(carry_idx) {
            *slot = u64::try_from(carry).unwrap_or(0);
        }
        idx_a = idx_a.wrapping_add(1);
    }
    out
}

/// Exact 256-bit restoring binary division `(hi * 2^256 + lo) / denom` assuming `hi < denom`.
fn div_u512_by_u256_general(
    hi: U256Limbs,
    lo: U256Limbs,
    denom: U256Limbs,
) -> (U256Limbs, U256Limbs) {
    let mut rem = hi;
    let mut quot = [0u64; 4];
    let mut limb_rev = 4usize;
    while limb_rev > 0 {
        limb_rev = limb_rev.wrapping_sub(1);
        let lo_limb = match lo.get(limb_rev) {
            Some(&val) => val,
            None => 0,
        };
        let mut q_limb = 0u64;
        let mut bit = 64u32;
        while bit > 0 {
            bit = bit.wrapping_sub(1);
            let next_bit = (lo_limb.wrapping_shr(bit)) & 1;
            let (shifted, overflow) = shl1_u256(rem, next_bit);
            if overflow || cmp_u256(shifted, denom) != core::cmp::Ordering::Less {
                let (diff, _) = sub_u256_borrow(shifted, denom);
                rem = diff;
                q_limb |= 1u64.wrapping_shl(bit);
            } else {
                rem = shifted;
            }
        }
        if let Some(slot) = quot.get_mut(limb_rev) {
            *slot = q_limb;
        }
    }
    (quot, rem)
}

/// Exact checked `a * b / d` over 4-limb 256-bit unsigned integers (`U256Limbs`) using an exact
/// 512-bit intermediate.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] if `d == [0; 4]`, or [`KernelMathError::Overflow`]
/// if the rounded mathematical quotient exceeds `2^256 - 1`.
pub fn checked_mul_div_u256(
    lhs: U256Limbs,
    rhs: U256Limbs,
    denom: U256Limbs,
    rounding: Rounding,
) -> Result<U256Limbs, KernelMathError> {
    if is_zero_u256(denom) {
        return Err(KernelMathError::DivisionByZero);
    }

    // Fast path 1: all operands fit in u128.
    if (lhs[2] | lhs[3] | rhs[2] | rhs[3] | denom[2] | denom[3]) == 0 {
        let a128 = u128::from(lhs[0]) | (u128::from(lhs[1]) << 64);
        let b128 = u128::from(rhs[0]) | (u128::from(rhs[1]) << 64);
        let d128 = u128::from(denom[0]) | (u128::from(denom[1]) << 64);
        let (hi, lo) = mul_u128_wide(a128, b128);
        if hi < d128 {
            let (quot, rem) = div_u256_by_u128_unchecked_bounds(hi, lo, d128);
            return match rounding {
                Rounding::Down => {
                    let lo64 = u64::try_from(quot & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
                    let hi64 = u64::try_from(quot >> 64).unwrap_or(0);
                    Ok([lo64, hi64, 0, 0])
                }
                Rounding::Up => {
                    if rem == 0 {
                        let lo64 = u64::try_from(quot & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
                        let hi64 = u64::try_from(quot >> 64).unwrap_or(0);
                        Ok([lo64, hi64, 0, 0])
                    } else if let Some(rounded) = quot.checked_add(1) {
                        let lo64 = u64::try_from(rounded & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0);
                        let hi64 = u64::try_from(rounded >> 64).unwrap_or(0);
                        Ok([lo64, hi64, 0, 0])
                    } else {
                        // quot == u128::MAX && rem != 0 => exact ceiling is 2^128, which fits in U256!
                        Ok([0, 0, 1, 0])
                    }
                }
            };
        }
    }

    let prod = mul_u256_wide(lhs, rhs);
    let hi = [prod[4], prod[5], prod[6], prod[7]];
    let lo = [prod[0], prod[1], prod[2], prod[3]];

    if cmp_u256(hi, denom) != core::cmp::Ordering::Less {
        return Err(KernelMathError::Overflow);
    }

    // Fast path 2: single-limb divisor (common for BPS = 10_000, small denominators).
    if (denom[1] | denom[2] | denom[3]) == 0 {
        let den_u128 = u128::from(denom[0]);
        let mut rem = u128::from(hi[0]);
        let mut quot = [0u64; 4];
        let mut limb_idx = 4usize;
        while limb_idx > 0 {
            limb_idx = limb_idx.wrapping_sub(1);
            let lo_limb = match lo.get(limb_idx) {
                Some(&val) => u128::from(val),
                None => 0,
            };
            let cur = (rem << 64) | lo_limb;
            let q_limb = cur
                .checked_div(den_u128)
                .ok_or(KernelMathError::DivisionByZero)?;
            rem = cur
                .checked_rem(den_u128)
                .ok_or(KernelMathError::DivisionByZero)?;
            if let Some(slot) = quot.get_mut(limb_idx) {
                *slot = u64::try_from(q_limb).map_err(|_| KernelMathError::Overflow)?;
            }
        }
        return match rounding {
            Rounding::Down => Ok(quot),
            Rounding::Up => {
                if rem == 0 {
                    Ok(quot)
                } else {
                    checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
                }
            }
        };
    }

    let (quot, rem) = div_u512_by_u256_general(hi, lo, denom);
    match rounding {
        Rounding::Down => Ok(quot),
        Rounding::Up => {
            if is_zero_u256(rem) {
                Ok(quot)
            } else {
                checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
            }
        }
    }
}

/// Floor-rounded `a * b / d` over 4-limb 256-bit unsigned integers.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] or [`KernelMathError::Overflow`].
pub fn mul_div_floor_u256(
    a: U256Limbs,
    b: U256Limbs,
    d: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    checked_mul_div_u256(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)` over 4-limb 256-bit unsigned integers.
///
/// # Errors
///
/// Returns [`KernelMathError::DivisionByZero`] or [`KernelMathError::Overflow`].
pub fn mul_div_ceil_u256(
    a: U256Limbs,
    b: U256Limbs,
    d: U256Limbs,
) -> Result<U256Limbs, KernelMathError> {
    checked_mul_div_u256(a, b, d, Rounding::Up)
}

/// Scales a `u64` amount by `bps / 10_000` with explicit [`Rounding`].
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `bps > 10_000`, or [`KernelMathError::Overflow`].
pub fn apply_bps_u64(amount: u64, bps: u32, rounding: Rounding) -> Result<u64, KernelMathError> {
    if bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    checked_mul_div_u64(amount, u64::from(bps), u64::from(BPS_DENOMINATOR), rounding)
}

/// Scales a `u128` amount by `bps / 10_000` with explicit [`Rounding`].
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `bps > 10_000`, or [`KernelMathError::Overflow`].
pub fn apply_bps_u128(amount: u128, bps: u32, rounding: Rounding) -> Result<u128, KernelMathError> {
    if bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    checked_mul_div_u128(
        amount,
        u128::from(bps),
        u128::from(BPS_DENOMINATOR),
        rounding,
    )
}

/// Scales a 4-limb 256-bit amount by `bps / 10_000` with explicit [`Rounding`].
///
/// # Errors
///
/// Returns [`KernelMathError::InvalidBps`] if `bps > 10_000`, or [`KernelMathError::Overflow`].
pub fn apply_bps_u256(
    amount: U256Limbs,
    bps: u32,
    rounding: Rounding,
) -> Result<U256Limbs, KernelMathError> {
    if bps > BPS_DENOMINATOR {
        return Err(KernelMathError::InvalidBps);
    }
    checked_mul_div_u256(
        amount,
        [u64::from(bps), 0, 0, 0],
        [u64::from(BPS_DENOMINATOR), 0, 0, 0],
        rounding,
    )
}

/// Exact greatest common divisor over `u128` (Euclidean algorithm, panic-free).
#[must_use]
pub fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a.checked_rem(b).unwrap_or(0);
        a = b;
        b = r;
    }
    a
}

/// Exact greatest common divisor over 4-limb 256-bit integers (binary Stein's algorithm).
///
/// Used by `hpm-domain::Ratio` to normalize `(num, den)` so `Eq`, `Hash`, and `Ord` are
/// mathematically consistent.
#[must_use]
pub fn gcd_u256(mut a: U256Limbs, mut b: U256Limbs) -> U256Limbs {
    if is_zero_u256(a) {
        return b;
    }
    if is_zero_u256(b) {
        return a;
    }

    // Count common powers of two.
    let mut shift: u32 = 0;
    while ((a[0] | b[0]) & 1) == 0 {
        a = shr1_u256(a);
        b = shr1_u256(b);
        shift = shift.wrapping_add(1);
    }

    // Make `a` odd.
    while (a[0] & 1) == 0 {
        a = shr1_u256(a);
    }

    while !is_zero_u256(b) {
        while (b[0] & 1) == 0 {
            b = shr1_u256(b);
        }
        if cmp_u256(a, b) == core::cmp::Ordering::Greater {
            core::mem::swap(&mut a, &mut b);
        }
        let (diff, _) = sub_u256_borrow(b, a);
        b = diff;
    }

    // Restore common factor of 2^shift.
    let mut k = 0u32;
    while k < shift {
        let (shifted, _) = shl1_u256(a, 0);
        a = shifted;
        k = k.wrapping_add(1);
    }
    a
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop_oneof, proptest};

    use super::{
        BPS_DENOMINATOR, KernelMathError, Rounding, apply_bps_u64, apply_bps_u128, apply_bps_u256,
        checked_mul_div_u64, checked_mul_div_u128, checked_mul_div_u256, cmp_u256, gcd_u128,
        gcd_u256, mul_div_ceil_u64, mul_div_ceil_u128, mul_div_floor_u64, mul_div_floor_u128,
    };

    #[test]
    fn def_ls_01_u64_ceiling_overflow_boundary() {
        // Exact boundary: 15_372_286_728_091_293_013 * 6 = u64::MAX * 5 + 3.
        // Floor == u64::MAX (Ok), Ceil == u64::MAX + 1 (Overflow!).
        let a = 15_372_286_728_091_293_013u64;
        assert_eq!(mul_div_floor_u64(a, 6, 5), Ok(u64::MAX));
        assert_eq!(mul_div_ceil_u64(a, 6, 5), Err(KernelMathError::Overflow));

        // Exact multiple of d: u64::MAX * d / d == u64::MAX for BOTH Down and Up.
        assert_eq!(
            mul_div_floor_u64(u64::MAX, u64::MAX, u64::MAX),
            Ok(u64::MAX)
        );
        assert_eq!(mul_div_ceil_u64(u64::MAX, u64::MAX, u64::MAX), Ok(u64::MAX));
        assert_eq!(mul_div_ceil_u64(0, u64::MAX, 1), Ok(0));
        assert_eq!(
            checked_mul_div_u64(1, 1, 0, Rounding::Down),
            Err(KernelMathError::DivisionByZero)
        );
    }

    #[test]
    fn u128_and_u256_exact_boundaries() {
        assert_eq!(
            mul_div_floor_u128(u128::MAX, u128::MAX, u128::MAX),
            Ok(u128::MAX)
        );
        assert_eq!(
            mul_div_ceil_u128(u128::MAX, u128::MAX, u128::MAX),
            Ok(u128::MAX)
        );
        assert_eq!(
            mul_div_ceil_u128(u128::MAX, 2, 1),
            Err(KernelMathError::Overflow)
        );
        // u128::MAX is divisible by 3; (u128::MAX / 3) * 3 == u128::MAX.
        // Choose a = (u128::MAX / 5) * 2 + 1 -> check boundary:
        // u128::MAX = 5 * 68_056_473_384_187_692_692_674_921_486_353_642_291.
        // Adding 1 to numerator of u128::MAX * 5 via 3 * q_plus:
        let exact_max = [u64::MAX; 4];
        assert_eq!(
            checked_mul_div_u256(exact_max, exact_max, exact_max, Rounding::Up),
            Ok(exact_max)
        );
        assert_eq!(
            checked_mul_div_u256(exact_max, [2, 0, 0, 0], [1, 0, 0, 0], Rounding::Down),
            Err(KernelMathError::Overflow)
        );
        // Multi-limb divisor exact division: (2^192) * (2^64) / (2^128) = 2^128.
        let a = [0, 0, 0, 1]; // 2^192
        let b = [0, 1, 0, 0]; // 2^64
        let d = [0, 0, 1, 0]; // 2^128
        assert_eq!(
            checked_mul_div_u256(a, b, d, Rounding::Down),
            Ok([0, 0, 1, 0])
        );
        assert_eq!(
            checked_mul_div_u256([1, 0, 0, 1], b, d, Rounding::Up),
            Ok([1, 0, 1, 0])
        );

        // Regression test: Fast Path 1 ceiling carry across 2^128 boundary!
        // a128 = 0xD555...5555, b = 6, d = 5 => a*b = 5 * u128::MAX + 3.
        // In u128: floor == u128::MAX, ceil == Overflow.
        // In U256: floor == u128::MAX, ceil == 2^128 = [0, 0, 1, 0] (MUST NOT false-overflow!).
        let boundary_lhs = [0x5555_5555_5555_5555u64, 0xD555_5555_5555_5555u64, 0, 0];
        let boundary_a128 = u128::from(boundary_lhs[0]) | (u128::from(boundary_lhs[1]) << 64);
        assert_eq!(mul_div_floor_u128(boundary_a128, 6, 5), Ok(u128::MAX));
        assert_eq!(
            mul_div_ceil_u128(boundary_a128, 6, 5),
            Err(KernelMathError::Overflow)
        );
        assert_eq!(
            checked_mul_div_u256(boundary_lhs, [6, 0, 0, 0], [5, 0, 0, 0], Rounding::Down),
            Ok([u64::MAX, u64::MAX, 0, 0])
        );
        assert_eq!(
            checked_mul_div_u256(boundary_lhs, [6, 0, 0, 0], [5, 0, 0, 0], Rounding::Up),
            Ok([0, 0, 1, 0])
        );
    }

    #[test]
    fn bps_and_gcd_semantics() {
        assert_eq!(apply_bps_u64(10_001, 50, Rounding::Down), Ok(50));
        assert_eq!(apply_bps_u64(10_001, 50, Rounding::Up), Ok(51));
        assert_eq!(
            apply_bps_u64(100, BPS_DENOMINATOR + 1, Rounding::Down),
            Err(KernelMathError::InvalidBps)
        );
        assert_eq!(apply_bps_u128(1_000_000, 250, Rounding::Down), Ok(25_000));
        assert_eq!(
            apply_bps_u256([1_000_000, 0, 0, 0], 250, Rounding::Up),
            Ok([25_000, 0, 0, 0])
        );
        assert_eq!(gcd_u128(48, 18), 6);
        assert_eq!(gcd_u128(0, 42), 42);
        assert_eq!(gcd_u256([48, 0, 0, 0], [18, 0, 0, 0]), [6, 0, 0, 0]);
        assert_eq!(gcd_u256([0, 0, 4, 0], [0, 0, 6, 0]), [0, 0, 2, 0]);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn prop_mul_div_u64_satisfies_pearlite_postconditions(
            a in any::<u64>(),
            b in any::<u64>(),
            d in any::<u64>(),
        ) {
            let prod = u128::from(a).wrapping_mul(u128::from(b));
            let down = checked_mul_div_u64(a, b, d, Rounding::Down);
            let up = checked_mul_div_u64(a, b, d, Rounding::Up);

            if d == 0 {
                assert_eq!(down, Err(KernelMathError::DivisionByZero));
                assert_eq!(up, Err(KernelMathError::DivisionByZero));
            } else {
                let den = u128::from(d);
                match down {
                    Ok(q) => {
                        assert!(
                            u128::from(q).wrapping_mul(den) <= prod,
                            "floor lower bound must hold"
                        );
                        assert!(
                            prod < u128::from(q).wrapping_add(1).wrapping_mul(den),
                            "floor upper bound must hold"
                        );
                    }
                    Err(err) => {
                        assert_eq!(err, KernelMathError::Overflow);
                        assert!(
                            prod.checked_div(den).unwrap_or(0) > u128::from(u64::MAX),
                            "floor overflow iff exact quotient > u64::MAX"
                        );
                    }
                }
                match up {
                    Ok(q) => {
                        if q == 0 {
                            assert_eq!(prod, 0);
                        } else {
                            assert!(
                                u128::from(q).wrapping_sub(1).wrapping_mul(den) < prod,
                                "ceil lower bound must hold"
                            );
                            assert!(
                                prod <= u128::from(q).wrapping_mul(den),
                                "ceil upper bound must hold"
                            );
                        }
                    }
                    Err(err) => {
                        assert_eq!(err, KernelMathError::Overflow);
                        assert!(
                            prod > u128::from(u64::MAX).wrapping_mul(den),
                            "DEF-LS-01 ceil overflow iff a * b > u64::MAX * d"
                        );
                    }
                }
            }
        }

        #[test]
        fn prop_u128_and_u256_agree_with_u64_subdomain(
            a in any::<u64>(),
            b in any::<u64>(),
            d in 1u64..=u64::MAX,
        ) {
            let expected_down = checked_mul_div_u128(
                u128::from(a),
                u128::from(b),
                u128::from(d),
                Rounding::Down,
            ).unwrap();
            let u256_down = checked_mul_div_u256(
                [a, 0, 0, 0],
                [b, 0, 0, 0],
                [d, 0, 0, 0],
                Rounding::Down,
            ).unwrap();
            let reconstructed = u128::from(u256_down[0]) | (u128::from(u256_down[1]) << 64);
            assert_eq!(expected_down, reconstructed);
            assert_eq!(u256_down[2], 0);
            assert_eq!(u256_down[3], 0);
        }

        #[test]
        fn prop_u128_and_u256_ceiling_boundary_consistency(
            a in prop_oneof![any::<u128>(), u128::MAX.wrapping_sub(1024)..=u128::MAX],
            b in prop_oneof![any::<u128>(), 1u128..=64u128],
            d in 1u128..=u128::MAX,
        ) {
            let a_limbs = [
                u64::try_from(a & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0),
                u64::try_from(a >> 64).unwrap_or(0),
                0,
                0,
            ];
            let b_limbs = [
                u64::try_from(b & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0),
                u64::try_from(b >> 64).unwrap_or(0),
                0,
                0,
            ];
            let d_limbs = [
                u64::try_from(d & 0xFFFF_FFFF_FFFF_FFFF).unwrap_or(0),
                u64::try_from(d >> 64).unwrap_or(0),
                0,
                0,
            ];

            let u128_down = checked_mul_div_u128(a, b, d, Rounding::Down);
            let u128_up = checked_mul_div_u128(a, b, d, Rounding::Up);
            let u256_down = checked_mul_div_u256(a_limbs, b_limbs, d_limbs, Rounding::Down);
            let u256_up = checked_mul_div_u256(a_limbs, b_limbs, d_limbs, Rounding::Up);

            // Any u128*u128 / d (d >= 1) ALWAYS fits in U256 (max is (2^128 - 1)^2 < 2^256)!
            let q_down = u256_down.unwrap();
            let q_up = u256_up.unwrap();
            assert!(
                cmp_u256(q_down, q_up) != core::cmp::Ordering::Greater,
                "floor must never exceed ceil"
            );

            match u128_down {
                Ok(v_down) => {
                    let recon = u128::from(q_down[0]) | (u128::from(q_down[1]) << 64);
                    assert_eq!(recon, v_down);
                    assert_eq!(q_down[2], 0);
                    assert_eq!(q_down[3], 0);

                    match u128_up {
                        Ok(v_up) => {
                            let recon_up = u128::from(q_up[0]) | (u128::from(q_up[1]) << 64);
                            assert_eq!(recon_up, v_up);
                            assert_eq!(q_up[2], 0);
                            assert_eq!(q_up[3], 0);
                        }
                        Err(KernelMathError::Overflow) => {
                            // Exactly the 2^128 ceiling carry boundary!
                            assert_eq!(v_down, u128::MAX);
                            assert_eq!(q_up, [0, 0, 1, 0]);
                        }
                        Err(_) => {
                            assert_ne!(d, 0, "d >= 1 cannot divide by zero");
                        }
                    }
                }
                Err(KernelMathError::Overflow) => {
                    // Quotient >= 2^128, so upper U256 limbs must be non-zero.
                    assert!((q_down[2] | q_down[3]) != 0);
                }
                Err(_) => {
                    assert_ne!(d, 0, "d >= 1 cannot divide by zero");
                }
            }
        }
    }
}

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

/// Splits a `u128` into little-endian `(lo, hi)` `u64` limbs without `as` casts or panics.
#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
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
    ] = v.to_le_bytes();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

/// Combines little-endian `(lo, hi)` `u64` limbs into a `u128`.
#[inline]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Computes `acc + a * b + carry` returning `(lo, hi)` without overflow.
///
/// Maximum value is `(2^64 - 1)^2 + 2*(2^64 - 1) = 2^128 - 1 = u128::MAX`.
#[inline]
fn mul_add_carry(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(a)
        .wrapping_mul(u128::from(b))
        .wrapping_add(u128::from(acc))
        .wrapping_add(u128::from(carry));
    split_u128(wide)
}

/// Adds `a + b + carry` (where `carry in {0, 1}`), returning `(sum, carry_out in {0, 1})`.
#[inline]
const fn adc_u64(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let (s1, c1) = a.overflowing_add(b);
    let (s2, c2) = s1.overflowing_add(carry);
    (s2, if c1 || c2 { 1 } else { 0 })
}

/// Counts trailing zero bits in a 4-limb 256-bit integer (`0..=256`).
#[inline]
const fn trailing_zeros_u256(a: U256Limbs) -> u32 {
    if a[0] != 0 {
        a[0].trailing_zeros()
    } else if a[1] != 0 {
        64u32.wrapping_add(a[1].trailing_zeros())
    } else if a[2] != 0 {
        128u32.wrapping_add(a[2].trailing_zeros())
    } else if a[3] != 0 {
        192u32.wrapping_add(a[3].trailing_zeros())
    } else {
        256
    }
}

/// Returns `true` iff `a` is an exact power of two (`2^k` for `0 <= k < 256`).
#[inline]
const fn is_power_of_two_u256(a: U256Limbs) -> bool {
    a[0].count_ones()
        .wrapping_add(a[1].count_ones())
        .wrapping_add(a[2].count_ones())
        .wrapping_add(a[3].count_ones())
        == 1
}

/// Exact unrolled 4-limb x 4-limb -> 8-limb little-endian schoolbook product.
#[inline]
fn mul_u256_wide(lhs: U256Limbs, rhs: U256Limbs) -> [u64; 8] {
    let [a0, a1, a2, a3] = lhs;
    let [b0, b1, b2, b3] = rhs;

    let (r0, c) = split_u128(u128::from(a0).wrapping_mul(u128::from(b0)));
    let (r1, c) = mul_add_carry(0, a0, b1, c);
    let (r2, c) = mul_add_carry(0, a0, b2, c);
    let (r3, r4) = mul_add_carry(0, a0, b3, c);

    let (r1, c) = mul_add_carry(r1, a1, b0, 0);
    let (r2, c) = mul_add_carry(r2, a1, b1, c);
    let (r3, c) = mul_add_carry(r3, a1, b2, c);
    let (r4, r5) = mul_add_carry(r4, a1, b3, c);

    let (r2, c) = mul_add_carry(r2, a2, b0, 0);
    let (r3, c) = mul_add_carry(r3, a2, b1, c);
    let (r4, c) = mul_add_carry(r4, a2, b2, c);
    let (r5, r6) = mul_add_carry(r5, a2, b3, c);

    let (r3, c) = mul_add_carry(r3, a3, b0, 0);
    let (r4, c) = mul_add_carry(r4, a3, b1, c);
    let (r5, c) = mul_add_carry(r5, a3, b2, c);
    let (r6, r7) = mul_add_carry(r6, a3, b3, c);

    [r0, r1, r2, r3, r4, r5, r6, r7]
}

/// Divides a 512-bit product by `2^shift` (`0 <= shift < 256`) assuming `prod_hi < 2^shift`,
/// returning `(quotient, has_nonzero_remainder)`.
#[inline]
const fn div_u512_by_pow2(prod: [u64; 8], shift: u32) -> (U256Limbs, bool) {
    let [p0, p1, p2, p3, p4, p5, p6, p7] = prod;
    let word_shift = shift >> 6;
    let bit_shift = shift & 63;

    let (w0, w1, w2, w3, w4, low_words_or) = match word_shift {
        0 => (p0, p1, p2, p3, p4, 0u64),
        1 => (p1, p2, p3, p4, p5, p0),
        2 => (p2, p3, p4, p5, p6, p0 | p1),
        _ => (p3, p4, p5, p6, p7, p0 | p1 | p2),
    };

    if bit_shift == 0 {
        return ([w0, w1, w2, w3], low_words_or != 0);
    }

    let inv = 64u32.wrapping_sub(bit_shift);
    let quot = [
        w0.wrapping_shr(bit_shift) | w1.wrapping_shl(inv),
        w1.wrapping_shr(bit_shift) | w2.wrapping_shl(inv),
        w2.wrapping_shr(bit_shift) | w3.wrapping_shl(inv),
        w3.wrapping_shr(bit_shift) | w4.wrapping_shl(inv),
    ];
    let has_rem = (low_words_or | w0.wrapping_shl(inv)) != 0;
    (quot, has_rem)
}

/// Exact unrolled 4-limb x 1-limb -> 5-limb product `(lo, hi0)` (4 muls instead of 16).
#[inline]
fn mul_u256_by_u64_wide(lhs: U256Limbs, rhs0: u64) -> (U256Limbs, u64) {
    let [a0, a1, a2, a3] = lhs;
    let (r0, c) = split_u128(u128::from(a0).wrapping_mul(u128::from(rhs0)));
    let (r1, c) = mul_add_carry(0, a1, rhs0, c);
    let (r2, c) = mul_add_carry(0, a2, rhs0, c);
    let (r3, hi0) = mul_add_carry(0, a3, rhs0, c);
    ([r0, r1, r2, r3], hi0)
}

/// Computes the Möller & Granlund (2011) normalized 2-by-1 reciprocal
/// `v = floor((2^128 - 1) / d) - 2^64` for a normalized divisor `d >= 2^63`.
#[inline]
fn reciprocal_2by1(d: u64) -> u64 {
    let num = u128_from_limbs(u64::MAX, !d);
    let (v, _) = split_u128(num.checked_div(u128::from(d)).unwrap_or(0));
    v
}

/// Möller & Granlund (2011) Algorithm 4 exact 2-by-1 limb division `(u1 * 2^64 + u0) / d`
/// assuming `d >= 2^63`, `u1 < d`, and `v = reciprocal_2by1(d)`.
#[inline]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let prod = u128::from(v)
        .wrapping_mul(u128::from(u1))
        .wrapping_add(u128_from_limbs(u0, u1));
    let (q0, q1_init) = split_u128(prod);
    let mut q1 = q1_init.wrapping_add(1);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    if r > q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d);
    }
    if r >= d {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d);
    }
    (q1, r)
}

/// Unrolled 5-limb-by-1-limb division `(hi0 * 2^256 + lo) / d0` assuming `d0 > 0` and `hi0 < d0`.
///
/// Skipping leading zero limbs lets 3-limb values (e.g. `192-bit * bps / 10_000`) execute only
/// three divisions without paying a reciprocal setup call.
#[inline]
fn div_u512_by_u64(hi0: u64, lo: U256Limbs, d0: u64) -> (U256Limbs, u64) {
    let [l0, l1, l2, l3] = lo;
    if d0.is_power_of_two() {
        let shift = d0.trailing_zeros();
        if shift == 0 {
            return (lo, 0);
        }
        let inv = 64u32.wrapping_sub(shift);
        let quot = [
            l0.wrapping_shr(shift) | l1.wrapping_shl(inv),
            l1.wrapping_shr(shift) | l2.wrapping_shl(inv),
            l2.wrapping_shr(shift) | l3.wrapping_shl(inv),
            l3.wrapping_shr(shift) | hi0.wrapping_shl(inv),
        ];
        let rem = l0 & d0.wrapping_sub(1);
        return (quot, rem);
    }

    let den = u128::from(d0);
    let (q3, rem) = if hi0 == 0 {
        if l3 == 0 {
            (0u64, 0u128)
        } else {
            let q = l3.checked_div(d0).unwrap_or(0);
            (q, u128::from(l3.wrapping_sub(q.wrapping_mul(d0))))
        }
    } else {
        let cur = u128_from_limbs(l3, hi0);
        let q = cur.checked_div(den).unwrap_or(0);
        let r = cur.wrapping_sub(q.wrapping_mul(den));
        let (q64, _) = split_u128(q);
        (q64, r)
    };

    let cur2 = (rem << 64) | u128::from(l2);
    let q2_128 = cur2.checked_div(den).unwrap_or(0);
    let rem2 = cur2.wrapping_sub(q2_128.wrapping_mul(den));
    let (q2, _) = split_u128(q2_128);

    let cur1 = (rem2 << 64) | u128::from(l1);
    let q1_128 = cur1.checked_div(den).unwrap_or(0);
    let rem1 = cur1.wrapping_sub(q1_128.wrapping_mul(den));
    let (q1, _) = split_u128(q1_128);

    let cur0 = (rem1 << 64) | u128::from(l0);
    let q0_128 = cur0.checked_div(den).unwrap_or(0);
    let rem0 = cur0.wrapping_sub(q0_128.wrapping_mul(den));
    let (q0, _) = split_u128(q0_128);
    let (rem_out, _) = split_u128(rem0);

    ([q0, q1, q2, q3], rem_out)
}

/// Knuth Algorithm D step D3: estimates base-`2^64` quotient digit `qhat` from top dividend limbs
/// `(u_hi, u_mid, u_lo)` and normalized top divisor limbs `(v_top >= 2^63, v_next)` with
/// `u_hi <= v_top` and precomputed `v_recip = reciprocal_2by1(v_top)`.
/// Guarantees `q_true <= qhat <= q_true + 1`.
#[inline]
fn knuth_estimate_q(
    u_hi: u64,
    u_mid: u64,
    u_lo: u64,
    v_top: u64,
    v_next: u64,
    v_recip: u64,
) -> u64 {
    const BASE: u128 = 1u128 << 64;
    let (mut qhat, mut rhat) = if u_hi == v_top {
        (
            u128::from(u64::MAX),
            u128::from(u_mid).wrapping_add(u128::from(v_top)),
        )
    } else {
        let (q, r) = udiv_2by1_norm(u_hi, u_mid, v_top, v_recip);
        (u128::from(q), u128::from(r))
    };

    let v_next_128 = u128::from(v_next);
    let v_top_128 = u128::from(v_top);
    let u_lo_128 = u128::from(u_lo);
    while rhat < BASE && qhat.wrapping_mul(v_next_128) > (rhat << 64) | u_lo_128 {
        qhat = qhat.wrapping_sub(1);
        rhat = rhat.wrapping_add(v_top_128);
    }
    let (q64, _) = split_u128(qhat);
    q64
}

/// Computes `u_limb - (q * v_limb + borrow)`, returning `(diff, next_borrow)`.
#[inline]
fn mul_sub_limb(u_limb: u64, v_limb: u64, quot: u64, borrow: u64) -> (u64, u64) {
    let prod = u128::from(quot)
        .wrapping_mul(u128::from(v_limb))
        .wrapping_add(u128::from(borrow));
    let (p_lo, p_hi) = split_u128(prod);
    let (diff, sub_borrow) = u_limb.overflowing_sub(p_lo);
    (diff, p_hi.wrapping_add(u64::from(sub_borrow)))
}

/// Single Knuth Algorithm D base-`2^64` quotient digit step for a 2-limb normalized divisor.
#[inline]
fn knuth_step_n2(num: [u64; 3], div: [u64; 2], v_recip: u64) -> (u64, [u64; 2]) {
    let [u0, u1, u2] = num;
    let [v0, v1] = div;
    let mut quot = knuth_estimate_q(u2, u1, u0, v1, v0, v_recip);
    if quot == 0 {
        return (0, [u0, u1]);
    }
    let (r0, borrow) = mul_sub_limb(u0, v0, quot, 0);
    let (r1, borrow) = mul_sub_limb(u1, v1, quot, borrow);
    let (_, underflow) = u2.overflowing_sub(borrow);
    if underflow {
        quot = quot.wrapping_sub(1);
        let (r0, carry) = adc_u64(r0, v0, 0);
        let (r1, _) = adc_u64(r1, v1, carry);
        return (quot, [r0, r1]);
    }
    (quot, [r0, r1])
}

/// Single Knuth Algorithm D base-`2^64` quotient digit step for a 3-limb normalized divisor.
#[inline]
fn knuth_step_n3(num: [u64; 4], div: [u64; 3], v_recip: u64) -> (u64, [u64; 3]) {
    let [u0, u1, u2, u3] = num;
    let [v0, v1, v2] = div;
    let mut quot = knuth_estimate_q(u3, u2, u1, v2, v1, v_recip);
    if quot == 0 {
        return (0, [u0, u1, u2]);
    }
    let (r0, borrow) = mul_sub_limb(u0, v0, quot, 0);
    let (r1, borrow) = mul_sub_limb(u1, v1, quot, borrow);
    let (r2, borrow) = mul_sub_limb(u2, v2, quot, borrow);
    let (_, underflow) = u3.overflowing_sub(borrow);
    if underflow {
        quot = quot.wrapping_sub(1);
        let (r0, carry) = adc_u64(r0, v0, 0);
        let (r1, carry) = adc_u64(r1, v1, carry);
        let (r2, _) = adc_u64(r2, v2, carry);
        return (quot, [r0, r1, r2]);
    }
    (quot, [r0, r1, r2])
}

/// Single Knuth Algorithm D base-`2^64` quotient digit step for a 4-limb normalized divisor.
#[inline]
fn knuth_step_n4(num: [u64; 5], div: [u64; 4], v_recip: u64) -> (u64, [u64; 4]) {
    let [u0, u1, u2, u3, u4] = num;
    let [v0, v1, v2, v3] = div;
    let mut quot = knuth_estimate_q(u4, u3, u2, v3, v2, v_recip);
    if quot == 0 {
        return (0, [u0, u1, u2, u3]);
    }
    let (r0, borrow) = mul_sub_limb(u0, v0, quot, 0);
    let (r1, borrow) = mul_sub_limb(u1, v1, quot, borrow);
    let (r2, borrow) = mul_sub_limb(u2, v2, quot, borrow);
    let (r3, borrow) = mul_sub_limb(u3, v3, quot, borrow);
    let (_, underflow) = u4.overflowing_sub(borrow);
    if underflow {
        quot = quot.wrapping_sub(1);
        let (r0, carry) = adc_u64(r0, v0, 0);
        let (r1, carry) = adc_u64(r1, v1, carry);
        let (r2, carry) = adc_u64(r2, v2, carry);
        let (r3, _) = adc_u64(r3, v3, carry);
        return (quot, [r0, r1, r2, r3]);
    }
    (quot, [r0, r1, r2, r3])
}

/// Base-`2^64` Knuth Algorithm D for 2-limb divisors (`denom[1] != 0`, `denom[2..4] == 0`,
/// `hi < denom`).
#[inline]
fn div_u512_by_u256_n2(hi: U256Limbs, lo: U256Limbs, denom: U256Limbs) -> (U256Limbs, U256Limbs) {
    let [l0, l1, l2, l3] = lo;
    let [h0, h1, _, _] = hi;
    let [d0, d1, _, _] = denom;

    let shift = d1.leading_zeros();
    let (v, [u0, u1, u2, u3, u4, u5]) = if shift == 0 {
        ([d0, d1], [l0, l1, l2, l3, h0, h1])
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            [
                d0.wrapping_shl(shift),
                d1.wrapping_shl(shift) | d0.wrapping_shr(inv),
            ],
            [
                l0.wrapping_shl(shift),
                l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
                l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
                l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
                h0.wrapping_shl(shift) | l3.wrapping_shr(inv),
                h1.wrapping_shl(shift) | h0.wrapping_shr(inv),
            ],
        )
    };
    let v_recip = reciprocal_2by1(v[1]);

    let (q3, [r0, r1]) = knuth_step_n2([u3, u4, u5], v, v_recip);
    let (q2, [r0, r1]) = knuth_step_n2([u2, r0, r1], v, v_recip);
    let (q1, [r0, r1]) = knuth_step_n2([u1, r0, r1], v, v_recip);
    let (q0, [r0, r1]) = knuth_step_n2([u0, r0, r1], v, v_recip);

    let rem = if shift == 0 {
        [r0, r1, 0, 0]
    } else {
        let inv = 64u32.wrapping_sub(shift);
        [
            r0.wrapping_shr(shift) | r1.wrapping_shl(inv),
            r1.wrapping_shr(shift),
            0,
            0,
        ]
    };
    ([q0, q1, q2, q3], rem)
}

/// Base-`2^64` Knuth Algorithm D for 3-limb divisors (`denom[2] != 0`, `denom[3] == 0`,
/// `hi < denom`).
#[inline]
fn div_u512_by_u256_n3(hi: U256Limbs, lo: U256Limbs, denom: U256Limbs) -> (U256Limbs, U256Limbs) {
    let [l0, l1, l2, l3] = lo;
    let [h0, h1, h2, _] = hi;
    let [d0, d1, d2, _] = denom;

    let shift = d2.leading_zeros();
    let (v, [u0, u1, u2, u3, u4, u5, u6]) = if shift == 0 {
        ([d0, d1, d2], [l0, l1, l2, l3, h0, h1, h2])
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            [
                d0.wrapping_shl(shift),
                d1.wrapping_shl(shift) | d0.wrapping_shr(inv),
                d2.wrapping_shl(shift) | d1.wrapping_shr(inv),
            ],
            [
                l0.wrapping_shl(shift),
                l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
                l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
                l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
                h0.wrapping_shl(shift) | l3.wrapping_shr(inv),
                h1.wrapping_shl(shift) | h0.wrapping_shr(inv),
                h2.wrapping_shl(shift) | h1.wrapping_shr(inv),
            ],
        )
    };
    let v_recip = reciprocal_2by1(v[2]);

    let (q3, [r0, r1, r2]) = knuth_step_n3([u3, u4, u5, u6], v, v_recip);
    let (q2, [r0, r1, r2]) = knuth_step_n3([u2, r0, r1, r2], v, v_recip);
    let (q1, [r0, r1, r2]) = knuth_step_n3([u1, r0, r1, r2], v, v_recip);
    let (q0, [r0, r1, r2]) = knuth_step_n3([u0, r0, r1, r2], v, v_recip);

    let rem = if shift == 0 {
        [r0, r1, r2, 0]
    } else {
        let inv = 64u32.wrapping_sub(shift);
        [
            r0.wrapping_shr(shift) | r1.wrapping_shl(inv),
            r1.wrapping_shr(shift) | r2.wrapping_shl(inv),
            r2.wrapping_shr(shift),
            0,
        ]
    };
    ([q0, q1, q2, q3], rem)
}

/// Base-`2^64` Knuth Algorithm D for 4-limb divisors (`denom[3] != 0`, `hi < denom`).
#[inline]
fn div_u512_by_u256_n4(hi: U256Limbs, lo: U256Limbs, denom: U256Limbs) -> (U256Limbs, U256Limbs) {
    let [l0, l1, l2, l3] = lo;
    let [h0, h1, h2, h3] = hi;
    let [d0, d1, d2, d3] = denom;

    let shift = d3.leading_zeros();
    let (v, [u0, u1, u2, u3, u4, u5, u6, u7]) = if shift == 0 {
        ([d0, d1, d2, d3], [l0, l1, l2, l3, h0, h1, h2, h3])
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            [
                d0.wrapping_shl(shift),
                d1.wrapping_shl(shift) | d0.wrapping_shr(inv),
                d2.wrapping_shl(shift) | d1.wrapping_shr(inv),
                d3.wrapping_shl(shift) | d2.wrapping_shr(inv),
            ],
            [
                l0.wrapping_shl(shift),
                l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
                l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
                l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
                h0.wrapping_shl(shift) | l3.wrapping_shr(inv),
                h1.wrapping_shl(shift) | h0.wrapping_shr(inv),
                h2.wrapping_shl(shift) | h1.wrapping_shr(inv),
                h3.wrapping_shl(shift) | h2.wrapping_shr(inv),
            ],
        )
    };
    let v_recip = reciprocal_2by1(v[3]);

    let (q3, [r0, r1, r2, r3]) = knuth_step_n4([u3, u4, u5, u6, u7], v, v_recip);
    let (q2, [r0, r1, r2, r3]) = knuth_step_n4([u2, r0, r1, r2, r3], v, v_recip);
    let (q1, [r0, r1, r2, r3]) = knuth_step_n4([u1, r0, r1, r2, r3], v, v_recip);
    let (q0, [r0, r1, r2, r3]) = knuth_step_n4([u0, r0, r1, r2, r3], v, v_recip);

    let rem = if shift == 0 {
        [r0, r1, r2, r3]
    } else {
        let inv = 64u32.wrapping_sub(shift);
        [
            r0.wrapping_shr(shift) | r1.wrapping_shl(inv),
            r1.wrapping_shr(shift) | r2.wrapping_shl(inv),
            r2.wrapping_shr(shift) | r3.wrapping_shl(inv),
            r3.wrapping_shr(shift),
        ]
    };
    ([q0, q1, q2, q3], rem)
}

/// Exact base-`2^64` Knuth Algorithm D division `(hi * 2^256 + lo) / denom` assuming `denom > 0`
/// and `hi < denom`.
fn div_u512_by_u256_general(
    hi: U256Limbs,
    lo: U256Limbs,
    denom: U256Limbs,
) -> (U256Limbs, U256Limbs) {
    if denom[3] != 0 {
        div_u512_by_u256_n4(hi, lo, denom)
    } else if denom[2] != 0 {
        div_u512_by_u256_n3(hi, lo, denom)
    } else if denom[1] != 0 {
        div_u512_by_u256_n2(hi, lo, denom)
    } else {
        let (quot, rem0) = div_u512_by_u64(hi[0], lo, denom[0]);
        (quot, [rem0, 0, 0, 0])
    }
}

/// Fast path for [`checked_mul_div_u256`] when all three operands fit in `u128` (`d128 > 0`).
#[inline]
fn checked_mul_div_u256_u128_fast(
    a128: u128,
    b128: u128,
    d128: u128,
    rounding: Rounding,
) -> Result<U256Limbs, KernelMathError> {
    let (hi, lo) = mul_u128_wide(a128, b128);

    // Power-of-two u128 divisor (e.g. Q64, Q96): pure bit shifts, zero divisions.
    if d128.is_power_of_two() {
        let shift = d128.trailing_zeros();
        if shift == 0 {
            let (q0, q1) = split_u128(lo);
            let (q2, q3) = split_u128(hi);
            return Ok([q0, q1, q2, q3]);
        }
        let inv = 128u32.wrapping_sub(shift);
        let q_lo = lo.wrapping_shr(shift) | hi.wrapping_shl(inv);
        let q_hi = hi.wrapping_shr(shift);
        let has_rem = lo.wrapping_shl(inv) != 0;
        let (q0, q1) = split_u128(q_lo);
        let (q2, q3) = split_u128(q_hi);
        let quot = [q0, q1, q2, q3];
        return match rounding {
            Rounding::Down => Ok(quot),
            Rounding::Up => {
                if has_rem {
                    checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
                } else {
                    Ok(quot)
                }
            }
        };
    }

    // Single-limb divisor fast path (e.g. WAD = 1e18): dispatches directly to 5x1 limb division
    // instead of multi-limb Knuth Algorithm D whenever `hi != 0`.
    let (d0, d1) = split_u128(d128);
    if d1 == 0 && hi != 0 {
        let (l0, l1) = split_u128(lo);
        let (h0, h1) = split_u128(hi);
        let (quot, rem) = div_u512_by_u64(0, [l0, l1, h0, h1], d0);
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

    if hi < d128 {
        let (quot, rem) = div_u256_by_u128_unchecked_bounds(hi, lo, d128);
        return match rounding {
            Rounding::Down => {
                let (lo64, hi64) = split_u128(quot);
                Ok([lo64, hi64, 0, 0])
            }
            Rounding::Up => {
                if rem == 0 {
                    let (lo64, hi64) = split_u128(quot);
                    Ok([lo64, hi64, 0, 0])
                } else if let Some(rounded) = quot.checked_add(1) {
                    let (lo64, hi64) = split_u128(rounded);
                    Ok([lo64, hi64, 0, 0])
                } else {
                    // quot == u128::MAX && rem != 0 => exact ceiling is 2^128, which fits in U256!
                    Ok([0, 0, 1, 0])
                }
            }
        };
    }

    // Quotient >= 2^128: exact 2-step u128 division reusing the (hi, lo) wide product.
    let q_hi = hi.checked_div(d128).unwrap_or(0);
    let rem1 = hi.wrapping_sub(q_hi.wrapping_mul(d128));
    let (q_lo, rem0) = div_u256_by_u128_unchecked_bounds(rem1, lo, d128);
    let (q0, q1) = split_u128(q_lo);
    let (q2, q3) = split_u128(q_hi);
    let quot = [q0, q1, q2, q3];
    match rounding {
        Rounding::Down => Ok(quot),
        Rounding::Up => {
            if rem0 == 0 {
                Ok(quot)
            } else {
                checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
            }
        }
    }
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

    // Fast path 1: all operands fit in u128 (incl. Q64/Q96 power-of-two shift path).
    if (lhs[2] | lhs[3] | rhs[2] | rhs[3] | denom[2] | denom[3]) == 0 {
        return checked_mul_div_u256_u128_fast(
            u128_from_limbs(lhs[0], lhs[1]),
            u128_from_limbs(rhs[0], rhs[1]),
            u128_from_limbs(denom[0], denom[1]),
            rounding,
        );
    }

    // Fast path 2: single-limb divisor (common for WAD = 1e18, BPS = 10_000, Q64).
    // Uses 4x1 multiply whenever either multiplicand fits in 1 limb (4 muls instead of 16).
    if (denom[1] | denom[2] | denom[3]) == 0 {
        let d0 = denom[0];
        let (lo, hi0) = if (rhs[1] | rhs[2] | rhs[3]) == 0 {
            mul_u256_by_u64_wide(lhs, rhs[0])
        } else if (lhs[1] | lhs[2] | lhs[3]) == 0 {
            mul_u256_by_u64_wide(rhs, lhs[0])
        } else {
            let prod = mul_u256_wide(lhs, rhs);
            if (prod[5] | prod[6] | prod[7]) != 0 {
                return Err(KernelMathError::Overflow);
            }
            ([prod[0], prod[1], prod[2], prod[3]], prod[4])
        };
        if hi0 >= d0 {
            return Err(KernelMathError::Overflow);
        }
        let (quot, rem) = div_u512_by_u64(hi0, lo, d0);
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

    let prod = mul_u256_wide(lhs, rhs);
    let hi = [prod[4], prod[5], prod[6], prod[7]];
    let lo = [prod[0], prod[1], prod[2], prod[3]];

    if cmp_u256(hi, denom) != core::cmp::Ordering::Less {
        return Err(KernelMathError::Overflow);
    }

    // Fast path 3: multi-limb exact power-of-two divisor (e.g. Q96, Q128 = 2^128).
    if is_power_of_two_u256(denom) {
        let shift = trailing_zeros_u256(denom);
        let (quot, has_rem) = div_u512_by_pow2(prod, shift);
        return match rounding {
            Rounding::Down => Ok(quot),
            Rounding::Up => {
                if has_rem {
                    checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
                } else {
                    Ok(quot)
                }
            }
        };
    }

    // Fast path 4 (2-limb divisor, e.g. sqrtPriceX96 / 1e36) & general 3/4-limb Knuth Algorithm D.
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

/// Modular inverse `625^-1 mod 2^64` and `2^(64k) mod 625` constants for exact division-free
/// `/ 10_000 = (/ 16) / 625` via Hensel lifting (`625 * INV_625 ≡ 1 (mod 2^64)`).
const INV_625_MOD_2_64: u64 = 0xd288_ce70_3afb_7e91;
const POW2_64_MOD_625: u64 = 366;
const POW2_128_MOD_625: u64 = 206;
const POW2_192_MOD_625: u64 = 396;
const POW2_256_MOD_625: u64 = 561;

#[inline]
const fn mod_625_from_u128_small_hi(s: u128) -> u64 {
    let (s_lo, s_hi) = split_u128(s);
    // Caller guarantees `s_hi < 1_024`, so `s_hi * 366 < 375_000`; one carry fold fits in `u64`.
    let (s2, carry) = s_lo.overflowing_add(s_hi.wrapping_mul(POW2_64_MOD_625));
    let s3 = s2.wrapping_add(if carry { POW2_64_MOD_625 } else { 0 });
    s3 % 625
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
    if bps == 0 || amount == 0 {
        return Ok(0);
    }
    if bps == BPS_DENOMINATOR {
        return Ok(amount);
    }
    let (p0, p1) = split_u128(u128::from(amount).wrapping_mul(u128::from(bps)));
    let low4 = p0 & 15;
    let x0 = (p0 >> 4) | (p1 << 60);
    let x1 = p1 >> 4;
    let (s2, carry) = x0.overflowing_add(x1.wrapping_mul(POW2_64_MOD_625));
    let rem625 = s2.wrapping_add(u64::from(carry).wrapping_mul(POW2_64_MOD_625)) % 625;
    // Since `0 <= q < 2^64` and `625 * q = X - rem625`, `q` is uniquely determined mod `2^64`.
    let q = x0.wrapping_sub(rem625).wrapping_mul(INV_625_MOD_2_64);
    Ok(match rounding {
        Rounding::Down => q,
        Rounding::Up => q.wrapping_add(u64::from((rem625 | low4) != 0)),
    })
}

#[inline]
fn apply_bps_u128_nonzero(amount: u128, bps: u32, rounding: Rounding) -> u128 {
    let (a0, a1) = split_u128(amount);
    let bps64 = u64::from(bps);
    let (p0, c) = split_u128(u128::from(a0).wrapping_mul(u128::from(bps64)));
    let (p1, p2) = mul_add_carry(0, a1, bps64, c);
    let low4 = p0 & 15;
    let x0 = (p0 >> 4) | (p1 << 60);
    let x1 = (p1 >> 4) | (p2 << 60);
    let x2 = p2 >> 4;

    let folded = u128::from(x0)
        .wrapping_add(u128::from(x1).wrapping_mul(u128::from(POW2_64_MOD_625)))
        .wrapping_add(u128::from(x2).wrapping_mul(u128::from(POW2_128_MOD_625)));
    let rem625 = mod_625_from_u128_small_hi(folded);

    let (y0, b0) = x0.overflowing_sub(rem625);
    let y1 = x1.wrapping_sub(u64::from(b0));
    let q0 = y0.wrapping_mul(INV_625_MOD_2_64);
    let (_, c1) = split_u128(u128::from(q0).wrapping_mul(625));
    let q1 = y1.wrapping_sub(c1).wrapping_mul(INV_625_MOD_2_64);

    let quot = u128_from_limbs(q0, q1);
    match rounding {
        Rounding::Down => quot,
        Rounding::Up => quot.wrapping_add(u128::from((rem625 | low4) != 0)),
    }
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
    if bps == 0 || amount == 0 {
        return Ok(0);
    }
    if bps == BPS_DENOMINATOR {
        return Ok(amount);
    }
    Ok(apply_bps_u128_nonzero(amount, bps, rounding))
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
    if bps == 0 {
        return Ok([0; 4]);
    }
    if bps == BPS_DENOMINATOR {
        return Ok(amount);
    }
    if (amount[2] | amount[3]) == 0 {
        let quot = apply_bps_u128_nonzero(u128_from_limbs(amount[0], amount[1]), bps, rounding);
        let (q0, q1) = split_u128(quot);
        return Ok([q0, q1, 0, 0]);
    }

    let ([p0, p1, p2, p3], p4) = mul_u256_by_u64_wide(amount, u64::from(bps));
    let low4 = p0 & 15;
    let x0 = (p0 >> 4) | (p1 << 60);
    let x1 = (p1 >> 4) | (p2 << 60);
    let x2 = (p2 >> 4) | (p3 << 60);
    let x3 = (p3 >> 4) | (p4 << 60);
    let x4 = p4 >> 4;

    // Compute rem_hi = X_hi mod 625 and rem625 = X mod 625 independently in parallel,
    // then run the high and low 2-limb Hensel lifts concurrently with zero inter-half carry.
    let folded_hi = u128::from(x2)
        .wrapping_add(u128::from(x3).wrapping_mul(u128::from(POW2_64_MOD_625)))
        .wrapping_add(u128::from(x4).wrapping_mul(u128::from(POW2_128_MOD_625)));
    let folded_all = u128::from(x0)
        .wrapping_add(u128::from(x1).wrapping_mul(u128::from(POW2_64_MOD_625)))
        .wrapping_add(u128::from(x2).wrapping_mul(u128::from(POW2_128_MOD_625)))
        .wrapping_add(u128::from(x3).wrapping_mul(u128::from(POW2_192_MOD_625)))
        .wrapping_add(u128::from(x4).wrapping_mul(u128::from(POW2_256_MOD_625)));
    let rem_hi = mod_625_from_u128_small_hi(folded_hi);
    let rem625 = mod_625_from_u128_small_hi(folded_all);

    // Parallel 2-limb Hensel exact division on high half (X_hi - rem_hi) / 625.
    let (y2, b2) = x2.overflowing_sub(rem_hi);
    let y3 = x3.wrapping_sub(u64::from(b2));
    let q2 = y2.wrapping_mul(INV_625_MOD_2_64);
    let (_, c3) = split_u128(u128::from(q2).wrapping_mul(625));
    let q3 = y3.wrapping_sub(c3).wrapping_mul(INV_625_MOD_2_64);

    // Parallel 2-limb Hensel exact division on low half (rem_hi * 2^128 + X_lo - rem625) / 625.
    let (y0, b0) = x0.overflowing_sub(rem625);
    let y1 = x1.wrapping_sub(u64::from(b0));
    let q0 = y0.wrapping_mul(INV_625_MOD_2_64);
    let (_, c1) = split_u128(u128::from(q0).wrapping_mul(625));
    let q1 = y1.wrapping_sub(c1).wrapping_mul(INV_625_MOD_2_64);

    let quot = [q0, q1, q2, q3];
    match rounding {
        Rounding::Down => Ok(quot),
        Rounding::Up => {
            if (rem625 | low4) == 0 {
                Ok(quot)
            } else {
                checked_inc_u256_strict(quot).ok_or(KernelMathError::Overflow)
            }
        }
    }
}

/// Branchless binary GCD over `u64` using `abs_diff`, `min`, and `trailing_zeros`.
#[inline]
const fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    if a == 0 {
        return b;
    }
    if b == 0 {
        return a;
    }
    let tz_a = a.trailing_zeros();
    let tz_b = b.trailing_zeros();
    let common_shift = if tz_a < tz_b { tz_a } else { tz_b };
    a = a.wrapping_shr(tz_a);
    b = b.wrapping_shr(tz_b);
    while a != b {
        let diff = a.abs_diff(b);
        let min_ab = if a < b { a } else { b };
        a = min_ab;
        b = diff.wrapping_shr(diff.trailing_zeros());
    }
    a.wrapping_shl(common_shift)
}

/// Unrolled even+odd 62-bit Lehmer-Euclid cosequence matrix on top 62-bit prefixes
/// `x >= y >= 1` (`x < 2^62`).
///
/// Returns nonnegative `(u00, u01, u10, u11)` with exact determinant
/// `u00 * u11 - u01 * u10 == 1` guaranteeing `0 < u00 * a - u01 * b < a` and
/// `0 < u11 * b - u10 * a <= b` whenever `u01 != 0`. Uses a division-free subtraction fast
/// path for small quotients `q in {1, 2}` (~58.5% of random steps and 100% of Fibonacci steps).
#[inline]
fn lehmer_62_matrix(mut x: u64, mut y: u64) -> (u64, u64, u64, u64) {
    let mut u00 = 1u64;
    let mut u01 = 0u64;
    let mut u10 = 0u64;
    let mut u11 = 1u64;

    loop {
        // Even step: reduce `x` by `q * y`.
        let diff = x.wrapping_sub(y);
        let (r, nu00, nu01) = if diff < y {
            (diff, u00.wrapping_add(u10), u01.wrapping_add(u11))
        } else {
            let diff2 = diff.wrapping_sub(y);
            if diff2 < y {
                (
                    diff2,
                    u00.wrapping_add(u10.wrapping_shl(1)),
                    u01.wrapping_add(u11.wrapping_shl(1)),
                )
            } else {
                let q = x.checked_div(y).unwrap_or(0);
                (
                    x.wrapping_sub(q.wrapping_mul(y)),
                    u00.wrapping_add(q.wrapping_mul(u10)),
                    u01.wrapping_add(q.wrapping_mul(u11)),
                )
            }
        };
        if r < nu01 || y.wrapping_sub(r) < nu00.wrapping_add(u10) {
            break;
        }
        x = r;
        u00 = nu00;
        u01 = nu01;

        // Odd step: reduce `y` by `q * x`.
        let diff = y.wrapping_sub(x);
        let (r, nu10, nu11) = if diff < x {
            (diff, u10.wrapping_add(u00), u11.wrapping_add(u01))
        } else {
            let diff2 = diff.wrapping_sub(x);
            if diff2 < x {
                (
                    diff2,
                    u10.wrapping_add(u00.wrapping_shl(1)),
                    u11.wrapping_add(u01.wrapping_shl(1)),
                )
            } else {
                let q = y.checked_div(x).unwrap_or(0);
                (
                    y.wrapping_sub(q.wrapping_mul(x)),
                    u10.wrapping_add(q.wrapping_mul(u00)),
                    u11.wrapping_add(q.wrapping_mul(u01)),
                )
            }
        };
        if r < nu10 || x.wrapping_sub(r) < nu11.wrapping_add(u01) {
            break;
        }
        y = r;
        u10 = nu10;
        u11 = nu11;
    }

    (u00, u01, u10, u11)
}

/// Computes exact `c_lhs * lhs - c_rhs * rhs` knowing the exact mathematical result satisfies
/// `0 <= res <= max(lhs, rhs) < 2^256`, specializing to 3 limbs when `(lhs[3] | rhs[3]) == 0`.
#[inline]
fn lehmer_sub_u256(lhs: U256Limbs, c_lhs: u64, rhs: U256Limbs, c_rhs: u64) -> U256Limbs {
    let cl = u128::from(c_lhs);
    let cr = u128::from(c_rhs);
    let (p0, cp) = split_u128(u128::from(lhs[0]).wrapping_mul(cl));
    let (p1, cp) = mul_add_carry(0, lhs[1], c_lhs, cp);
    let (q0, cq) = split_u128(u128::from(rhs[0]).wrapping_mul(cr));
    let (q1, cq) = mul_add_carry(0, rhs[1], c_rhs, cq);

    if (lhs[3] | rhs[3]) == 0 {
        let p2 = lhs[2].wrapping_mul(c_lhs).wrapping_add(cp);
        let q2 = rhs[2].wrapping_mul(c_rhs).wrapping_add(cq);
        let (d0, b0) = p0.overflowing_sub(q0);
        let (t1, b1a) = p1.overflowing_sub(q1);
        let (d1, b1b) = t1.overflowing_sub(u64::from(b0));
        let d2 = p2.wrapping_sub(q2).wrapping_sub(u64::from(b1a || b1b));
        return [d0, d1, d2, 0];
    }

    let (p2, cp) = mul_add_carry(0, lhs[2], c_lhs, cp);
    let p3 = lhs[3].wrapping_mul(c_lhs).wrapping_add(cp);
    let (q2, cq) = mul_add_carry(0, rhs[2], c_rhs, cq);
    let q3 = rhs[3].wrapping_mul(c_rhs).wrapping_add(cq);
    let (diff, _) = sub_u256_borrow([p0, p1, p2, p3], [q0, q1, q2, q3]);
    diff
}

/// Extracts aligned top 62-bit prefixes `(x_hat, y_hat)` (`2^61 <= x_hat < 2^62`, `y_hat <= x_hat`)
/// from two 256-bit integers satisfying `a >= b` and `(a[2] | a[3]) != 0`.
#[inline]
const fn extract_top_62_u256(a: U256Limbs, b: U256Limbs) -> (u64, u64) {
    let (a_hi, a_lo, b_hi, b_lo) = if a[3] != 0 {
        (a[3], a[2], b[3], b[2])
    } else {
        (a[2], a[1], b[2], b[1])
    };
    let lz = a_hi.leading_zeros();
    if lz == 0 {
        (a_hi >> 2, b_hi >> 2)
    } else if lz == 1 {
        (a_hi >> 1, b_hi >> 1)
    } else if lz == 2 {
        (a_hi, b_hi)
    } else {
        let sh = lz.wrapping_sub(2);
        let inv = 64u32.wrapping_sub(sh);
        (
            a_hi.wrapping_shl(sh) | a_lo.wrapping_shr(inv),
            b_hi.wrapping_shl(sh) | b_lo.wrapping_shr(inv),
        )
    }
}

/// Exact greatest common divisor over `u128` (62-bit Lehmer-Euclid with branchless `gcd_u64`
/// handoff, panic-free and allocation-free).
#[must_use]
pub fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    loop {
        if a < b {
            core::mem::swap(&mut a, &mut b);
        }
        if b == 0 {
            return a;
        }
        let (a_lo, a_hi) = split_u128(a);
        if a_hi == 0 {
            let (b_lo, _) = split_u128(b);
            return u128::from(gcd_u64(a_lo, b_lo));
        }

        // `a >= 2^64` => `leading_zeros(a) <= 63` => `shift = 66 - lz` in `3..=66`.
        let shift = 66u32.wrapping_sub(a.leading_zeros());
        let (x_hat, _) = split_u128(a.wrapping_shr(shift));
        let (y_hat, _) = split_u128(b.wrapping_shr(shift));

        if y_hat == 0 {
            let rem = a.checked_rem(b).unwrap_or(0);
            a = b;
            b = rem;
            continue;
        }

        let (u00, u01, u10, u11) = lehmer_62_matrix(x_hat, y_hat);
        if u01 == 0 {
            if (a >> 2) >= b {
                let rem = a.checked_rem(b).unwrap_or(0);
                a = b;
                b = rem;
            } else {
                a = a.wrapping_sub(b);
            }
        } else if u10 == 0 {
            a = u128::from(u00)
                .wrapping_mul(a)
                .wrapping_sub(u128::from(u01).wrapping_mul(b));
        } else {
            let new_a = u128::from(u00)
                .wrapping_mul(a)
                .wrapping_sub(u128::from(u01).wrapping_mul(b));
            let new_b = u128::from(u11)
                .wrapping_mul(b)
                .wrapping_sub(u128::from(u10).wrapping_mul(a));
            a = new_a;
            b = new_b;
        }
    }
}

/// Exact greatest common divisor over 4-limb 256-bit integers (unrolled 62-bit Lehmer-Euclid with
/// 3-limb specialized linear combinations and fast `gcd_u128` / `gcd_u64` handoff).
///
/// Used by `hpm-domain::Ratio` to normalize `(num, den)` so `Eq`, `Hash`, and `Ord` are
/// mathematically consistent.
#[must_use]
pub fn gcd_u256(mut a: U256Limbs, mut b: U256Limbs) -> U256Limbs {
    loop {
        if cmp_u256(a, b) == core::cmp::Ordering::Less {
            core::mem::swap(&mut a, &mut b);
        }
        if is_zero_u256(b) {
            return a;
        }
        if (a[2] | a[3]) == 0 {
            let g = gcd_u128(u128_from_limbs(a[0], a[1]), u128_from_limbs(b[0], b[1]));
            let (lo, hi) = split_u128(g);
            return [lo, hi, 0, 0];
        }

        let (x_hat, y_hat) = extract_top_62_u256(a, b);
        if y_hat == 0 {
            let (_, rem) = div_u512_by_u256_general([0, 0, 0, 0], a, b);
            a = b;
            b = rem;
            continue;
        }

        let (u00, u01, u10, u11) = lehmer_62_matrix(x_hat, y_hat);
        if u01 == 0 {
            if x_hat >= y_hat.saturating_mul(4) {
                let (_, rem) = div_u512_by_u256_general([0, 0, 0, 0], a, b);
                a = b;
                b = rem;
            } else {
                let (diff, _) = sub_u256_borrow(a, b);
                a = diff;
            }
        } else if u10 == 0 {
            a = lehmer_sub_u256(a, u00, b, u01);
        } else {
            let new_a = lehmer_sub_u256(a, u00, b, u01);
            let new_b = lehmer_sub_u256(b, u11, a, u10);
            a = new_a;
            b = new_b;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, Strategy, any, prop_assert_eq, prop_oneof, proptest};

    use super::{
        BPS_DENOMINATOR, KernelMathError, Rounding, U256Limbs, apply_bps_u64, apply_bps_u128,
        apply_bps_u256, checked_inc_u256_strict, checked_mul_div_u64, checked_mul_div_u128,
        checked_mul_div_u256, cmp_u256, div_u512_by_u256_general, gcd_u128, gcd_u256, is_zero_u256,
        mul_div_ceil_u64, mul_div_ceil_u128, mul_div_floor_u64, mul_div_floor_u128, mul_u256_wide,
        sub_u256_borrow,
    };

    /// Reference bit-by-bit 1-bit shift left for differential testing.
    const fn shl1_u256_ref(a: U256Limbs, carry_in: u64) -> (U256Limbs, bool) {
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

    /// Reference bit-by-bit 1-bit shift right for differential testing.
    const fn shr1_u256_ref(a: U256Limbs) -> U256Limbs {
        [
            (a[0] >> 1) | (a[1] << 63),
            (a[1] >> 1) | (a[2] << 63),
            (a[2] >> 1) | (a[3] << 63),
            a[3] >> 1,
        ]
    }

    /// Reference 4x4 schoolbook multiply for differential testing.
    fn mul_u256_wide_ref(lhs: U256Limbs, rhs: U256Limbs) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut idx_a = 0usize;
        while idx_a < 4 {
            let limb_a = lhs.get(idx_a).copied().map_or(0, u128::from);
            let mut carry = 0u128;
            let mut idx_b = 0usize;
            while idx_b < 4 {
                let limb_b = rhs.get(idx_b).copied().map_or(0, u128::from);
                let out_idx = idx_a.wrapping_add(idx_b);
                let existing = out.get(out_idx).copied().map_or(0, u128::from);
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
            if let Some(slot) = out.get_mut(idx_a.wrapping_add(4)) {
                *slot = u64::try_from(carry).unwrap_or(0);
            }
            idx_a = idx_a.wrapping_add(1);
        }
        out
    }

    /// Reference bit-by-bit restoring binary division `(hi * 2^256 + lo) / denom` (`hi < denom`).
    fn div_u512_by_u256_restoring_ref(
        hi: U256Limbs,
        lo: U256Limbs,
        denom: U256Limbs,
    ) -> (U256Limbs, U256Limbs) {
        let mut rem = hi;
        let mut quot = [0u64; 4];
        let mut limb_rev = 4usize;
        while limb_rev > 0 {
            limb_rev = limb_rev.wrapping_sub(1);
            let lo_limb = lo.get(limb_rev).copied().unwrap_or(0);
            let mut q_limb = 0u64;
            let mut bit = 64u32;
            while bit > 0 {
                bit = bit.wrapping_sub(1);
                let next_bit = (lo_limb.wrapping_shr(bit)) & 1;
                let (shifted, overflow) = shl1_u256_ref(rem, next_bit);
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

    /// Reference checked `mul_div` over `U256Limbs` using the restoring binary divider.
    fn checked_mul_div_u256_ref(
        lhs: U256Limbs,
        rhs: U256Limbs,
        denom: U256Limbs,
        rounding: Rounding,
    ) -> Result<U256Limbs, KernelMathError> {
        if is_zero_u256(denom) {
            return Err(KernelMathError::DivisionByZero);
        }
        let prod = mul_u256_wide_ref(lhs, rhs);
        let hi = [prod[4], prod[5], prod[6], prod[7]];
        let lo = [prod[0], prod[1], prod[2], prod[3]];
        if cmp_u256(hi, denom) != core::cmp::Ordering::Less {
            return Err(KernelMathError::Overflow);
        }
        let (quot, rem) = div_u512_by_u256_restoring_ref(hi, lo, denom);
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

    /// Reference 1-bit-at-a-time binary Stein GCD for differential testing.
    fn gcd_u256_ref(mut a: U256Limbs, mut b: U256Limbs) -> U256Limbs {
        if is_zero_u256(a) {
            return b;
        }
        if is_zero_u256(b) {
            return a;
        }
        let mut shift: u32 = 0;
        while ((a[0] | b[0]) & 1) == 0 {
            a = shr1_u256_ref(a);
            b = shr1_u256_ref(b);
            shift = shift.wrapping_add(1);
        }
        while (a[0] & 1) == 0 {
            a = shr1_u256_ref(a);
        }
        while !is_zero_u256(b) {
            while (b[0] & 1) == 0 {
                b = shr1_u256_ref(b);
            }
            if cmp_u256(a, b) == core::cmp::Ordering::Greater {
                core::mem::swap(&mut a, &mut b);
            }
            let (diff, _) = sub_u256_borrow(b, a);
            b = diff;
        }
        let mut k = 0u32;
        while k < shift {
            let (shifted, _) = shl1_u256_ref(a, 0);
            a = shifted;
            k = k.wrapping_add(1);
        }
        a
    }

    fn u256_limb_strategy() -> impl Strategy<Value = U256Limbs> {
        let interesting_limb = prop_oneof![
            any::<u64>(),
            proptest::prelude::Just(0u64),
            proptest::prelude::Just(1u64),
            proptest::prelude::Just(u64::MAX),
            proptest::prelude::Just(u64::MAX - 1),
            proptest::prelude::Just(1u64 << 63),
            proptest::prelude::Just((1u64 << 63) - 1),
        ];
        prop_oneof![
            // Full 4-limb
            (
                interesting_limb.clone(),
                interesting_limb.clone(),
                interesting_limb.clone(),
                interesting_limb.clone(),
            )
                .prop_map(<[u64; 4]>::from),
            // 3-limb
            (
                interesting_limb.clone(),
                interesting_limb.clone(),
                interesting_limb.clone(),
            )
                .prop_map(|(l0, l1, l2)| [l0, l1, l2, 0]),
            // 2-limb (e.g. sqrtPriceX96, 1e36)
            (interesting_limb.clone(), interesting_limb.clone())
                .prop_map(|(l0, l1)| [l0, l1, 0, 0]),
            // 1-limb (e.g. WAD, BPS)
            interesting_limb.prop_map(|l0| [l0, 0, 0, 0]),
            // Power of two (2^0..2^255)
            (0u32..256u32).prop_map(|bit| {
                let mut limbs = [0u64; 4];
                let idx = usize::try_from(bit >> 6).unwrap_or(0);
                if let Some(slot) = limbs.get_mut(idx) {
                    *slot = 1u64.wrapping_shl(bit & 63);
                }
                limbs
            }),
        ]
    }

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

        #[test]
        fn prop_mul_u256_wide_matches_reference(
            lhs in u256_limb_strategy(),
            rhs in u256_limb_strategy(),
        ) {
            prop_assert_eq!(
                mul_u256_wide(lhs, rhs),
                mul_u256_wide_ref(lhs, rhs),
                "unrolled 4x4 schoolbook multiply must match reference bit-for-bit"
            );
        }

        #[test]
        fn prop_div_u512_by_u256_knuth_matches_restoring_reference(
            lo in u256_limb_strategy(),
            raw_hi in u256_limb_strategy(),
            raw_denom in u256_limb_strategy(),
        ) {
            let denom = if is_zero_u256(raw_denom) {
                [1, 0, 0, 0]
            } else {
                raw_denom
            };
            // Ensure precondition hi < denom deterministically across all active limb widths.
            let hi = if cmp_u256(raw_hi, denom) == core::cmp::Ordering::Less {
                raw_hi
            } else {
                let (_, rem) = div_u512_by_u256_restoring_ref([0; 4], raw_hi, denom);
                rem
            };
            let actual = div_u512_by_u256_general(hi, lo, denom);
            let expected = div_u512_by_u256_restoring_ref(hi, lo, denom);
            prop_assert_eq!(
                actual,
                expected,
                "Knuth Algorithm D must match bit-by-bit restoring division bit-for-bit"
            );
        }

        #[test]
        fn prop_checked_mul_div_u256_matches_restoring_reference(
            lhs in u256_limb_strategy(),
            rhs in u256_limb_strategy(),
            denom in u256_limb_strategy(),
        ) {
            prop_assert_eq!(
                checked_mul_div_u256(lhs, rhs, denom, Rounding::Down),
                checked_mul_div_u256_ref(lhs, rhs, denom, Rounding::Down),
                "checked_mul_div_u256 Down must match reference across all fast paths"
            );
            prop_assert_eq!(
                checked_mul_div_u256(lhs, rhs, denom, Rounding::Up),
                checked_mul_div_u256_ref(lhs, rhs, denom, Rounding::Up),
                "checked_mul_div_u256 Up must match reference across all fast paths"
            );
        }

        #[test]
        fn prop_gcd_u256_matches_bit_stein_reference(
            a in u256_limb_strategy(),
            b in u256_limb_strategy(),
        ) {
            prop_assert_eq!(
                gcd_u256(a, b),
                gcd_u256_ref(a, b),
                "multi-bit Stein + u128 handoff gcd_u256 must match reference bit-for-bit"
            );
        }
    }

    #[test]
    fn knuth_add_back_corner_cases() {
        // Classic Knuth Algorithm D add-back vectors (qhat == q_true + 1) across n = 3 and n = 4,
        // both already normalized (shift = 0) and shifted right by 1..63 bits!
        let base_vectors: [(U256Limbs, U256Limbs, U256Limbs); 10] = [
            // n = 3 exact add-back: v = [MAX, 0, 2^63, 0], hi = [MAX-2, 2^63, 2^63-1, 0], lo = [0; 4]
            (
                [u64::MAX - 2, 1u64 << 63, (1u64 << 63) - 1, 0],
                [0, 0, 0, 0],
                [u64::MAX, 0, 1u64 << 63, 0],
            ),
            // n = 4 exact add-back: v = [MAX, MAX, 0, 2^63]
            (
                [u64::MAX - 1, u64::MAX - 2, 1u64 << 63, (1u64 << 63) - 1],
                [0, 0, 0, 0],
                [u64::MAX, u64::MAX, 0, 1u64 << 63],
            ),
            // n = 4 high-second-limb corner: v = [0, 0, MAX, 2^63], u_hi == v_top
            (
                [0, 0, u64::MAX - 1, 1u64 << 63],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [0, 0, u64::MAX, 1u64 << 63],
            ),
            // n = 4 v = [MAX, 0, MAX, 2^63], u_hi == v_top and add-back pressure
            (
                [u64::MAX - 1, 0, u64::MAX, 1u64 << 63],
                [0, u64::MAX, 0, u64::MAX],
                [u64::MAX, 0, u64::MAX, 1u64 << 63],
            ),
            // n = 4 unnormalized shift = 63: v = [MAX, 0, 0, 1]
            (
                [u64::MAX, u64::MAX, u64::MAX, 0],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, 0, 0, 1],
            ),
            // n = 3 unnormalized shift = 63: v = [MAX, 0, 1, 0]
            (
                [u64::MAX, u64::MAX, 0, 0],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, 0, 1, 0],
            ),
            // n = 2 sqrtPriceX96 / 1e36-like unnormalized divisor
            (
                [0xFFFF_FFFF_FFFF_FFFE, 0x0000_0001_0000_0000, 0, 0],
                [u64::MAX, 0, u64::MAX, u64::MAX],
                [u64::MAX, 0x0000_0001_0000_0000, 0, 0],
            ),
            // n = 2 normalized max quotient ([u64::MAX; 4])
            (
                [u64::MAX - 1, 1u64 << 63, 0, 0],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, 1u64 << 63, 0, 0],
            ),
            // n = 4 max quotient with remainder == denom - 1
            (
                [u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            ),
            // n = 1 single-limb divisor max quotient
            (
                [u64::MAX - 1, 0, 0, 0],
                [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
                [u64::MAX, 0, 0, 0],
            ),
        ];

        for &(hi, lo, denom) in &base_vectors {
            let actual = div_u512_by_u256_general(hi, lo, denom);
            let expected = div_u512_by_u256_restoring_ref(hi, lo, denom);
            assert_eq!(
                actual, expected,
                "Knuth D must match restoring reference on corner vector ({hi:?}, {lo:?}, {denom:?})"
            );
        }
    }

    #[test]
    fn power_of_two_and_gcd_corner_cases() {
        // Power-of-two denominators: 2^0, 2^1, Q64, Q96, 2^127, Q128, 2^192, 2^255.
        let pow2_shifts = [0u32, 1, 31, 63, 64, 96, 127, 128, 160, 192, 254, 255];
        let sample_operands: [U256Limbs; 6] = [
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [u64::MAX, u64::MAX, 0, 0],
            [0x1234_5678_9ABC_DEF0, 0xFEDC_BA98_7654_3210, 0x0001_0002, 0],
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            [1, 0, 0, 1u64 << 63],
        ];
        for shift in pow2_shifts {
            let mut denom = [0u64; 4];
            let limb_idx = usize::try_from(shift >> 6).unwrap_or(0);
            if let Some(slot) = denom.get_mut(limb_idx) {
                *slot = 1u64.wrapping_shl(shift & 63);
            }
            for &lhs in &sample_operands {
                for &rhs in &sample_operands {
                    assert_eq!(
                        checked_mul_div_u256(lhs, rhs, denom, Rounding::Down),
                        checked_mul_div_u256_ref(lhs, rhs, denom, Rounding::Down),
                        "pow2 shift={shift} Down must match reference for ({lhs:?}, {rhs:?})"
                    );
                    assert_eq!(
                        checked_mul_div_u256(lhs, rhs, denom, Rounding::Up),
                        checked_mul_div_u256_ref(lhs, rhs, denom, Rounding::Up),
                        "pow2 shift={shift} Up must match reference for ({lhs:?}, {rhs:?})"
                    );
                }
            }
        }

        // Ceiling overflow boundary on U256::MAX with non-zero remainder vs zero remainder!
        let max_u256 = [u64::MAX; 4];
        let pow2_255 = [0, 0, 0, 1u64 << 63];
        assert_eq!(
            checked_mul_div_u256(max_u256, pow2_255, pow2_255, Rounding::Down),
            Ok(max_u256),
            "exact U256::MAX * 2^255 / 2^255 Down == U256::MAX"
        );
        assert_eq!(
            checked_mul_div_u256(max_u256, pow2_255, pow2_255, Rounding::Up),
            Ok(max_u256),
            "exact U256::MAX * 2^255 / 2^255 Up == U256::MAX (zero rem)"
        );
        // lhs * 6 = 5 * (2^256 - 1) + 3 => floor == U256::MAX, ceil overflows U256.
        let ceil_ovf_lhs = [
            0x5555_5555_5555_5555u64,
            0x5555_5555_5555_5555u64,
            0x5555_5555_5555_5555u64,
            0xD555_5555_5555_5555u64,
        ];
        assert_eq!(
            checked_mul_div_u256(ceil_ovf_lhs, [6, 0, 0, 0], [5, 0, 0, 0], Rounding::Down),
            Ok(max_u256),
            "DEF-LS-01 U256 floor == U256::MAX"
        );
        assert_eq!(
            checked_mul_div_u256(ceil_ovf_lhs, [6, 0, 0, 0], [5, 0, 0, 0], Rounding::Up),
            Err(KernelMathError::Overflow),
            "DEF-LS-01 U256 ceil overflows when floor == U256::MAX and rem > 0"
        );
        assert_eq!(
            gcd_u256([0, 0, 0, 1u64 << 63], [0, 0, 0, 1u64 << 63]),
            [0, 0, 0, 1u64 << 63],
            "gcd(2^255, 2^255) == 2^255"
        );
        assert_eq!(
            gcd_u256([1, 0, 0, 1u64 << 63], [1, 0, 0, 1u64 << 63]),
            [1, 0, 0, 1u64 << 63],
            "gcd(x, x) == x for odd 256-bit x"
        );
        assert_eq!(
            gcd_u256(max_u256, [0, 0, 0, 1u64 << 63]),
            [1, 0, 0, 0],
            "gcd(2^256 - 1, 2^255) == 1"
        );
    }

    #[test]
    fn moller_granlund_udiv_2by1_norm_matches_exact_u128_division() {
        let edge_ds = [
            1u64 << 63,
            (1u64 << 63) | 1,
            (1u64 << 63) | 0xFFFF_FFFF,
            0xC000_0000_0000_0000,
            0xAAAA_AAAA_AAAA_AAAA,
            u64::MAX - 2,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &den in &edge_ds {
            let recip = super::reciprocal_2by1(den);
            let edge_u1s = [
                0u64,
                1,
                den / 2,
                den.saturating_sub(2),
                den.saturating_sub(1),
            ];
            let edge_u0s = [0u64, 1, den.saturating_sub(1), den, u64::MAX - 1, u64::MAX];
            for &u1 in &edge_u1s {
                for &u0 in &edge_u0s {
                    let (quot, rem) = super::udiv_2by1_norm(u1, u0, den, recip);
                    let full = super::u128_from_limbs(u0, u1);
                    let expected_q = full / u128::from(den);
                    let expected_r = full % u128::from(den);
                    assert_eq!(
                        u128::from(quot),
                        expected_q,
                        "q mismatch for ({u1:#x}, {u0:#x}) / {den:#x}"
                    );
                    assert_eq!(
                        u128::from(rem),
                        expected_r,
                        "r mismatch for ({u1:#x}, {u0:#x}) / {den:#x}"
                    );
                }
            }
        }

        // Deterministic xorshift64 sweep over 50_000 normalized triples.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..50_000 {
            let den = next() | (1u64 << 63);
            let u1 = next() % den;
            let u0 = next();
            let recip = super::reciprocal_2by1(den);
            let (quot, rem) = super::udiv_2by1_norm(u1, u0, den, recip);
            let full = super::u128_from_limbs(u0, u1);
            assert_eq!(u128::from(quot), full / u128::from(den));
            assert_eq!(u128::from(rem), full % u128::from(den));
        }
    }

    fn gcd_u128_ref(mut a: u128, mut b: u128) -> u128 {
        while b != 0 {
            let r = a.checked_rem(b).unwrap_or(0);
            a = b;
            b = r;
        }
        a
    }

    const fn add_u256_test(a: U256Limbs, b: U256Limbs) -> (U256Limbs, bool) {
        let (s0, c0) = a[0].overflowing_add(b[0]);
        let (t1, c1a) = a[1].overflowing_add(b[1]);
        let (s1, c1b) = t1.overflowing_add(if c0 { 1 } else { 0 });
        let (t2, c2a) = a[2].overflowing_add(b[2]);
        let (s2, c2b) = t2.overflowing_add(if c1a || c1b { 1 } else { 0 });
        let (t3, c3a) = a[3].overflowing_add(b[3]);
        let (s3, c3b) = t3.overflowing_add(if c2a || c2b { 1 } else { 0 });
        ([s0, s1, s2, s3], c3a || c3b)
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive mathematical parity suite across edge cases, all 256-bit Fibonacci pairs, and 12,000+ random/adversarial pairs"
    )]
    fn lehmer_62_gcd_exhaustive_mathematical_parity_and_divisibility() {
        // 1. Edge cases for gcd_u64, gcd_u128, gcd_u256: zero, one, equal, powers of 2, MAX.
        let edges_128: [u128; 16] = [
            0,
            1,
            2,
            3,
            u128::from(u64::MAX - 1),
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) + 1,
            (1u128 << 65) - 1,
            1u128 << 96,
            (1u128 << 127) - 1,
            1u128 << 127,
            (1u128 << 127) + 1,
            u128::MAX - 2,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in &edges_128 {
            for &b in &edges_128 {
                let g = gcd_u128(a, b);
                let expected = gcd_u128_ref(a, b);
                assert_eq!(g, expected, "gcd_u128({a:#x}, {b:#x}) mismatch");
                if g != 0 {
                    assert_eq!(a % g, 0);
                    assert_eq!(b % g, 0);
                    assert_eq!(gcd_u128(a / g, b / g), 1);
                }
            }
        }

        let mut edges_256: std::vec::Vec<U256Limbs> = std::vec![
            [0, 0, 0, 0],
            [1, 0, 0, 0],
            [2, 0, 0, 0],
            [3, 0, 0, 0],
            [u64::MAX, 0, 0, 0],
            [0, 1, 0, 0],
            [u64::MAX, u64::MAX, 0, 0],
            [0, 0, 1, 0],
            [1, 0, 1, 0],
            [u64::MAX, u64::MAX, u64::MAX, 0],
            [0, 0, 0, 1],
            [1, 0, 0, 1],
            [0, 0, 0, 1u64 << 61],
            [0, 0, 0, 1u64 << 62],
            [0, 0, 0, 1u64 << 63],
            [1, 0, 0, 1u64 << 63],
            [u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX],
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
        ];
        // Add powers of two across all 256 bit boundaries and top-62-bit agreement adversarial pairs.
        for bit in [
            0u32, 1, 61, 62, 63, 64, 65, 126, 127, 128, 190, 191, 192, 253, 254, 255,
        ] {
            let mut p = [0u64; 4];
            if let Some(slot) = p.get_mut(usize::try_from(bit / 64).unwrap_or(0)) {
                *slot = 1u64 << (bit % 64);
            }
            edges_256.push(p);
        }
        // Pairs agreeing in top 62 bits (forces u01 == 0 subtraction fallback).
        let base_high = [
            0x1111_2222_3333_4445u64,
            0xAAAA_BBBB_CCCC_DDDD,
            0x1234_5678_9ABC_DEF0,
            0xFEDC_BA98_7654_3210,
        ];
        edges_256.push(base_high);
        edges_256.push([
            base_high[0].wrapping_add(7),
            base_high[1],
            base_high[2],
            base_high[3],
        ]);
        edges_256.push([
            base_high[0],
            base_high[1].wrapping_add(1),
            base_high[2],
            base_high[3],
        ]);

        for &a in &edges_256 {
            for &b in &edges_256 {
                let g = gcd_u256(a, b);
                let expected = gcd_u256_ref(a, b);
                assert_eq!(g, expected, "gcd_u256({a:?}, {b:?}) mismatch");
                if !is_zero_u256(g) {
                    let (qa, ra) = div_u512_by_u256_general([0, 0, 0, 0], a, g);
                    let (qb, rb) = div_u512_by_u256_general([0, 0, 0, 0], b, g);
                    assert!(is_zero_u256(ra), "g must divide a");
                    assert!(is_zero_u256(rb), "g must divide b");
                    assert_eq!(gcd_u256(qa, qb), [1, 0, 0, 0], "gcd(a/g, b/g) must be 1");
                }
            }
        }

        // 2. ALL consecutive Fibonacci pairs up to 256-bit (worst-case Euclidean & Lehmer inputs!).
        let mut fibs: std::vec::Vec<U256Limbs> = std::vec![[1, 0, 0, 0], [1, 0, 0, 0]];
        loop {
            let n = fibs.len();
            let prev1 = fibs.get(n - 1).copied().unwrap();
            let prev2 = fibs.get(n - 2).copied().unwrap();
            let (sum, ovf) = add_u256_test(prev1, prev2);
            if ovf {
                break;
            }
            fibs.push(sum);
        }
        assert!(
            fibs.len() > 360,
            "expected >= 360 256-bit Fibonacci numbers"
        );
        for win in fibs.windows(2) {
            let f_prev = win.first().copied().unwrap();
            let f_curr = win.get(1).copied().unwrap();
            assert_eq!(gcd_u256(f_curr, f_prev), [1, 0, 0, 0]);
            assert_eq!(gcd_u256(f_prev, f_curr), [1, 0, 0, 0]);
            // Verify Fibonacci pairs fitting in u128 too.
            if (f_curr[2] | f_curr[3]) == 0 {
                let a128 = super::u128_from_limbs(f_curr[0], f_curr[1]);
                let b128 = super::u128_from_limbs(f_prev[0], f_prev[1]);
                assert_eq!(gcd_u128(a128, b128), 1);
            }
        }
        // Scaled Fibonacci pairs `gcd(k * F(n), k * F(n-1)) == k` for multi-limb `k`.
        let k_scale: U256Limbs = [0x9E37_79B9_7F4A_7C15, 0xBF58_476D_1CE4_E5B9, 0, 0];
        for idx in [10usize, 50, 100, 150, 180] {
            let f1 = fibs.get(idx).copied().unwrap();
            let f0 = fibs.get(idx - 1).copied().unwrap();
            let p1 = mul_u256_wide(k_scale, f1);
            let p0 = mul_u256_wide(k_scale, f0);
            if (p1[4] | p1[5] | p1[6] | p1[7] | p0[4] | p0[5] | p0[6] | p0[7]) == 0 {
                let a = [p1[0], p1[1], p1[2], p1[3]];
                let b = [p0[0], p0[1], p0[2], p0[3]];
                assert_eq!(gcd_u256(a, b), k_scale);
            }
        }

        // 3. >= 10,000 deterministic random & adversarial 64/128/192/256-bit pairs (including
        //    large-quotient, small-quotient, shared-factor, and exact divisibility checks!).
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        // 4,000 u128 pairs across bit widths 1..=128 + large quotients + shared factors.
        for i in 0..4_000u32 {
            let shift_a = u32::try_from(next() % 128).unwrap();
            let shift_b = if i % 4 == 0 {
                // Large quotient regime
                u32::try_from(next() % 96).unwrap()
            } else {
                u32::try_from(next() % 128).unwrap()
            };
            let raw_a = super::u128_from_limbs(next(), next()) >> shift_a;
            let raw_b = super::u128_from_limbs(next(), next()) >> shift_b;
            let (a, b) = if i % 5 == 0 {
                let factor = u128::from(next() | 1);
                (
                    (raw_a >> 64).wrapping_mul(factor),
                    (raw_b >> 64).wrapping_mul(factor),
                )
            } else {
                (raw_a, raw_b)
            };
            let g = gcd_u128(a, b);
            assert_eq!(g, gcd_u128_ref(a, b), "u128 random iter {i}");
            if g != 0 {
                assert_eq!(a % g, 0);
                assert_eq!(b % g, 0);
                assert_eq!(gcd_u128(a / g, b / g), 1);
            }
        }

        // 7,000 U256 pairs across 64/128/192/256-bit, large-quotient, top-bit-agreeing, and shared-factor.
        for i in 0..7_000u32 {
            let mut a = [next(), next(), next(), next()];
            let mut b = [next(), next(), next(), next()];
            match i % 7 {
                0 => {
                    // Full 256-bit coprime/general
                }
                1 => {
                    // 192-bit (3-limb specialization!)
                    a[3] = 0;
                    b[3] = 0;
                }
                2 => {
                    // Large quotient: 256-bit vs 64-bit / 128-bit
                    b[2] = 0;
                    b[3] = 0;
                    if i % 2 == 0 {
                        b[1] = 0;
                    }
                }
                3 => {
                    // Agreeing top 64-128 bits (small difference)
                    b[3] = a[3];
                    b[2] = a[2];
                }
                4 => {
                    // Shared 128-bit common factor!
                    let f = [next() | 1, next(), 0, 0];
                    let ma = [next(), next(), 0, 0];
                    let mb = [next(), next(), 0, 0];
                    let pa = mul_u256_wide(f, ma);
                    let pb = mul_u256_wide(f, mb);
                    a = [pa[0], pa[1], pa[2], pa[3]];
                    b = [pb[0], pb[1], pb[2], pb[3]];
                }
                5 => {
                    // Powers of two mixed with odd residues
                    let tz = next() % 64;
                    a[0] &= !0u64 << tz;
                    b[0] &= !0u64 << (next() % 64);
                }
                _ => {
                    // 128-bit via U256 entry
                    a[2] = 0;
                    a[3] = 0;
                    b[2] = 0;
                    b[3] = 0;
                }
            }
            let g = gcd_u256(a, b);
            assert_eq!(g, gcd_u256_ref(a, b), "u256 random iter {i} ({a:?}, {b:?})");
            if !is_zero_u256(g) {
                let (qa, ra) = div_u512_by_u256_general([0, 0, 0, 0], a, g);
                let (qb, rb) = div_u512_by_u256_general([0, 0, 0, 0], b, g);
                assert!(is_zero_u256(ra), "iter {i}: g must divide a");
                assert!(is_zero_u256(rb), "iter {i}: g must divide b");
                assert_eq!(
                    gcd_u256(qa, qb),
                    [1, 0, 0, 0],
                    "iter {i}: gcd(a/g, b/g) == 1"
                );
            }
        }
    }

    #[test]
    fn hensel_bps_edges_match_checked_mul_div() {
        assert_eq!(
            apply_bps_u64(1, BPS_DENOMINATOR + 1, Rounding::Down),
            Err(KernelMathError::InvalidBps)
        );
        assert_eq!(
            apply_bps_u128(1, BPS_DENOMINATOR + 1, Rounding::Up),
            Err(KernelMathError::InvalidBps)
        );
        assert_eq!(
            apply_bps_u256([1, 0, 0, 0], BPS_DENOMINATOR + 1, Rounding::Up),
            Err(KernelMathError::InvalidBps)
        );

        let edge_bps = [0u32, 1, 2, 15, 16, 17, 624, 625, 626, 5_000, 9_999, 10_000];
        let edge_u64 = [
            0u64,
            1,
            15,
            16,
            625,
            9_999,
            10_000,
            10_001,
            u64::MAX - 10_000,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &a in &edge_u64 {
            for &bps in &edge_bps {
                for r in [Rounding::Down, Rounding::Up] {
                    assert_eq!(
                        apply_bps_u64(a, bps, r),
                        checked_mul_div_u64(a, u64::from(bps), u64::from(BPS_DENOMINATOR), r),
                        "u64 edge a={a} bps={bps} r={r:?}"
                    );
                }
            }
        }

        let edge_u128 = [
            0u128,
            1,
            10_000,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            u128::MAX / 10_000,
            u128::MAX / 10_000 + 1,
            u128::MAX - 10_000,
            u128::MAX - 1,
            u128::MAX,
        ];
        for &a in &edge_u128 {
            let (lo, hi) = super::split_u128(a);
            for &bps in &edge_bps {
                for r in [Rounding::Down, Rounding::Up] {
                    assert_eq!(
                        apply_bps_u128(a, bps, r),
                        checked_mul_div_u128(a, u128::from(bps), u128::from(BPS_DENOMINATOR), r),
                        "u128 edge a={a} bps={bps} r={r:?}"
                    );
                    assert_eq!(
                        apply_bps_u256([lo, hi, 0, 0], bps, r),
                        checked_mul_div_u256(
                            [lo, hi, 0, 0],
                            [u64::from(bps), 0, 0, 0],
                            [u64::from(BPS_DENOMINATOR), 0, 0, 0],
                            r,
                        ),
                        "u256-2l edge a={a} bps={bps} r={r:?}"
                    );
                }
            }
        }

        let edge_u256 = [
            [0u64, 0, 0, 0],
            [1, 0, 0, 0],
            [0, 0, 1, 0],
            [0, 0, 0, 1],
            [u64::MAX, u64::MAX, 0, 0],
            [0, 0, u64::MAX, u64::MAX],
            [u64::MAX, 0, u64::MAX, 0],
            [u64::MAX, u64::MAX, u64::MAX, u64::MAX],
            [u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX],
        ];
        for &a in &edge_u256 {
            for &bps in &edge_bps {
                for r in [Rounding::Down, Rounding::Up] {
                    assert_eq!(
                        apply_bps_u256(a, bps, r),
                        checked_mul_div_u256(
                            a,
                            [u64::from(bps), 0, 0, 0],
                            [u64::from(BPS_DENOMINATOR), 0, 0, 0],
                            r,
                        ),
                        "u256 edge a={a:?} bps={bps} r={r:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn hensel_bps_and_u128_single_limb_div_random_parity() {
        let mut seed = 0x243f_6a88_85a3_08d3u64;
        let mut next = || -> u64 {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for i in 0..4_000u32 {
            let bps = u32::try_from(next() % 10_001).unwrap_or(0);
            let r = if i.is_multiple_of(2) {
                Rounding::Down
            } else {
                Rounding::Up
            };
            let a64 = next();
            assert_eq!(
                apply_bps_u64(a64, bps, r),
                checked_mul_div_u64(a64, u64::from(bps), u64::from(BPS_DENOMINATOR), r),
                "rand u64 iter {i}"
            );
            let a128 = super::u128_from_limbs(next(), next());
            assert_eq!(
                apply_bps_u128(a128, bps, r),
                checked_mul_div_u128(a128, u128::from(bps), u128::from(BPS_DENOMINATOR), r),
                "rand u128 iter {i}"
            );
            let a256 = match i % 3 {
                0 => [next(), next(), 0, 0],
                1 => [next(), next(), next(), 0],
                _ => [next(), next(), next(), next()],
            };
            assert_eq!(
                apply_bps_u256(a256, bps, r),
                checked_mul_div_u256(
                    a256,
                    [u64::from(bps), 0, 0, 0],
                    [u64::from(BPS_DENOMINATOR), 0, 0, 0],
                    r,
                ),
                "rand u256 iter {i}"
            );

            let x = [next(), next() | (1u64 << 60), 0, 0];
            let y = [next(), next() | (1u64 << 40), 0, 0];
            let d0 = next().max(1);
            let prod = mul_u256_wide(x, y);
            let (ref_q, ref_r) = div_u512_by_u256_restoring_ref(
                [prod[4], prod[5], prod[6], prod[7]],
                [prod[0], prod[1], prod[2], prod[3]],
                [d0, 0, 0, 0],
            );
            let expected = match r {
                Rounding::Down => Ok(ref_q),
                Rounding::Up => {
                    if is_zero_u256(ref_r) {
                        Ok(ref_q)
                    } else {
                        checked_inc_u256_strict(ref_q).ok_or(KernelMathError::Overflow)
                    }
                }
            };
            assert_eq!(
                checked_mul_div_u256(x, y, [d0, 0, 0, 0], r),
                expected,
                "rand u128*u128/u64 iter {i}"
            );
        }
    }
}

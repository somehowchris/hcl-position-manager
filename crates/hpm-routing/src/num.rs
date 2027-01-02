//! Checked `U256` arithmetic wrappers and `as`-cast-free integer <-> `f64` conversions.
//!
//! Float conversions in this module are strictly scoped to the isolated Stage-2 continuous
//! convex relaxation (`crate::convex`). Emitted `RoutePlan` legs and calldata quantities are
//! ALWAYS produced by Stage-4 exact `U256` replay (zero floats).

use alloy_primitives::U256;
use hpm_kernel::{Rounding, U256Limbs, checked_mul_div_u256};

use crate::error::RoutingError;

/// Exact `2^64` as `f64` (IEEE-754 binary64 exponent `1023 + 64 = 0x43F`, mantissa `0`).
pub(crate) const TWO_POW_64: f64 = f64::from_bits(0x43F0_0000_0000_0000);

/// IEEE-754 bit pattern for `2^52` (`exponent = 1023 + 52 = 0x433`), anchoring the low 32 bits
/// of a `u64` directly into the `f64` mantissa with zero rounding.
const U64_LO_BIAS_BITS: u64 = 0x4330_0000_0000_0000;

/// IEEE-754 bit pattern for `2^84` (`exponent = 1023 + 84 = 0x453`), anchoring the high 32 bits
/// of a `u64` (scaled by `2^32`) directly into the `f64` mantissa with zero rounding.
const U64_HI_BIAS_BITS: u64 = 0x4530_0000_0000_0000;

/// Exact `2^84 + 2^52` subtracted from `U64_HI_BIAS_BITS | hi32` before adding `U64_LO_BIAS_BITS | lo32`.
const U64_COMBINED_BIAS: f64 = f64::from_bits(0x4530_0000_0010_0000);

/// Exact checked `floor(a * b / d)` over `alloy_primitives::U256` via `hpm-kernel`'s 512-bit
/// Creusot-verified `checked_mul_div_u256`.
///
/// # Errors
///
/// Returns [`RoutingError::KernelMath`] on division by zero or 256-bit overflow.
#[inline]
pub fn u256_mul_div_floor(a: U256, b: U256, d: U256) -> Result<U256, RoutingError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), Rounding::Down)?;
    Ok(U256::from_limbs(limbs))
}

/// Exact checked `ceil(a * b / d)` over `alloy_primitives::U256` via `hpm-kernel`'s 512-bit
/// Creusot-verified `checked_mul_div_u256`.
///
/// # Errors
///
/// Returns [`RoutingError::KernelMath`] on division by zero or 256-bit overflow.
#[inline]
pub fn u256_mul_div_ceil(a: U256, b: U256, d: U256) -> Result<U256, RoutingError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), Rounding::Up)?;
    Ok(U256::from_limbs(limbs))
}

/// Exact checked `a * b / d` with explicit [`Rounding`] over `U256`.
///
/// # Errors
///
/// Returns [`RoutingError::KernelMath`] on division by zero or 256-bit overflow.
#[inline]
pub fn u256_mul_div(a: U256, b: U256, d: U256, rounding: Rounding) -> Result<U256, RoutingError> {
    let limbs: U256Limbs =
        checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), rounding)?;
    Ok(U256::from_limbs(limbs))
}

/// 384-entry packed `Q2.30` secant table for `m in [0.25, 1.0)` with zero floating-point ops.
///
/// Entry `idx` packs `((y_lo + 8) << 32) | (y_lo - y_hi)` where `y_lo = ceil(2^30 / sqrt((128 + idx) / 512))`
/// and `y_hi = ceil(2^30 / sqrt((129 + idx) / 512))`, allowing a single L1 load to reconstruct the
/// biased secant seed `y0 = ((y_lo + 8) << 32) - ((y_lo - y_hi) * sub << 16)`.
const SQRT_INV_LUT384: [u64; 384] = {
    const RHS: u128 = 1u128 << 69;
    const fn entry(i: u128) -> u32 {
        if i == 128 {
            return 0x8000_0000;
        }
        let mut v32: u32 = 0x7fff_ffff;
        let mut v128: u128 = 0x7fff_ffff;
        let mut b32: u32 = 1u32 << 29;
        let mut b128: u128 = 1u128 << 29;
        while b32 > 0 {
            let cand = v128.wrapping_sub(b128);
            if cand.wrapping_mul(cand).wrapping_mul(i) >= RHS {
                v32 = v32.wrapping_sub(b32);
                v128 = cand;
            }
            b32 >>= 1;
            b128 >>= 1;
        }
        v32
    }
    const fn widen_u32(v: u32) -> u64 {
        let [b0, b1, b2, b3] = v.to_le_bytes();
        u64::from_le_bytes([b0, b1, b2, b3, 0, 0, 0, 0])
    }
    let mut lut = [0u64; 384];
    let mut rem: &mut [u64] = &mut lut;
    let mut i: u128 = 128;
    let mut prev: u32 = entry(128);
    while let Some((slot, tail)) = rem.split_first_mut() {
        let next = entry(i.wrapping_add(1));
        let biased = widen_u32(prev.wrapping_add(8));
        let slope = widen_u32(prev.wrapping_sub(next));
        *slot = (biased << 32) | slope;
        prev = next;
        i = i.wrapping_add(1);
        rem = tail;
    }
    lut
};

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

#[inline]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    (u128::from(hi) << 64) | u128::from(lo)
}

#[inline]
fn mul_hi_u64(a: u64, b: u64) -> u64 {
    split_u128(u128::from(a).wrapping_mul(u128::from(b))).1
}

#[inline]
fn mul_u128_by_u64_wide(a: u128, b: u64) -> (u128, u128) {
    let (a_lo, a_hi) = split_u128(a);
    let b128 = u128::from(b);
    let p_lo = u128::from(a_lo).wrapping_mul(b128);
    let p_hi = u128::from(a_hi).wrapping_mul(b128);
    let (lo_0, lo_1) = split_u128(p_lo);
    let (hi_0, hi_1) = split_u128(p_hi);
    let (mid, carry) = lo_1.overflowing_add(hi_0);
    let top = u128::from(hi_1).wrapping_add(u128::from(carry));
    (top, u128_from_limbs(lo_0, mid))
}

/// Exact 3-`mulq` symmetric square `a * a == hi * 2^128 + lo` over `u128`.
#[inline]
fn square_u128_wide(a: u128) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let p00 = u128::from(a0).wrapping_mul(u128::from(a0));
    let p01 = u128::from(a0).wrapping_mul(u128::from(a1));
    let p11 = u128::from(a1).wrapping_mul(u128::from(a1));
    let (lo_0, lo_1) = split_u128(p00);
    let (cross_lo, cross_hi) = split_u128(p01);
    let (t1, c1) = cross_lo.overflowing_add(cross_lo);
    let (r1, c2) = t1.overflowing_add(lo_1);
    let carry = u64::from(c1).wrapping_add(u64::from(c2));
    let hi_add = u128::from(cross_hi)
        .wrapping_add(u128::from(cross_hi))
        .wrapping_add(u128::from(carry));
    (p11.wrapping_add(hi_add), u128_from_limbs(lo_0, r1))
}

/// Middle 128 bits `floor(a * a / 2^64) mod 2^128` in 3 multiplies with zero carry chains.
#[inline]
fn square_u128_mid128(a: u128) -> u128 {
    let (a0, a1) = split_u128(a);
    let p00_hi = mul_hi_u64(a0, a0);
    let p01 = u128::from(a0).wrapping_mul(u128::from(a1));
    let p11_lo = a1.wrapping_mul(a1);
    u128::from(p00_hi)
        .wrapping_add(p01.wrapping_shl(1))
        .wrapping_add(u128::from(p11_lo) << 64)
}

/// Exact `a * a` as `U256` for any `a: u128` (`(2^128 - 1)^2 < 2^256`, never overflows).
#[inline]
fn square_u128_to_u256(a: u128) -> U256 {
    let (hi, lo) = square_u128_wide(a);
    let (l0, l1) = split_u128(lo);
    let (l2, l3) = split_u128(hi);
    U256::from_limbs([l0, l1, l2, l3])
}

/// Computes `m^(-1/2)` in `Q2.62` (59.5+ exact bits) via single-load packed secant LUT +
/// Estrin-parallelized 4th-order Taylor update `(1 + e)^(-1/2) = 1 - e/2 + e^2 * (3/8 - 5e/16)`.
#[inline]
fn inv_sqrt_q2_62_quartic(m_64: u64) -> u64 {
    const THREE_EIGHTHS_Q64: u64 = 0x6000_0000_0000_0000;
    const FIVE_SIXTEENTHS_Q64: u64 = 0x5000_0000_0000_0000;
    let idx = usize::try_from((m_64 >> 55).saturating_sub(128))
        .unwrap_or(0)
        .min(383);
    let sub = (m_64 >> 39) & 0xffff;
    let packed = SQRT_INV_LUT384
        .get(idx)
        .copied()
        .unwrap_or(0x4000_0008_0000_0000);
    let y_lo_biased = packed & 0xffff_ffff_0000_0000;
    let slope = packed & 0xffff_ffff;
    let y0 = y_lo_biased.wrapping_sub(slope.wrapping_mul(sub) << 16);
    let y2 = mul_hi_u64(y0, y0);
    let my2 = mul_hi_u64(m_64, y2);
    let e_q64 = my2.saturating_sub(1u64 << 60) << 4;
    let e2 = mul_hi_u64(e_q64, e_q64);
    let t = THREE_EIGHTHS_Q64.wrapping_sub(mul_hi_u64(e_q64, FIVE_SIXTEENTHS_Q64));
    let corr = (e_q64 >> 1).wrapping_sub(mul_hi_u64(e2, t));
    y0.wrapping_sub(mul_hi_u64(y0, corr))
}

/// Computes `sqrt(m)` to 115+ exact bits in `Q0.128` directly from `(m_128, y64)` via one
/// Karp-Markstein coupled step (4 `mulq`s, zero divisions).
#[inline]
fn karp_sqrt_q0_128(m_128: u128, y64: u64) -> u128 {
    let (_, m_64) = split_u128(m_128);
    let m64_y = u128::from(m_64).wrapping_mul(u128::from(y64));
    let h0 = split_u128((m64_y >> 62).saturating_sub(64)).0;
    let h0_sq = u128::from(h0).wrapping_mul(u128::from(h0));
    let rem = m_128.wrapping_sub(h0_sq);
    let (c_hi, c_lo) = mul_u128_by_u64_wide(rem, y64);
    let corr = (c_hi << 65) | (c_lo >> 63);
    (u128::from(h0) << 64).saturating_add(corr)
}

#[cold]
#[inline(never)]
fn verify_isqrt_u256_boundary(n: U256, mut x: u128) -> U256 {
    let mut sq = square_u128_to_u256(x);
    let one = U256::from(1u64);
    while sq > n {
        let step = U256::from(x).wrapping_shl(1).wrapping_sub(one);
        x = x.saturating_sub(1);
        sq = sq.wrapping_sub(step);
    }
    while x < u128::MAX {
        let step = U256::from(x).wrapping_shl(1).wrapping_add(one);
        if n.wrapping_sub(sq) >= step {
            x = x.wrapping_add(1);
            sq = sq.wrapping_add(step);
        } else {
            break;
        }
    }
    U256::from(x)
}

/// Exact integer floor square root of `U256` (panic-free, 0-wei exact across all 256-bit inputs).
///
/// Uses `u64::isqrt` for 1-limb inputs and a single-call-site limb-tiered zero-division certified
/// inverse-sqrt pipeline (`SQRT_INV_LUT385` + quartic Taylor + Karp-Markstein `Q0.128` / coupled
/// `Q0.192`) with exact cold boundary verification for 2-, 3-, and 4-limb inputs.
#[must_use]
pub fn u256_isqrt(n: U256) -> U256 {
    let [l0, l1, l2, l3] = *n.as_limbs();
    let (m2, m1, m0, k) = if l3 != 0 {
        let s = l3.leading_zeros() & !1u32;
        let inv1 = 63u32.wrapping_sub(s);
        (
            (l3 << s) | ((l2 >> 1) >> inv1),
            (l2 << s) | ((l1 >> 1) >> inv1),
            (l1 << s) | ((l0 >> 1) >> inv1),
            256u32.wrapping_sub(s) >> 1,
        )
    } else if l2 != 0 {
        let s = l2.leading_zeros() & !1u32;
        let inv1 = 63u32.wrapping_sub(s);
        (
            (l2 << s) | ((l1 >> 1) >> inv1),
            (l1 << s) | ((l0 >> 1) >> inv1),
            0,
            192u32.wrapping_sub(s) >> 1,
        )
    } else if l1 != 0 {
        let s = l1.leading_zeros() & !1u32;
        let inv1 = 63u32.wrapping_sub(s);
        (
            (l1 << s) | ((l0 >> 1) >> inv1),
            l0 << s,
            0,
            128u32.wrapping_sub(s) >> 1,
        )
    } else {
        return U256::from(l0.isqrt());
    };

    let y64 = inv_sqrt_q2_62_quartic(m2);
    let r_q0_128 = karp_sqrt_q0_128(u128_from_limbs(m1, m2), y64);
    if k <= 102 {
        // 2-limb (`33..=64`), 3-limb (`65..=96`), and lower 4-limb (`97..=102`): `karp_sqrt_q0_128`
        // reaches 115+ exact bits (`>= 13` fractional bits vs `2^-10` guard -> 8x+ safety margin).
        let rsh = 128u32.wrapping_sub(k);
        let x = r_q0_128 >> rsh;
        let frac16 = (r_q0_128 >> rsh.wrapping_sub(16)) & 0xffff;
        if (64..=0xffc0).contains(&frac16) {
            return U256::from(x);
        }
        return verify_isqrt_u256_boundary(n, x);
    }

    // Upper 4-limb (`205..=256` bits, `k in 103..=128`): coupled `Q0.192` Newton (`174+` bits,
    // 14 `mulq`s total, zero divisions, zero squaring on certified interior points).
    let r0 = r_q0_128.saturating_sub(1u128 << 15);
    let diff_q192 = u128_from_limbs(m0, m1).wrapping_sub(square_u128_mid128(r0));
    let (c_hi, c_lo) = mul_u128_by_u64_wide(diff_q192, y64);
    let corr_q192 = (c_hi << 65) | (c_lo >> 63);
    let (corr_lo, corr_hi) = split_u128(corr_q192);
    let (r0_lo64, r0_hi64) = split_u128(r0);
    let (r1_1, c1) = r0_lo64.overflowing_add(corr_hi);
    let (r1_2, ov2) = r0_hi64.overflowing_add(u64::from(c1));
    if ov2 {
        return verify_isqrt_u256_boundary(n, u128::MAX >> 128u32.wrapping_sub(k));
    }
    let r1_0 = corr_lo;
    // `k in 103..=128` => `rsh = 192 - k in 64..=89` (`rsh >> 6 == 1` always).
    let rsh = 192u32.wrapping_sub(k);
    let rs = rsh & 63;
    let rinv1 = 63u32.wrapping_sub(rs);
    let x = u128_from_limbs((r1_1 >> rs) | ((r1_2 << 1) << rinv1), r1_2 >> rs);
    let fsh = rsh.wrapping_sub(16);
    let fhi = fsh >= 64;
    let fs = fsh & 63;
    let finv1 = 63u32.wrapping_sub(fs);
    let fl = if fhi { r1_1 } else { r1_0 };
    let fh = if fhi { r1_2 } else { r1_1 };
    let frac_word = (fl >> fs) | ((fh << 1) << finv1);
    if (16..=0xfff0).contains(&(frac_word & 0xffff)) {
        return U256::from(x);
    }
    verify_isqrt_u256_boundary(n, x)
}

/// Converts a `u64` to `f64` with zero `as` casts and zero `libm::fma` calls via exact
/// IEEE-754 biased-mantissa assembly (`((2^84 + hi32 * 2^32) - (2^84 + 2^52)) + (2^52 + lo32)`).
///
/// Both intermediate operands are exact in binary64, so the single final addition performs
/// IEEE-754 round-to-nearest-even bit-identically across all `0..=u64::MAX`.
#[inline]
#[must_use]
pub const fn u64_to_f64(value: u64) -> f64 {
    let lo = f64::from_bits(U64_LO_BIAS_BITS | (value & 0xFFFF_FFFF));
    let hi = f64::from_bits(U64_HI_BIAS_BITS | (value >> 32)) - U64_COMBINED_BIAS;
    hi + lo
}

/// Converts a `usize` to `f64` with zero `as` casts.
#[inline]
#[must_use]
pub fn usize_to_f64(value: usize) -> f64 {
    let wide = u64::try_from(value).unwrap_or(u64::MAX);
    u64_to_f64(wide)
}

/// Scales `x` by exact `2^64` (`TWO_POW_64`). Because multiplying a finite non-overflowing
/// binary64 value by an exact power of two only shifts its exponent with zero mantissa rounding,
/// `mul_two_pow_64(x) + y` is bit-identical to `x.mul_add(TWO_POW_64, y)` while avoiding software
/// `libm::fma` calls on non-FMA `x86_64` targets.
#[inline]
const fn mul_two_pow_64(x: f64) -> f64 {
    x * TWO_POW_64
}

/// Converts a `u128` to `f64` with zero `as` casts by splitting into exact 64-bit halves.
#[inline]
#[must_use]
pub fn u128_to_f64(value: u128) -> f64 {
    let hi = u64::try_from(value >> 64).unwrap_or(0);
    let lo = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0);
    if hi == 0 {
        u64_to_f64(lo)
    } else {
        mul_two_pow_64(u64_to_f64(hi)) + u64_to_f64(lo)
    }
}

/// Converts a signed `i128` to `f64` with zero `as` casts.
#[inline]
#[must_use]
pub fn i128_to_f64(value: i128) -> f64 {
    let mag = u128_to_f64(value.unsigned_abs());
    if value < 0 { -mag } else { mag }
}

/// Converts a `U256` to a finite non-negative `f64` with zero `as` casts (`2^256 ~ 1.158e77 < f64::MAX`).
///
/// Short-circuits zero upper limbs and uses exact power-of-two scaling (`mul_two_pow_64`),
/// remaining IEEE-754 bit-exact with 4-limb Horner `mul_add` while avoiding software `libm::fma`.
#[inline]
#[must_use]
pub const fn u256_to_f64(value: U256) -> f64 {
    let [l0, l1, l2, l3] = *value.as_limbs();
    if (l2 | l3) == 0 {
        if l1 == 0 {
            u64_to_f64(l0)
        } else {
            mul_two_pow_64(u64_to_f64(l1)) + u64_to_f64(l0)
        }
    } else if l3 == 0 {
        mul_two_pow_64(mul_two_pow_64(u64_to_f64(l2)) + u64_to_f64(l1)) + u64_to_f64(l0)
    } else {
        let acc2 = mul_two_pow_64(u64_to_f64(l3)) + u64_to_f64(l2);
        let acc1 = mul_two_pow_64(acc2) + u64_to_f64(l1);
        mul_two_pow_64(acc1) + u64_to_f64(l0)
    }
}

/// Converts a non-negative finite `f64` to its exact floor `u128` via IEEE-754 bit decoding
/// (zero `as` casts, zero `float_cmp`, explicit `None` on NaN/Inf/negative/overflow).
#[must_use]
pub fn f64_to_u128_floor(value: f64) -> Option<u128> {
    if !value.is_finite() {
        return None;
    }
    let bits = value.to_bits();
    let mag_bits = bits & 0x7FFF_FFFF_FFFF_FFFF;
    if mag_bits == 0 {
        return Some(0);
    }
    if value.is_sign_negative() {
        return None;
    }
    let exp_bits = (mag_bits >> 52) & 0x7FF;
    if exp_bits < 1023 {
        return Some(0);
    }
    let unbiased_exp = exp_bits.checked_sub(1023)?;
    if unbiased_exp >= 128 {
        return None;
    }
    let mantissa = (1u128 << 52) | u128::from(mag_bits & 0x000F_FFFF_FFFF_FFFF);
    let exp_u32 = u32::try_from(unbiased_exp).ok()?;
    if exp_u32 >= 52 {
        let shift = exp_u32.checked_sub(52)?;
        mantissa.checked_shl(shift)
    } else {
        let shift = 52u32.checked_sub(exp_u32)?;
        Some(mantissa >> shift)
    }
}

/// Quantizes a clamped `[0.0, 1.0]` continuous fraction to a discrete `u64` weight in `0..=scale`.
#[must_use]
pub fn f64_fraction_to_weight(fraction: f64, scale: u64) -> u64 {
    if !fraction.is_finite() || fraction <= 0.0 {
        return 0;
    }
    let clamped = fraction.min(1.0);
    let scaled = clamped * u64_to_f64(scale);
    let floor_u128 = f64_to_u128_floor(scaled).unwrap_or(0);
    let bounded = floor_u128.min(u128::from(scale));
    u64::try_from(bounded).unwrap_or(scale)
}

/// Precomputed `10^k` for `k in 0..=77` (`10^77 < 2^256 < 10^78`) for O(1) exact `U256` scaling.
const POW10_U256: [U256; 78] = [
    U256::from_limbs([0x1, 0, 0, 0]),
    U256::from_limbs([0xa, 0, 0, 0]),
    U256::from_limbs([0x64, 0, 0, 0]),
    U256::from_limbs([0x3e8, 0, 0, 0]),
    U256::from_limbs([0x2710, 0, 0, 0]),
    U256::from_limbs([0x1_86a0, 0, 0, 0]),
    U256::from_limbs([0xf_4240, 0, 0, 0]),
    U256::from_limbs([0x98_9680, 0, 0, 0]),
    U256::from_limbs([0x5f5_e100, 0, 0, 0]),
    U256::from_limbs([0x3b9a_ca00, 0, 0, 0]),
    U256::from_limbs([0x2_540b_e400, 0, 0, 0]),
    U256::from_limbs([0x17_4876_e800, 0, 0, 0]),
    U256::from_limbs([0xe8_d4a5_1000, 0, 0, 0]),
    U256::from_limbs([0x918_4e72_a000, 0, 0, 0]),
    U256::from_limbs([0x5af3_107a_4000, 0, 0, 0]),
    U256::from_limbs([0x3_8d7e_a4c6_8000, 0, 0, 0]),
    U256::from_limbs([0x23_86f2_6fc1_0000, 0, 0, 0]),
    U256::from_limbs([0x163_4578_5d8a_0000, 0, 0, 0]),
    U256::from_limbs([0xde0_b6b3_a764_0000, 0, 0, 0]),
    U256::from_limbs([0x8ac7_2304_89e8_0000, 0, 0, 0]),
    U256::from_limbs([0x6bc7_5e2d_6310_0000, 0x5, 0, 0]),
    U256::from_limbs([0x35c9_adc5_dea0_0000, 0x36, 0, 0]),
    U256::from_limbs([0x19e0_c9ba_b240_0000, 0x21e, 0, 0]),
    U256::from_limbs([0x2c7_e14a_f680_0000, 0x152d, 0, 0]),
    U256::from_limbs([0x1bce_cced_a100_0000, 0xd3c2, 0, 0]),
    U256::from_limbs([0x1614_0148_4a00_0000, 0x8_4595, 0, 0]),
    U256::from_limbs([0xdcc8_0cd2_e400_0000, 0x52_b7d2, 0, 0]),
    U256::from_limbs([0x9fd0_803c_e800_0000, 0x33b_2e3c, 0, 0]),
    U256::from_limbs([0x3e25_0261_1000_0000, 0x204f_ce5e, 0, 0]),
    U256::from_limbs([0x6d72_17ca_a000_0000, 0x1_431e_0fae, 0, 0]),
    U256::from_limbs([0x4674_edea_4000_0000, 0xc_9f2c_9cd0, 0, 0]),
    U256::from_limbs([0xc091_4b26_8000_0000, 0x7e_37be_2022, 0, 0]),
    U256::from_limbs([0x85ac_ef81_0000_0000, 0x4ee_2d6d_415b, 0, 0]),
    U256::from_limbs([0x38c1_5b0a_0000_0000, 0x314d_c644_8d93, 0, 0]),
    U256::from_limbs([0x378d_8e64_0000_0000, 0x1_ed09_bead_87c0, 0, 0]),
    U256::from_limbs([0x2b87_8fe8_0000_0000, 0x13_4261_72c7_4d82, 0, 0]),
    U256::from_limbs([0xb34b_9f10_0000_0000, 0xc0_97ce_7bc9_0715, 0, 0]),
    U256::from_limbs([0xf4_36a0_0000_0000, 0x785_ee10_d5da_46d9, 0, 0]),
    U256::from_limbs([0x98a_2240_0000_0000, 0x4b3b_4ca8_5a86_c47a, 0, 0]),
    U256::from_limbs([0x5f65_5680_0000_0000, 0xf050_fe93_8943_acc4, 0x2, 0]),
    U256::from_limbs([0xb9f5_6100_0000_0000, 0x6329_f1c3_5ca4_bfab, 0x1d, 0]),
    U256::from_limbs([0x4395_ca00_0000_0000, 0xdfa3_71a1_9e6f_7cb5, 0x125, 0]),
    U256::from_limbs([0xa3d9_e400_0000_0000, 0xbc62_7050_305a_df14, 0xb7a, 0]),
    U256::from_limbs([0x6682_e800_0000_0000, 0x5bd8_6321_e38c_b6ce, 0x72cb, 0]),
    U256::from_limbs([0x11d_1000_0000_0000, 0x9673_df52_e37f_2410, 0x4_7bf1, 0]),
    U256::from_limbs([0xb22_a000_0000_0000, 0xe086_b93c_e2f7_68a0, 0x2c_d76f, 0]),
    U256::from_limbs([0x6f5a_4000_0000_0000, 0xc543_3c60_ddaa_1640, 0x1c0_6a5e, 0]),
    U256::from_limbs([0x5986_8000_0000_0000, 0xb4a0_5bc8_a8a4_de84, 0x1184_27b3, 0]),
    U256::from_limbs([0x7f41_0000_0000_0000, 0xe43_95d6_9670_b12b, 0xaf29_8d05, 0]),
    U256::from_limbs([
        0xf88a_0000_0000_0000,
        0x8ea3_da61_e066_ebb2,
        0x6_d79f_8232,
        0,
    ]),
    U256::from_limbs([
        0xb564_0000_0000_0000,
        0x9266_87d2_c405_34fd,
        0x44_6c3b_15f9,
        0,
    ]),
    U256::from_limbs([
        0x15e8_0000_0000_0000,
        0xb801_4e3b_a834_11e9,
        0x2ac_3a4e_dbbf,
        0,
    ]),
    U256::from_limbs([
        0xdb10_0000_0000_0000,
        0x300d_0e54_9208_b31a,
        0x1aba_4714_957d,
        0,
    ]),
    U256::from_limbs([
        0x8ea0_0000_0000_0000,
        0xe082_8f4d_b456_ff0c,
        0x1_0b46_c6cd_d6e3,
        0,
    ]),
    U256::from_limbs([
        0x9240_0000_0000_0000,
        0xc519_9909_0b65_f67d,
        0xa_70c3_c40a_64e6,
        0,
    ]),
    U256::from_limbs([
        0xb680_0000_0000_0000,
        0xb2ff_fa5a_71fb_a0e7,
        0x68_67a5_a867_f103,
        0,
    ]),
    U256::from_limbs([
        0x2100_0000_0000_0000,
        0xfdff_c788_73d4_490d,
        0x414_0c78_940f_6a24,
        0,
    ]),
    U256::from_limbs([
        0x4a00_0000_0000_0000,
        0xebfd_cb54_864a_da83,
        0x28c8_7cb5_c89a_2571,
        0,
    ]),
    U256::from_limbs([
        0xe400_0000_0000_0000,
        0x37e9_f14d_3eec_8920,
        0x97d4_df19_d605_7673,
        0x1,
    ]),
    U256::from_limbs([
        0xe800_0000_0000_0000,
        0x2f23_6d04_753d_5b48,
        0xee50_b702_5c36_a080,
        0xf,
    ]),
    U256::from_limbs([
        0x1000_0000_0000_0000,
        0xd762_422c_9465_90d9,
        0x4f27_2617_9a22_4501,
        0x9f,
    ]),
    U256::from_limbs([
        0xa000_0000_0000_0000,
        0x69d6_95bd_cbf7_a87a,
        0x1787_7cec_0556_b212,
        0x639,
    ]),
    U256::from_limbs([
        0x4000_0000_0000_0000,
        0x2261_d969_f7ac_94ca,
        0xeb4a_e138_3562_f4b8,
        0x3e3a,
    ]),
    U256::from_limbs([
        0x8000_0000_0000_0000,
        0x57d2_7e23_acbd_cfe6,
        0x30ec_cc32_15dd_8f31,
        0x2_6e4d,
    ]),
    U256::from_limbs([0, 0x6e38_ed64_bf6a_1f01, 0xe93f_f9f4_daa7_97ed, 0x18_4f03]),
    U256::from_limbs([0, 0x4e39_45ef_7a25_360a, 0x1c7f_c390_8a8b_ef46, 0xf3_1627]),
    U256::from_limbs([0, 0xe3c_bb5a_c574_1c64, 0x1cfd_a3a5_6977_58bf, 0x97e_dd87]),
    U256::from_limbs([0, 0x8e5f_518b_b689_1be8, 0x21e8_6476_1ea9_7776, 0x5ef4_a747]),
    U256::from_limbs([
        0,
        0x8fb9_2f75_215b_1710,
        0x5313_ec9d_329e_aaa1,
        0x3_b58e_88c7,
    ]),
    U256::from_limbs([
        0,
        0x9d3b_da93_4d8e_e6a0,
        0x3ec7_3e23_fa32_aa4f,
        0x25_1791_57c9,
    ]),
    U256::from_limbs([
        0,
        0x2456_89c1_0795_0240,
        0x73c8_6d67_c5fa_a71c,
        0x172_ebad_6ddc,
    ]),
    U256::from_limbs([
        0,
        0x6b61_618a_4bd2_1680,
        0x85d4_460d_bbca_8719,
        0xe7d_34c6_4a9c,
    ]),
    U256::from_limbs([
        0,
        0x31cd_cf66_f634_e100,
        0x3a4a_bc89_55e9_46fe,
        0x90e4_0fbe_ea1d,
    ]),
    U256::from_limbs([
        0,
        0xf20a_1a05_9e10_ca00,
        0x46eb_5d5d_5b1c_c5ed,
        0x5_a8e8_9d75_2524,
    ]),
    U256::from_limbs([
        0,
        0x7465_0438_2ca7_e400,
        0xc531_a5a5_8f1f_bb4b,
        0x38_9916_2693_736a,
    ]),
    U256::from_limbs([
        0,
        0x8bf2_2a31_be8e_e800,
        0xb3f0_7877_973d_50f2,
        0x235_fadd_81c2_822b,
    ]),
    U256::from_limbs([
        0,
        0x7775_a5f1_7195_1000,
        0x764_b4ab_e865_2979,
        0x161b_cca7_1199_15b5,
    ]),
    U256::from_limbs([
        0,
        0xaa98_7b6e_6fd2_a000,
        0x49ef_0eb7_13f3_9ebe,
        0xdd15_fe86_affa_d912,
    ]),
];

/// Precomputed `10^k` as `f64` for `k in 0..=38` for O(1) Stage-2 conditioning.
const POW10_F64: [f64; 39] = [
    1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
    1e17, 1e18, 1e19, 1e20, 1e21, 1e22, 1e23, 1e24, 1e25, 1e26, 1e27, 1e28, 1e29, 1e30, 1e31, 1e32,
    1e33, 1e34, 1e35, 1e36, 1e37, 1e38,
];

/// Precomputed `10^k` as `u128` for `k in 0..=38` for fast O(1) Stage-1 reserve normalization.
const POW10_U128: [u128; 39] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000_000,
];

/// Computes `10^decimals` as `u128` safely in O(1) (returns `None` for exponents above `38`).
#[inline]
#[must_use]
pub(crate) fn pow10_u128(decimals: u8) -> Option<u128> {
    POW10_U128.get(usize::from(decimals)).copied()
}

/// Computes `10^decimals` as `U256` safely in O(1) (returns `None` for exponents above `77`).
#[inline]
#[must_use]
pub fn pow10_u256(decimals: u8) -> Option<U256> {
    POW10_U256.get(usize::from(decimals)).copied()
}

/// Computes `10^decimals` as `f64` for Stage-2 conditioning in O(1) for `decimals <= 38`.
#[inline]
#[must_use]
pub fn pow10_f64(decimals: u8) -> f64 {
    if let Some(&val) = POW10_F64.get(usize::from(decimals)) {
        return val;
    }
    let mut acc = 1e38_f64;
    for _ in 38..decimals {
        acc *= 10.0_f64;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow10_u256_lut_matches_exact_powers() {
        let mut expected = U256::from(1u64);
        let ten = U256::from(10u64);
        for d in 0u8..=77 {
            assert_eq!(pow10_u256(d), Some(expected), "10^{d}");
            if d < 77 {
                expected = expected.saturating_mul(ten);
            }
        }
        assert_eq!(pow10_u256(78), None, "10^78 overflows U256");
        assert_eq!(pow10_u256(u8::MAX), None, "10^255 overflows U256");
    }

    #[test]
    fn pow10_f64_lut_matches_iterative_powers() {
        let mut expected = 1.0_f64;
        for d in 0u8..=45 {
            let got = pow10_f64(d);
            let rel = ((got - expected) / expected).abs();
            assert!(rel <= 1e-14, "10^{d}: got={got}, expected={expected}");
            expected *= 10.0_f64;
        }
    }

    fn reference_u256_isqrt(n: U256) -> U256 {
        if n <= U256::from(1u64) {
            return n;
        }
        let bit_len = n.bit_len();
        let shift = bit_len.saturating_add(1) / 2;
        let mut x = U256::from(1u64).wrapping_shl(shift);
        loop {
            let q = n.checked_div(x).unwrap_or(U256::ZERO);
            let next = x.saturating_add(q).wrapping_shr(1);
            if next >= x {
                return x;
            }
            x = next;
        }
    }

    fn assert_isqrt_exact(n: U256) {
        let r = u256_isqrt(n);
        let expected = reference_u256_isqrt(n);
        assert_eq!(r, expected, "u256_isqrt({n}) diverged from reference");
        // Direct mathematical proof: r^2 <= n < (r + 1)^2.
        let r_sq = r.checked_mul(r).expect("floor(sqrt(n))^2 fits in U256");
        assert!(r_sq <= n, "r^2 > n for n={n}, r={r}");
        if let Some(r_plus_1) = r.checked_add(U256::from(1u64))
            && let Some(next_sq) = r_plus_1.checked_mul(r_plus_1)
        {
            assert!(next_sq > n, "(r + 1)^2 <= n for n={n}, r={r}");
        }
    }

    #[test]
    fn u256_isqrt_exact_across_boundaries_squares_and_extremes() {
        let one = U256::from(1u64);
        let boundary_inputs = [
            U256::ZERO,
            one,
            U256::from(2u64),
            U256::from(3u64),
            U256::from(4u64),
            U256::from(u64::MAX).saturating_sub(one),
            U256::from(u64::MAX),
            U256::from(u64::MAX).saturating_add(one),
            U256::from(u128::MAX).saturating_sub(one),
            U256::from(u128::MAX),
            one.wrapping_shl(128),
            one.wrapping_shl(128).saturating_add(one),
            U256::MAX.saturating_sub(one),
            U256::MAX,
        ];
        for n in boundary_inputs {
            assert_isqrt_exact(n);
        }
        assert_eq!(u256_isqrt(U256::ZERO), U256::ZERO);
        assert_eq!(u256_isqrt(one), one);
        assert_eq!(u256_isqrt(U256::from(u128::MAX)), U256::from(u64::MAX));
        assert_eq!(u256_isqrt(one.wrapping_shl(128)), one.wrapping_shl(64));
        assert_eq!(u256_isqrt(U256::MAX), U256::from(u128::MAX));

        // Check k^2 - 1, k^2, k^2 + 1 around every power-of-two root from 2^0 up to 2^128 - 1.
        let mut roots: Vec<U256> = Vec::new();
        for bit in 0usize..128 {
            let p = one.wrapping_shl(bit);
            roots.push(p);
            if p > one {
                roots.push(p.saturating_sub(one));
            }
            if let Some(p_plus) = p.checked_add(one)
                && p_plus <= U256::from(u128::MAX)
            {
                roots.push(p_plus);
            }
        }
        roots.push(U256::from(u128::MAX).saturating_sub(one));
        roots.push(U256::from(u128::MAX));

        for k in roots {
            let sq = k.checked_mul(k).expect("k <= u128::MAX squares in U256");
            if sq > U256::ZERO {
                assert_eq!(
                    u256_isqrt(sq.saturating_sub(one)),
                    k.saturating_sub(one),
                    "k^2 - 1 for k={k}"
                );
            }
            assert_eq!(u256_isqrt(sq), k, "k^2 for k={k}");
            if let Some(sq_plus) = sq.checked_add(one) {
                assert_eq!(u256_isqrt(sq_plus), k, "k^2 + 1 for k={k}");
            }
        }
    }

    #[test]
    fn u256_isqrt_randomized_parity_across_all_bit_widths() {
        let mut s0 = 0x243F_6A88_85A3_08D3u64;
        let mut s1 = 0x1319_8A2E_0370_7344u64;
        let mut s2 = 0xA409_3822_299F_31D0u64;
        let mut s3 = 0x082E_FA98_EC4E_6C89u64;

        let next_u64 = |st: &mut u64| -> u64 {
            *st = st
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *st
        };

        // 2,048 deterministic random samples spanning every bit width 1..=256 plus near-squares.
        for bit_width in 1usize..=256 {
            for _ in 0..8 {
                let raw = U256::from_limbs([
                    next_u64(&mut s0),
                    next_u64(&mut s1),
                    next_u64(&mut s2),
                    next_u64(&mut s3),
                ]);
                let shift = 256usize.saturating_sub(bit_width);
                let val = raw.wrapping_shr(shift)
                    | U256::from(1u64).wrapping_shl(bit_width.saturating_sub(1));
                assert_isqrt_exact(val);

                // Also test exact square perturbation around `u128` root of `val`.
                let root = u256_isqrt(val);
                if let Some(sq) = root.checked_mul(root) {
                    if sq > U256::ZERO {
                        assert_isqrt_exact(sq.saturating_sub(U256::from(1u64)));
                    }
                    assert_isqrt_exact(sq);
                    if let Some(sq_plus) = sq.checked_add(U256::from(1u64)) {
                        assert_isqrt_exact(sq_plus);
                    }
                }
            }
        }
    }

    #[test]
    fn u256_isqrt_packed_lut_and_tier_boundary_invariants() {
        // Verify all 384 packed LUT entries satisfy exact ceil(2^30 / sqrt(i/512)) and slope parity.
        let mut prev_y: Option<u32> = None;
        for (idx, &packed) in SQRT_INV_LUT384.iter().enumerate() {
            let biased = u32::try_from(packed >> 32).expect("fits u32");
            let slope = u32::try_from(packed & 0xffff_ffff).expect("fits u32");
            let y_lo = biased.saturating_sub(8);
            if let Some(p) = prev_y {
                assert!(y_lo <= p, "LUT must be non-increasing at idx={idx}");
            }
            prev_y = Some(y_lo);
            let i = u128::try_from(idx.saturating_add(128)).expect("fits u128");
            let rhs = 1u128 << 69;
            let y_u = u128::from(y_lo);
            assert!(
                y_u.wrapping_mul(y_u).wrapping_mul(i) >= rhs,
                "LUT lower bound failed at idx={idx}"
            );
            if idx > 0 {
                let ym = y_u.saturating_sub(1);
                assert!(
                    ym.wrapping_mul(ym).wrapping_mul(i) < rhs,
                    "LUT tightness failed at idx={idx}"
                );
            }
            let y_hi = y_lo.saturating_sub(slope);
            assert!(
                u128::from(y_hi)
                    .wrapping_mul(u128::from(y_hi))
                    .wrapping_mul(i.saturating_add(1))
                    >= rhs,
                "LUT slope bound failed at idx={idx}"
            );
        }

        // Verify `square_u128_mid128` matches full `square_u128_wide` on edges and random values.
        let mut st = 0x517c_c1b7_2722_0a95u64;
        let mut next = || {
            st = st.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            st
        };
        for a in [
            0u128,
            1,
            u128::from(u64::MAX),
            1u128 << 64,
            u128::MAX.saturating_sub(1),
            u128::MAX,
        ]
        .into_iter()
        .chain((0..512).map(|_| u128_from_limbs(next(), next())))
        {
            let (hi, lo) = square_u128_wide(a);
            let expected_mid = u128_from_limbs(split_u128(lo).1, split_u128(hi).0);
            assert_eq!(
                square_u128_mid128(a),
                expected_mid,
                "mid128 mismatch for {a:#x}"
            );
        }

        // Exercise every tier transition (k = 32/33, 64/65, 96/97, 102/103, 127/128) and exact
        // boundary verification paths (k^2 - 1, k^2, k^2 + 1).
        let one = U256::from(1u64);
        for k_bit in [
            31usize, 32, 33, 63, 64, 65, 95, 96, 97, 101, 102, 103, 126, 127,
        ] {
            let base = one.wrapping_shl(k_bit);
            for delta in [0u64, 1, 2, 3, 7, 15, 63, 64, 65] {
                for r in [
                    base.saturating_sub(U256::from(delta)),
                    base.saturating_add(U256::from(delta)),
                ] {
                    if r > U256::from(u128::MAX) {
                        continue;
                    }
                    if let Some(sq) = r.checked_mul(r) {
                        if sq > U256::ZERO {
                            assert_isqrt_exact(sq.saturating_sub(one));
                        }
                        assert_isqrt_exact(sq);
                        if let Some(sq_plus) = sq.checked_add(one) {
                            assert_isqrt_exact(sq_plus);
                        }
                    }
                }
            }
        }
        // Explicitly cover upper carry (`ov2`) regime near `U256::MAX`.
        for off in 0u64..16 {
            assert_isqrt_exact(U256::MAX.saturating_sub(U256::from(off)));
        }
    }

    fn ref_u64_to_f64(value: u64) -> f64 {
        const TWO_POW_32: f64 = f64::from_bits(0x41F0_0000_0000_0000);
        let hi = u32::try_from(value >> 32).unwrap_or(0);
        let lo = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
        f64::from(hi).mul_add(TWO_POW_32, f64::from(lo))
    }

    fn ref_u128_to_f64(value: u128) -> f64 {
        let hi = u64::try_from(value >> 64).unwrap_or(0);
        let lo = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0);
        ref_u64_to_f64(hi).mul_add(TWO_POW_64, ref_u64_to_f64(lo))
    }

    fn ref_u256_to_f64(value: U256) -> f64 {
        let limbs = value.as_limbs();
        let acc3 = ref_u64_to_f64(limbs[3]);
        let acc2 = acc3.mul_add(TWO_POW_64, ref_u64_to_f64(limbs[2]));
        let acc1 = acc2.mul_add(TWO_POW_64, ref_u64_to_f64(limbs[1]));
        acc1.mul_add(TWO_POW_64, ref_u64_to_f64(limbs[0]))
    }

    #[test]
    fn fast_f64_conversions_are_ieee754_bit_exact_across_all_widths() {
        let mut s = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = || {
            s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let mut u64_cases = vec![
            0_u64,
            1,
            u64::from(u32::MAX) - 1,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            (1_u64 << 52) - 1,
            1_u64 << 52,
            (1_u64 << 52) + 1,
            (1_u64 << 53) - 1,
            1_u64 << 53,
            (1_u64 << 53) + 1,
            (1_u64 << 53) + 2,
            (1_u64 << 53) + 3,
            (1_u64 << 53) + 4,
            (1_u64 << 63) - 1,
            1_u64 << 63,
            u64::MAX - 2,
            u64::MAX - 1,
            u64::MAX,
        ];
        for _ in 0..10_000 {
            u64_cases.push(next());
        }
        for v in u64_cases {
            assert_eq!(
                u64_to_f64(v).to_bits(),
                ref_u64_to_f64(v).to_bits(),
                "u64_to_f64 bit mismatch for {v:#x}"
            );
        }

        let u128_edges = [
            0_u128,
            1,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            (1_u128 << 105) + 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for v in u128_edges.into_iter().chain((0..2_048).map(|_| {
            let lo = u128::from(next());
            let hi = u128::from(next());
            lo | (hi << 64)
        })) {
            assert_eq!(
                u128_to_f64(v).to_bits(),
                ref_u128_to_f64(v).to_bits(),
                "u128_to_f64 bit mismatch for {v:#x}"
            );
        }
        for v in [i128::MIN, i128::MIN + 1, -1_i128, 0, 1, i128::MAX] {
            let expected = {
                let mag = ref_u128_to_f64(v.unsigned_abs());
                if v < 0 { -mag } else { mag }
            };
            assert_eq!(
                i128_to_f64(v).to_bits(),
                expected.to_bits(),
                "i128_to_f64 bit mismatch for {v}"
            );
        }

        let u256_edges = [
            U256::ZERO,
            U256::from(1_u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::from_limbs([0, 0, 1, 0]),
            U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0]),
            U256::from_limbs([0, 0, 0, 1]),
            U256::MAX,
        ];
        for v in u256_edges
            .into_iter()
            .chain((0..4_096).map(|i| match i % 4 {
                0 => U256::from(next()),
                1 => U256::from_limbs([next(), next(), 0, 0]),
                2 => U256::from_limbs([next(), next(), next(), 0]),
                _ => U256::from_limbs([next(), next(), next(), next()]),
            }))
        {
            assert_eq!(
                u256_to_f64(v).to_bits(),
                ref_u256_to_f64(v).to_bits(),
                "u256_to_f64 bit mismatch for {v:#x}"
            );
        }
    }
}

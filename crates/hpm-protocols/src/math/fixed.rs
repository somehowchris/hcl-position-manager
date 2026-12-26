//! Checked pure-integer fixed-point arithmetic (`WAD = 1e18`, `RAY = 1e27`, `Q96 = 2^96`),
//! exact `hpm-kernel` 512-bit `mul_div`, and pure-integer `ln`/`exp`/`pow` (zero `f32`/`f64`).

use alloy_primitives::{I256, Signed, U256, U512, Uint};
use hpm_kernel::{KernelMathError, Rounding, checked_mul_div_u256, mul_div_floor_u128};

use crate::error::ProtocolError;

/// Signed 512-bit two's-complement fixed-point integer (`alloy_primitives::Signed<512, 8>`).
pub type I512 = Signed<512, 8>;

/// `10^18` WAD fixed-point unit.
pub const WAD: U256 = U256::from_limbs([1_000_000_000_000_000_000u64, 0, 0, 0]);
/// `10^18` WAD fixed-point unit in `U512`.
pub const WAD_U512: U512 = U512::from_limbs([1_000_000_000_000_000_000u64, 0, 0, 0, 0, 0, 0, 0]);
/// `10^27` RAY fixed-point unit (Aave index precision: `0x033b2e3c9fd0803ce8000000`).
pub const RAY: U256 = U256::from_limbs([0x9fd0_803c_e800_0000_u64, 0x033b_2e3c_u64, 0, 0]);
/// Basis-point denominator (`10_000 = 100%`).
pub const BPS_DENOM: U256 = U256::from_limbs([10_000u64, 0, 0, 0]);
/// Parts-per-million denominator (`1_000_000 = 100%`).
pub const PPM_DENOM: U256 = U256::from_limbs([1_000_000u64, 0, 0, 0]);
/// `2^96` Q64.96 fixed-point denominator (Uniswap v3 / v4 / Slipstream).
pub const Q96: U256 = U256::from_limbs([0, 1u64 << 32, 0, 0]);
/// `2^128` Q128.128 fixed-point denominator (Liquidity Book / Ekubo).
pub const Q128: U256 = U256::from_limbs([0, 0, 1u64, 0]);
/// `2^128` Q128.128 fixed-point denominator in `U512`.
pub const Q128_U512: U512 = U512::from_limbs([0, 0, 1u64, 0, 0, 0, 0, 0]);

/// Exact `10^27` RAY value (`1_000_000_000_000_000_000_000_000_000`).
#[must_use]
pub const fn ray_u256() -> U256 {
    RAY
}

/// `10^18` WAD fixed-point unit in `u128`.
pub(crate) const WAD_U128: u128 = 1_000_000_000_000_000_000;
/// Internal 24-decimal scale (`10^24`) for zero-float `ln`/`exp`/`pow` series evaluation.
const SCALE_E24_U128: u128 = 1_000_000_000_000_000_000_000_000;
const E24_TO_WAD_DIV: u64 = 1_000_000;
const E24_TO_WAD_DIV_U128: u128 = 1_000_000;
const POW_GUARD_DENOM_U64: u64 = 1_000_000_000_000;

/// Exact odd factors `5^k` of decimal scales `10^k = 2^k * 5^k` (compile-time constants lowered by
/// LLVM into native `mulq`+`adc` magic multiply-shifts with zero division instructions).
const FIVE_POW_6_U128: u128 = 15_625;
const FIVE_POW_12_U128: u128 = 244_140_625;
const FIVE_POW_18_U128: u128 = 3_814_697_265_625;
const FIVE_POW_24_U128: u128 = 59_604_644_775_390_625;
/// Exact `floor(2^128 / 5^24)` and `2^128 mod 5^24` for reducing `> 128`-bit shifted products.
const Q_2_128_DIV_5POW24: u128 = 5_708_990_770_823_839_524_233;
const R_2_128_MOD_5POW24: u128 = 8_575_785_039_695_831;

/// `ln(2) * 10^24` = `693_147_180_559_945_309_417_232`.
const LN2_E24_U128: u128 = 693_147_180_559_945_309_417_232;
const LN2_E24_I128: i128 = 693_147_180_559_945_309_417_232;
/// `ln(2) / 2 * 10^24` = `346_573_590_279_972_654_708_616` (exact since `LN2_E24` is even).
const HALF_LN2_E24_I128: i128 = 346_573_590_279_972_654_708_616;
/// `sqrt(2) * 10^24` = `1_414_213_562_373_095_048_801_689`.
const SQRT2_E24_U128: u128 = 1_414_213_562_373_095_048_801_689;
/// `sqrt(0.5) * 10^24` = `707_106_781_186_547_524_400_844`.
const INV_SQRT2_E24_U128: u128 = 707_106_781_186_547_524_400_844;
/// Maximum `|x|` in WAD permitted by [`exp_wad`] (`130 * 1e18`).
const MAX_EXP_WAD_I128: i128 = 130_000_000_000_000_000_000;
/// Maximum `|x|` at `1e24` precision permitted by [`exp_e24_to_wad`] (`130 * 1e24`).
const MAX_EXP_E24_I128: i128 = 130_000_000_000_000_000_000_000_000;
const QUARTER_WAD: U256 = U256::from_limbs([250_000_000_000_000_000u64, 0, 0, 0]);
const HALF_WAD: U256 = U256::from_limbs([500_000_000_000_000_000u64, 0, 0, 0]);
const TWO_WAD: U256 = U256::from_limbs([2_000_000_000_000_000_000u64, 0, 0, 0]);
const THREE_WAD: U256 = U256::from_limbs([3_000_000_000_000_000_000u64, 0, 0, 0]);
const FOUR_WAD: U256 = U256::from_limbs([4_000_000_000_000_000_000u64, 0, 0, 0]);
const POW_GUARD_DENOM: U256 = U256::from_limbs([1_000_000_000_000u64, 0, 0, 0]);
/// Exact `10^54 = (10^18)^3` in `U512`, enabling exact integer 4th-root rounding
/// `ceil((base * 10^54)^(1/4)) = ceil(sqrt(ceil(sqrt(base * 10^54))))` with zero intermediate
/// precision loss across the entire `U256` domain (`base * 10^54 < 2^436 << 2^512`).
const TEN_POW_54_U512: U512 = WAD_U512.wrapping_mul(WAD_U512).wrapping_mul(WAD_U512);

/// Exact checked `(a * b) / 2^shift` over [`U256`] using a widening 512-bit product and right
/// shift with zero division instructions.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
#[inline]
pub fn mul_shr_u256(
    a: U256,
    b: U256,
    shift: u32,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let shift_usize =
        usize::try_from(shift).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let prod: U512 = a.widening_mul(b);
    if shift_usize >= 512 {
        return Ok(if matches!(rounding, Rounding::Up) && !prod.is_zero() {
            U256::ONE
        } else {
            U256::ZERO
        });
    }
    let q = u512_to_u256(prod >> shift_usize)?;
    if matches!(rounding, Rounding::Up) && prod.trailing_zeros() < shift_usize {
        q.checked_add(U256::ONE)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(q)
    }
}

/// Exact checked `(a * b) / 2^shift` over [`U512`] using a fast 512-bit multiply with 1024-bit
/// widening fallback and right shift (zero division instructions).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 512-bit overflow.
#[inline]
pub fn mul_shr_u512(
    a: U512,
    b: U512,
    shift: u32,
    rounding: Rounding,
) -> Result<U512, ProtocolError> {
    let shift_usize =
        usize::try_from(shift).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if let Some(prod) = a.checked_mul(b) {
        if shift_usize >= 512 {
            return Ok(if matches!(rounding, Rounding::Up) && !prod.is_zero() {
                U512::ONE
            } else {
                U512::ZERO
            });
        }
        let q = prod >> shift_usize;
        return if matches!(rounding, Rounding::Up) && prod.trailing_zeros() < shift_usize {
            q.checked_add(U512::ONE)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))
        } else {
            Ok(q)
        };
    }

    let prod: Uint<1024, 16> = a.widening_mul(b);
    if shift_usize >= 1024 {
        return Ok(if matches!(rounding, Rounding::Up) && !prod.is_zero() {
            U512::ONE
        } else {
            U512::ZERO
        });
    }
    let shifted = prod >> shift_usize;
    let limbs = shifted.as_limbs();
    let [
        l0,
        l1,
        l2,
        l3,
        l4,
        l5,
        l6,
        l7,
        l8,
        l9,
        l10,
        l11,
        l12,
        l13,
        l14,
        l15,
    ] = *limbs;
    if (l8 | l9 | l10 | l11 | l12 | l13 | l14 | l15) != 0 {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }
    let q = U512::from_limbs([l0, l1, l2, l3, l4, l5, l6, l7]);
    if matches!(rounding, Rounding::Up) && prod.trailing_zeros() < shift_usize {
        q.checked_add(U512::ONE)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(q)
    }
}

/// Exact checked `a * b / d` over `U256` delegating directly to `hpm-kernel`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or 256-bit overflow.
#[inline]
pub fn mul_div(a: U256, b: U256, d: U256, rounding: Rounding) -> Result<U256, ProtocolError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), rounding)?;
    Ok(U256::from_limbs(limbs))
}

/// Floor-rounded `a * b / d`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn mul_div_down(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    mul_div(a, b, d, Rounding::Down)
}

/// Ceiling-rounded `ceil(a * b / d)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn mul_div_up(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    mul_div(a, b, d, Rounding::Up)
}

/// Floor-rounded `a * b / 1e18`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_wad_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_down(a, b, WAD)
}

/// Ceiling-rounded `ceil(a * b / 1e18)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_wad_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_up(a, b, WAD)
}

/// Floor-rounded `a * 1e18 / b`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_wad_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_down(a, WAD, b)
}

/// Ceiling-rounded `ceil(a * 1e18 / b)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_wad_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_up(a, WAD, b)
}

/// Floor-rounded `a * b / 1e27`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_ray_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_down(a, b, ray_u256())
}

/// Ceiling-rounded `ceil(a * b / 1e27)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_ray_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_div_up(a, b, ray_u256())
}

/// Exact integer `floor(sqrt(n))` over `U256`.
///
/// Uses stdlib `u128::isqrt` directly for 128-bit inputs (zero multi-precision divisions) and a
/// 64-bit exact top-window upper-bound seed followed by a single 2-step `u192 / u64` Newton
/// step for 129..=256-bit inputs.
#[must_use]
pub fn isqrt_u256(n: U256) -> U256 {
    if let Some(low) = u256_low_u128(n) {
        return U256::from(low.isqrt());
    }
    let bits = n.bit_len();
    let shift = (bits - 127) / 2;
    let top_u256 = n >> (shift * 2);
    let top_limbs = top_u256.as_limbs();
    let top = u128_from_u64_pair(top_limbs[0], top_limbs[1]);
    let r = top.isqrt();
    // `r` is in `[2^63, 2^64 - 1]`, so `(r + 1) << shift` is a strict upper bound accurate to 64 bits.
    let (r_u64, _) = split_u128_u64(r);
    let x1_u128 = if r_u64 == u64::MAX {
        let q_u256 = n >> (shift + 64);
        let ql = q_u256.as_limbs();
        let q = u128_from_u64_pair(ql[0], ql[1]);
        if shift == 64 {
            (1u128 << 127) | (q >> 1)
        } else {
            u128::midpoint(1u128 << (64 + shift), q)
        }
    } else {
        let shifted = n >> shift;
        let sl = shifted.as_limbs();
        let q = div_u192_by_u64_to_u128(sl[2], sl[1], sl[0], r_u64 + 1);
        let x0 = (r + 1) << shift;
        u128::midpoint(x0, q)
    };
    let x1 = U256::from(x1_u128);
    // One Newton step from a 64-bit strict upper bound satisfies `floor(sqrt(n)) <= x1 <= floor(sqrt(n)) + 1`.
    if x1.wrapping_mul(x1) > n {
        U256::from(x1_u128 - 1)
    } else {
        x1
    }
}

/// Splits a `u128` into little-endian `(lo, hi)` `u64` limbs without `as` casts or panics.
#[expect(
    clippy::inline_always,
    reason = "zero-cost limb extraction in hot inner loops"
)]
#[inline(always)]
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

/// Packs little-endian `(lo, hi)` `u64` limbs into a `u128` in `const` context without `as` casts.
#[expect(
    clippy::inline_always,
    reason = "const-safe zero-cost limb packing without `as` casts"
)]
#[inline(always)]
const fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = lo.to_le_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = hi.to_le_bytes();
    u128::from_le_bytes([
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7,
    ])
}

/// Converts a `U256` to `Some(u128)` when its upper two 64-bit limbs are zero.
#[expect(
    clippy::inline_always,
    reason = "zero-cost fast-path guard for u128 arithmetic"
)]
#[inline(always)]
pub(crate) const fn u256_to_u128_opt(x: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *x.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128_from_limbs(l0, l1))
    } else {
        None
    }
}

/// Converts a `u128` into a `U256` without branches or `as` casts.
#[expect(
    clippy::inline_always,
    reason = "zero-cost u128-to-U256 widening on hot paths"
)]
#[inline(always)]
pub(crate) const fn u128_to_u256(v: u128) -> U256 {
    let (lo, hi) = split_u128(v);
    U256::from_limbs([lo, hi, 0, 0])
}

/// Converts an `i128` into an `I256` preserving two's-complement sign extension.
#[expect(
    clippy::inline_always,
    reason = "zero-cost i128-to-I256 sign extension"
)]
#[inline(always)]
const fn i128_to_i256(v: i128) -> I256 {
    let (lo, hi) = split_u128(v.cast_unsigned());
    let ext = if v < 0 { u64::MAX } else { 0 };
    I256::from_raw(U256::from_limbs([lo, hi, ext, ext]))
}

/// Converts an `I256` into `Some(i128)` iff it fits losslessly in signed 128-bit two's complement.
#[expect(
    clippy::inline_always,
    reason = "zero-cost fast-path guard for i128 arithmetic"
)]
#[inline(always)]
const fn i256_to_i128_opt(x: I256) -> Option<i128> {
    let [l0, l1, l2, l3] = *x.as_limbs();
    let expected_ext = if (l1 >> 63) == 1 { u64::MAX } else { 0 };
    if l2 == expected_ext && l3 == expected_ext {
        Some(u128_from_limbs(l0, l1).cast_signed())
    } else {
        None
    }
}

/// Exact widening product `a * b == hi * 2^128 + lo` over `u128` using four 64x64->128 multiplies.
#[inline(always)]
pub(crate) const fn wide_mul_u128(a: u128, b: u128) -> (u128, u128) {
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

/// Exact `floor(n / 5^6)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor magic multiply-shift helper"
)]
#[inline(always)]
const fn div_5pow6_u128(n: u128) -> u128 {
    n / FIVE_POW_6_U128
}

/// Exact `floor(n / 10^6)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor magic multiply-shift helper"
)]
#[inline(always)]
const fn div_1e6_u128(n: u128) -> u128 {
    n / E24_TO_WAD_DIV_U128
}

/// Exact `floor(n / 5^12)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor magic multiply-shift helper"
)]
#[inline(always)]
const fn div_5pow12_u128(n: u128) -> u128 {
    n / FIVE_POW_12_U128
}

/// Exact `floor(n / 5^18)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor magic multiply-shift helper"
)]
#[inline(always)]
pub(crate) const fn div_5pow18_u128(n: u128) -> u128 {
    n / FIVE_POW_18_U128
}

/// Exact `floor(n / 10^18)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor WAD division shared with balancer BPool fast path"
)]
#[inline(always)]
pub(crate) const fn div_wad_u128(n: u128) -> u128 {
    n / WAD_U128
}

/// Exact `floor(n / 5^24)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor magic multiply-shift helper"
)]
#[inline(always)]
const fn div_5pow24_u128(n: u128) -> u128 {
    n / FIVE_POW_24_U128
}

/// Exact `floor(n / LN2_E24)` via compile-time constant `u128` magic multiply-shift.
#[expect(
    clippy::inline_always,
    reason = "constant-divisor range-reduction helper for exp_e24"
)]
#[inline(always)]
const fn div_ln2_e24_u128(n: u128) -> u128 {
    n / LN2_E24_U128
}

/// Exact `floor(n / 3)` via compile-time constant `u128` magic multiply-shift.
#[expect(clippy::inline_always, reason = "unrolled series divisor for ln/exp")]
#[inline(always)]
const fn div_3_u128_small(n: u128) -> u128 {
    n / 3
}

/// Exact `floor(n / 5)` via compile-time constant `u128` magic multiply-shift.
#[expect(clippy::inline_always, reason = "unrolled series divisor for ln/exp")]
#[inline(always)]
const fn div_5_u128_small(n: u128) -> u128 {
    n / 5
}

/// Exact `floor((a * b) / 10^24)` via `10^24 = 2^24 * 5^24` for any `(a * b) >> 152 < 2^54`
/// (covers all `a, b < 2^103`, far above `10^24 < 2^80`).
#[expect(
    clippy::inline_always,
    reason = "hot inner-loop fixed-point e24 multiply-shift"
)]
#[inline(always)]
const fn mul_div_e24_u128(a: u128, b: u128) -> u128 {
    let (hi, lo) = wide_mul_u128(a, b);
    let hi_n = hi >> 24;
    let lo_n = (lo >> 24) | (hi << 104);
    if hi_n == 0 {
        return div_5pow24_u128(lo_n);
    }
    let rem_add = hi_n.wrapping_mul(R_2_128_MOD_5POW24);
    let (s, carry) = lo_n.overflowing_add(rem_add);
    let (q_hi, rem) = if carry {
        (
            hi_n.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW24),
            s.wrapping_add(R_2_128_MOD_5POW24),
        )
    } else {
        (hi_n.wrapping_mul(Q_2_128_DIV_5POW24), s)
    };
    q_hi.wrapping_add(div_5pow24_u128(rem))
}

/// Branchless exact `floor((a * b) / 10^24)` when `a * b < 2^152` (so `(a * b) >> 24 < 2^128`).
#[expect(
    clippy::inline_always,
    reason = "branchless inner-loop fixed-point e24 multiply-shift"
)]
#[inline(always)]
const fn mul_div_e24_u128_narrow(a: u128, b: u128) -> u128 {
    let (hi, lo) = wide_mul_u128(a, b);
    div_5pow24_u128((lo >> 24) | (hi << 104))
}

/// Two-multiply exact `floor((a * (b_hi * 2^64 + b_lo)) / 10^24)` for `a: u64`, `b < 2^80`
/// where the quotient fits in `u64` (true for all tail terms of `ln` and `exp`).
#[expect(
    clippy::inline_always,
    reason = "two-mulq u64-tail fixed-point e24 multiply-shift"
)]
#[inline(always)]
const fn mul_div_e24_u64_u128(a: u64, b_lo: u64, b_hi: u64) -> u64 {
    let a128 = u128_from_limbs(a, 0);
    let p0 = a128.wrapping_mul(u128_from_limbs(b_lo, 0));
    let p1 = a128.wrapping_mul(u128_from_limbs(b_hi, 0));
    let shifted = (p1 << 40).wrapping_add(p0 >> 24);
    let (q_lo, _) = split_u128(div_5pow24_u128(shifted));
    q_lo
}

/// O(1) `bit_len()` range reduction promoting `x_wad` (`1e18`) into `(m, k)` where `m` is in
/// `[inv_sqrt2, sqrt2]` at `1e24` precision (`< 2^81`) and `x_wad * 1e6 ≈ m * 2^k`.
fn reduce_ln_mantissa_e24(x_wad: U256) -> Result<(u128, i32), ProtocolError> {
    // Fast u128 path: for x_wad <= 2^106, x_wad * 1e6 < 2^126 so even (m + half) cannot overflow u128.
    if let Some(val) = u256_to_u128_opt(x_wad)
        && val <= (1u128 << 106)
    {
        let mut m = val.wrapping_mul(u128::from(E24_TO_WAD_DIV));
        let mut k: i32 = 0;
        if m > SQRT2_E24_U128 {
            let bits = 128u32.wrapping_sub(m.leading_zeros());
            if bits > 81 {
                let shift = bits.wrapping_sub(81);
                let half = 1u128 << shift.wrapping_sub(1);
                m = m.wrapping_add(half) >> shift;
                k = i32::try_from(shift)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            }
            if m > SQRT2_E24_U128 {
                m = m.wrapping_add(1) >> 1;
                k = k.wrapping_add(1);
            }
        } else if m < INV_SQRT2_E24_U128 {
            let bits = 128u32.wrapping_sub(m.leading_zeros());
            if bits < 80 {
                let shift = 80u32.wrapping_sub(bits);
                m <<= shift;
                let delta_k = i32::try_from(shift)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Underflow))?;
                k = delta_k.wrapping_neg();
            }
            if m < INV_SQRT2_E24_U128 {
                m <<= 1;
                k = k.wrapping_sub(1);
            }
        }
        return Ok((m, k));
    }

    reduce_ln_mantissa_e24_u256(x_wad)
}

/// Exact `U256` fallback for [`reduce_ln_mantissa_e24`] when `x_wad > 2^106`.
#[cold]
fn reduce_ln_mantissa_e24_u256(x_wad: U256) -> Result<(u128, i32), ProtocolError> {
    let sqrt2 = u128_to_u256(SQRT2_E24_U128);
    let inv_sqrt2 = u128_to_u256(INV_SQRT2_E24_U128);

    // Promote x_wad (1e18) -> x_e24 (1e24) with O(1) bit_len() power-of-2 reduction if huge.
    let mut k: i32 = 0;
    let mut val = x_wad;
    // Ensure val * 1e6 won't overflow U256 (threshold 2^220).
    let val_bits = val.bit_len();
    if val_bits > 220 {
        let pre_shift = val_bits - 220;
        val >>= pre_shift;
        k = i32::try_from(pre_shift).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    }
    let mut m = val
        .checked_mul(U256::from(E24_TO_WAD_DIV))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // O(1) bit_len() range reduction of m into [inv_sqrt2, sqrt2] (sqrt2 has 81 bits, inv_sqrt2 80).
    if m > sqrt2 {
        let bits = m.bit_len();
        if bits > 81 {
            let shift = bits - 81;
            let half = U256::ONE << (shift - 1);
            m = m
                .checked_add(half)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                >> shift;
            let delta_k =
                i32::try_from(shift).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            k = k
                .checked_add(delta_k)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        }
        if m > sqrt2 {
            m = m
                .checked_add(U256::ONE)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                >> 1;
            k = k
                .checked_add(1)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        }
    } else if m < inv_sqrt2 {
        let bits = m.bit_len();
        if bits < 80 {
            let shift = 80 - bits;
            m <<= shift;
            let delta_k = i32::try_from(shift)
                .map_err(|_| ProtocolError::Math(KernelMathError::Underflow))?;
            k = k
                .checked_sub(delta_k)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        }
        if m < inv_sqrt2 {
            m <<= 1;
            k = k
                .checked_sub(1)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        }
    }
    let m_u128 = u256_to_u128_opt(m).ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    Ok((m_u128, k))
}

/// Computes `ln(x / 1e18)` scaled by `10^24` as an exact `i128` using pure-integer range
/// reduction into `[sqrt(0.5), sqrt(2)]` and the rapidly convergent odd hyperbolic series
/// `2 * sum_{k=0}^{11} z^(2k+1) / (2k+1)` where `z = (m - 1) / (m + 1)`.
///
/// Across the entire `1..=U256::MAX` domain, `|ln(x / 1e18)| * 1e24 < 1.37e26 << i128::MAX`, so the
/// result always fits in `i128` with 0-wei bit-exact parity to the `U256`/`I256` series.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x == 0` or arithmetic overflows.
pub(crate) fn ln_wad_to_e24(x_wad: U256) -> Result<i128, ProtocolError> {
    if x_wad.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::InvalidInput));
    }

    let (m, k) = reduce_ln_mantissa_e24(x_wad)?;
    let k_ln2 = i128::from(k).wrapping_mul(LN2_E24_I128);
    if m == SCALE_E24_U128 {
        return Ok(k_ln2);
    }

    // Compute |z| = |m - 1| / (m + 1) in 1e24 precision (|z| <= 1.716e23 < 2^78).
    let z_neg = m < SCALE_E24_U128;
    let num = m.abs_diff(SCALE_E24_U128);
    let den = m.wrapping_add(SCALE_E24_U128);
    let z = mul_div_floor_u128(num, SCALE_E24_U128, den)?;
    let z2 = mul_div_e24_u128(z, z);

    // Sum odd terms z^(2j+1) / (2j+1) for j = 0..=11 (all positive; sign applied at end).
    // For all j >= 1, (term * z2) >> 24 < 2^128; for all j >= 3 (denom >= 7), term < 4.4e18 < u64::MAX.
    let mut sum = z;
    'ln_series: {
        let term = mul_div_e24_u128_narrow(z, z2);
        if term == 0 {
            break 'ln_series;
        }
        sum = sum.wrapping_add(div_3_u128_small(term));

        let term = mul_div_e24_u128_narrow(term, z2);
        if term == 0 {
            break 'ln_series;
        }
        sum = sum.wrapping_add(div_5_u128_small(term));

        let term = mul_div_e24_u128_narrow(term, z2);
        if term == 0 {
            break 'ln_series;
        }
        let (mut t64, _) = split_u128(term);
        sum = sum.wrapping_add(u128::from(t64 / 7));

        let (z2_lo, z2_hi) = split_u128(z2);
        macro_rules! ln_u64_step {
            ($d:literal) => {
                t64 = mul_div_e24_u64_u128(t64, z2_lo, z2_hi);
                if t64 == 0 {
                    break 'ln_series;
                }
                sum = sum.wrapping_add(u128::from(t64 / $d));
            };
        }
        ln_u64_step!(9);
        ln_u64_step!(11);
        ln_u64_step!(13);
        ln_u64_step!(15);
        ln_u64_step!(17);
        ln_u64_step!(19);
        ln_u64_step!(21);
        ln_u64_step!(23);
    }

    let ln_m_mag = sum.wrapping_mul(2);
    let ln_m =
        i128::try_from(ln_m_mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let ln_m_signed = if z_neg { ln_m.wrapping_neg() } else { ln_m };
    Ok(ln_m_signed.wrapping_add(k_ln2))
}

/// Computes pure-integer natural logarithm `ln(x / 1e18) * 1e18` (`I256`, zero floats).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x_wad == 0` or overflow occurs.
pub fn ln_wad(x_wad: U256) -> Result<I256, ProtocolError> {
    let e24 = ln_wad_to_e24(x_wad)?;
    let mag = div_1e6_u128(e24.unsigned_abs());
    let wad = i128::try_from(mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(i128_to_i256(if e24 < 0 { wad.wrapping_neg() } else { wad }))
}

/// Evaluates terms `n = 7..=18` of `exp(r)` in `u64` with compile-time constant factorial divisors.
///
/// Because `|r| <= ln(2) / 2 * 1e24`, term 6 is strictly `< 2.5e18 < u64::MAX` and term 18
/// strictly truncates to `0` (`42 * |r| / (1e24 * 18) <= 0`), so terms `19..=24` are always zero.
#[inline(always)]
const fn exp_series_u64_tail(
    mut t64: u64,
    r_lo: u64,
    r_hi: u64,
    r_sign: hpm_domain::Sign,
    mut sum: u128,
) -> u128 {
    macro_rules! exp_u64_step {
        ($n:literal, odd) => {
            t64 = mul_div_e24_u64_u128(t64, r_lo, r_hi) / $n;
            if t64 == 0 {
                return sum;
            }
            let t128 = u128_from_limbs(t64, 0);
            sum = match r_sign {
                hpm_domain::Sign::Negative => sum.wrapping_sub(t128),
                hpm_domain::Sign::Positive => sum.wrapping_add(t128),
            };
        };
        ($n:literal, even) => {
            t64 = mul_div_e24_u64_u128(t64, r_lo, r_hi) / $n;
            if t64 == 0 {
                return sum;
            }
            sum = sum.wrapping_add(u128_from_limbs(t64, 0));
        };
    }
    exp_u64_step!(7, odd);
    exp_u64_step!(8, even);
    exp_u64_step!(9, odd);
    exp_u64_step!(10, even);
    exp_u64_step!(11, odd);
    exp_u64_step!(12, even);
    exp_u64_step!(13, odd);
    exp_u64_step!(14, even);
    exp_u64_step!(15, odd);
    exp_u64_step!(16, even);
    exp_u64_step!(17, odd);
    exp_u64_step!(18, even);
    sum
}

/// Core exact `i128`/`u128` implementation of `exp(x_e24 / 1e24) * 1e18`.
///
/// Uses the exact integer identity `trunc(x / (10^24 * n)) == sign(x) * floor(floor(|x| / 10^24) / n)`
/// with compile-time unrolled factorial divisors for 100% 0-wei parity to the `I256` Taylor loop.
fn exp_e24_to_wad_i128(x_e24: i128, rounding: Rounding) -> Result<U256, ProtocolError> {
    if x_e24 > MAX_EXP_E24_I128 {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }
    if x_e24 < -MAX_EXP_E24_I128 {
        return Ok(match rounding {
            Rounding::Down => U256::ZERO,
            Rounding::Up => U256::ONE,
        });
    }

    // Nearest integer k = round(x_e24 / ln2) so |r| <= ln(2)/2 ~= 0.3466.
    let adjusted = if x_e24 < 0 {
        x_e24.wrapping_sub(HALF_LN2_E24_I128)
    } else {
        x_e24.wrapping_add(HALF_LN2_E24_I128)
    };
    let k_mag = div_ln2_e24_u128(adjusted.unsigned_abs());
    let k_pos = i32::try_from(k_mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let k = if adjusted < 0 {
        k_pos.wrapping_neg()
    } else {
        k_pos
    };
    let r = x_e24.wrapping_sub(i128::from(k).wrapping_mul(LN2_E24_I128));

    // Evaluate exp(r) = sum_{n=0}^{24} r^n / n! in 1e24 precision.
    let mut sum: u128 = SCALE_E24_U128;
    if r != 0 {
        let r_neg = r < 0;
        let r_abs = r.unsigned_abs();
        sum = if r_neg {
            sum.wrapping_sub(r_abs)
        } else {
            sum.wrapping_add(r_abs)
        };
        'exp_series: {
            let term = mul_div_e24_u128(r_abs, r_abs) >> 1;
            if term == 0 {
                break 'exp_series;
            }
            sum = sum.wrapping_add(term);

            let term = div_3_u128_small(mul_div_e24_u128(term, r_abs));
            if term == 0 {
                break 'exp_series;
            }
            sum = if r_neg {
                sum.wrapping_sub(term)
            } else {
                sum.wrapping_add(term)
            };

            let term = mul_div_e24_u128_narrow(term, r_abs) >> 2;
            if term == 0 {
                break 'exp_series;
            }
            sum = sum.wrapping_add(term);

            let term = div_5_u128_small(mul_div_e24_u128_narrow(term, r_abs));
            if term == 0 {
                break 'exp_series;
            }
            sum = if r_neg {
                sum.wrapping_sub(term)
            } else {
                sum.wrapping_add(term)
            };

            // n = 6 (even): q6 <= 14.44e18 < u64::MAX for all |r| <= ln(2)/2
            let (q6_lo, _) = split_u128(mul_div_e24_u128_narrow(term, r_abs));
            let t64 = q6_lo / 6;
            if t64 == 0 {
                break 'exp_series;
            }
            sum = sum.wrapping_add(u128::from(t64));

            let (r_lo, r_hi) = split_u128(r_abs);
            let r_sign = if r_neg {
                hpm_domain::Sign::Negative
            } else {
                hpm_domain::Sign::Positive
            };
            sum = exp_series_u64_tail(t64, r_lo, r_hi, r_sign, sum);
        }
    }

    scale_e24_by_pow2_to_wad_u128(sum, k, rounding)
}

/// Computes `exp(x_e24 / 1e24) * 1e18` using pure-integer range reduction by `ln(2)` and a
/// 24-term Taylor series at 24-decimal internal precision.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `|x|` exceeds the safe exponent domain (`130`) or overflows.
pub(crate) fn exp_e24_to_wad(x_e24: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
    if let Some(x_i128) = i256_to_i128_opt(x_e24) {
        return exp_e24_to_wad_i128(x_i128, rounding);
    }
    if x_e24.is_negative() {
        Ok(match rounding {
            Rounding::Down => U256::ZERO,
            Rounding::Up => U256::ONE,
        })
    } else {
        Err(ProtocolError::Math(KernelMathError::Overflow))
    }
}

fn scale_e24_by_pow2_to_wad_u128(
    exp_r_e24: u128,
    k: i32,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if k < 6 {
        let shift_i32 = 6i32
            .checked_sub(k)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let shift =
            u32::try_from(shift_i32).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        if shift >= 128 {
            return Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => {
                    if exp_r_e24 == 0 {
                        U256::ZERO
                    } else {
                        U256::ONE
                    }
                }
            });
        }
        let q_pow2 = exp_r_e24 >> shift;
        let q = div_5pow6_u128(q_pow2);
        let res = match rounding {
            Rounding::Down => q,
            Rounding::Up => {
                let exact = exp_r_e24.trailing_zeros() >= shift
                    && q.wrapping_mul(FIVE_POW_6_U128) == q_pow2;
                if exact { q } else { q.wrapping_add(1) }
            }
        };
        return Ok(u128_to_u256(res));
    }

    // k >= 6: exp_r_e24 * 2^k / (2^6 * 5^6) == (exp_r_e24 << (k - 6)) / 5^6.
    let shift_u32 = u32::try_from(k.wrapping_sub(6))
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if shift_u32 < 128 && shift_u32 <= exp_r_e24.leading_zeros() {
        let num = exp_r_e24 << shift_u32;
        let q = div_5pow6_u128(num);
        let res = match rounding {
            Rounding::Down => q,
            Rounding::Up => {
                if q.wrapping_mul(FIVE_POW_6_U128) == num {
                    q
                } else {
                    q.wrapping_add(1)
                }
            }
        };
        return Ok(u128_to_u256(res));
    }

    let shift = usize::try_from(k).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if shift >= 256 {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }
    let pow2 = U256::ONE.wrapping_shl(shift);
    mul_div(
        u128_to_u256(exp_r_e24),
        pow2,
        U256::from(E24_TO_WAD_DIV),
        rounding,
    )
}

/// Computes pure-integer exponential `exp(x_wad / 1e18) * 1e18` (`U256`, zero floats).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x_wad` exceeds the safe exponent domain (`[-130e18, 130e18]`).
pub fn exp_wad(x_wad: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
    if let Some(x_i128) = i256_to_i128_opt(x_wad) {
        if x_i128 > MAX_EXP_WAD_I128 {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        }
        if x_i128 < -MAX_EXP_WAD_I128 {
            return Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::ONE,
            });
        }
        return exp_e24_to_wad_i128(x_i128.wrapping_mul(i128::from(E24_TO_WAD_DIV)), rounding);
    }
    // Preserve exact I256 checked_mul overflow behavior for extreme out-of-range I256 inputs.
    let scale = I256::try_from(E24_TO_WAD_DIV)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let x_e24 = x_wad
        .checked_mul(scale)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    exp_e24_to_wad(x_e24, rounding)
}

#[inline]
fn pow_guard_margin(raw: U256) -> Result<U256, ProtocolError> {
    // 1e-12 relative guard margin (at least 2 wei) strictly dominating Balancer's
    // `FixedPoint.powUp` allowance (`mulUp(raw, MAX_POW_RELATIVE_ERROR) + 1`, where
    // `MAX_POW_RELATIVE_ERROR = 1e-14`), so `pow_wad_up` never under-estimates Balancer's
    // on-chain `powUp` or truncation inside ln/exp.
    if let Some(raw_u128) = u256_to_u128_opt(raw) {
        let (lo, hi) = split_u128(raw_u128);
        if hi == 0 {
            let ceil_q = lo.checked_add(POW_GUARD_DENOM_U64 - 1).map_or_else(
                || {
                    let q = lo / POW_GUARD_DENOM_U64;
                    if lo.is_multiple_of(POW_GUARD_DENOM_U64) {
                        q
                    } else {
                        q.wrapping_add(1)
                    }
                },
                |adj| adj / POW_GUARD_DENOM_U64,
            );
            return Ok(U256::from(ceil_q.max(2)));
        }
        let q_pow2 = raw_u128 >> 12;
        let q = div_5pow12_u128(q_pow2);
        let exact = raw_u128.trailing_zeros() >= 12 && q.wrapping_mul(FIVE_POW_12_U128) == q_pow2;
        let ceil_q = if exact { q } else { q.wrapping_add(1) };
        return Ok(u128_to_u256(ceil_q.max(2)));
    }
    Ok(div_ceil_u256(raw, POW_GUARD_DENOM)?.max(U256::from(2u64)))
}

#[inline]
fn add_pow_up_guard(raw: U256) -> Result<U256, ProtocolError> {
    let margin = pow_guard_margin(raw)?;
    raw.checked_add(margin)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

#[inline]
fn sub_pow_down_guard(raw: U256) -> Result<U256, ProtocolError> {
    let margin = pow_guard_margin(raw)?;
    Ok(raw.saturating_sub(margin))
}

fn pow_wad_general(base: U256, exp: U256, rounding: Rounding) -> Result<U256, ProtocolError> {
    let ln_b_e24 = ln_wad_to_e24(base)?;
    let raw = if let Some(exp_u128) = u256_to_u128_opt(exp)
        && let Some(prod_i128) = mul_i128_by_u128_div_wad_fast(ln_b_e24, exp_u128, rounding)
    {
        exp_e24_to_wad_i128(prod_i128, rounding)?
    } else {
        let prod_e24 = mul_i256_by_u256_div_wad(i128_to_i256(ln_b_e24), exp, rounding)?;
        exp_e24_to_wad(prod_e24, rounding)?
    };
    match rounding {
        Rounding::Up => add_pow_up_guard(raw),
        Rounding::Down => sub_pow_down_guard(raw),
    }
}

fn pow_wad_up_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    pow_wad_general(base, exp, Rounding::Up)
}

fn pow_wad_down_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    pow_wad_general(base, exp, Rounding::Down)
}

/// Fast exact `signed * unsigned / 10^18` with directed rounding toward `+inf`/`-inf` when
/// `(|signed| * unsigned) >> 18 < 2^128` (zero division instructions via `10^18 = 2^18 * 5^18`).
#[inline]
const fn mul_i128_by_u128_div_wad_fast(
    signed: i128,
    unsigned: u128,
    rounding: Rounding,
) -> Option<i128> {
    let neg = signed < 0;
    let mag = signed.unsigned_abs();
    let (hi, lo) = wide_mul_u128(mag, unsigned);
    if (hi >> 18) != 0 {
        return None;
    }
    let lo_n = (lo >> 18) | (hi << 110);
    let q = div_5pow18_u128(lo_n);
    let round_mag_up = matches!(
        (neg, rounding),
        (false, Rounding::Up) | (true, Rounding::Down)
    );
    let scaled = if round_mag_up {
        let exact = (lo & ((1u128 << 18) - 1)) == 0 && q.wrapping_mul(FIVE_POW_18_U128) == lo_n;
        if exact { q } else { q.wrapping_add(1) }
    } else {
        q
    };
    // Since lo_n < 2^128 and 5^18 > 2^41, scaled < 2^87 << i128::MAX.
    let pos = scaled.cast_signed();
    Some(if neg { pos.wrapping_neg() } else { pos })
}

/// Conservative upper bound on `(base / 1e18)^(exp / 1e18) * 1e18` (guaranteed `>=` true value
/// and `>=` Balancer v2/v3 `FixedPoint.powUp`).
///
/// Matches Balancer `FixedPoint.sol`: only exponents `1`, `2`, and `4` bypass the power error
/// allowance; all other exponents (including fast paths for `3`, `1/2`, and `1/4`) apply the
/// conservative upper guard margin.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
pub fn pow_wad_up(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    if exp.is_zero() || base == WAD {
        return Ok(WAD);
    }
    if base.is_zero() {
        return Ok(U256::ZERO);
    }
    if exp == WAD {
        return Ok(base);
    }
    if exp == TWO_WAD {
        return mul_wad_up(base, base);
    }
    if exp == FOUR_WAD {
        let sq = mul_wad_up(base, base)?;
        return mul_wad_up(sq, sq);
    }
    if exp == THREE_WAD {
        let sq = mul_wad_up(base, base)?;
        let raw = mul_wad_up(sq, base)?;
        return add_pow_up_guard(raw);
    }
    if exp == HALF_WAD {
        let scaled = u256_to_u512(base)
            .checked_mul(WAD_U512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let raw = u512_to_u256(isqrt_u512_ceil(scaled))?;
        return add_pow_up_guard(raw);
    }
    if exp == QUARTER_WAD {
        let scaled = u256_to_u512(base)
            .checked_mul(TEN_POW_54_U512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let raw = u512_to_u256(isqrt_u512_ceil(isqrt_u512_ceil(scaled)))?;
        return add_pow_up_guard(raw);
    }

    pow_wad_up_general(base, exp)
}

/// Conservative lower bound on `(base / 1e18)^(exp / 1e18) * 1e18` (guaranteed `<=` true value
/// and `<=` Balancer v2/v3 `FixedPoint.powDown`).
///
/// Matches Balancer `FixedPoint.sol`: only exponents `1`, `2`, and `4` bypass the power error
/// allowance; all other exponents (including fast paths for `3`, `1/2`, and `1/4`) apply the
/// conservative lower guard margin.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
pub fn pow_wad_down(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    if exp.is_zero() || base == WAD {
        return Ok(WAD);
    }
    if base.is_zero() {
        return Ok(U256::ZERO);
    }
    if exp == WAD {
        return Ok(base);
    }
    if exp == TWO_WAD {
        return mul_wad_down(base, base);
    }
    if exp == FOUR_WAD {
        let sq = mul_wad_down(base, base)?;
        return mul_wad_down(sq, sq);
    }
    if exp == THREE_WAD {
        let sq = mul_wad_down(base, base)?;
        let raw = mul_wad_down(sq, base)?;
        return sub_pow_down_guard(raw);
    }
    if exp == HALF_WAD {
        let scaled = u256_to_u512(base)
            .checked_mul(WAD_U512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let raw = u512_to_u256(isqrt_u512(scaled))?;
        return sub_pow_down_guard(raw);
    }
    if exp == QUARTER_WAD {
        let scaled = u256_to_u512(base)
            .checked_mul(TEN_POW_54_U512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let raw = u512_to_u256(isqrt_u512(isqrt_u512(scaled)))?;
        return sub_pow_down_guard(raw);
    }

    pow_wad_down_general(base, exp)
}

fn signed_from_u256(mag: U256, sign: hpm_domain::Sign) -> Result<I256, ProtocolError> {
    let pos = I256::try_from(mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    match sign {
        hpm_domain::Sign::Negative => pos
            .checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow)),
        hpm_domain::Sign::Positive => Ok(pos),
    }
}

/// Computes `signed * unsigned / WAD` with directed rounding toward `+inf` (`Rounding::Up`) or
/// `-inf` (`Rounding::Down`).
fn mul_i256_by_u256_div_wad(
    signed: I256,
    unsigned: U256,
    rounding: Rounding,
) -> Result<I256, ProtocolError> {
    let sign = if signed.is_negative() {
        hpm_domain::Sign::Negative
    } else {
        hpm_domain::Sign::Positive
    };
    let mag = signed.unsigned_abs();
    // If negative: rounding toward +inf means rounding magnitude DOWN; toward -inf means UP.
    let mag_rounding = match (sign, rounding) {
        (hpm_domain::Sign::Positive, Rounding::Up)
        | (hpm_domain::Sign::Negative, Rounding::Down) => Rounding::Up,
        (hpm_domain::Sign::Positive, Rounding::Down)
        | (hpm_domain::Sign::Negative, Rounding::Up) => Rounding::Down,
    };
    let scaled = mul_div(mag, unsigned, WAD, mag_rounding)?;
    signed_from_u256(scaled, sign)
}

/// Widens a [`U256`] into a [`U512`] without loss or `as` casts.
#[inline]
#[must_use]
pub const fn u256_to_u512(val: U256) -> U512 {
    let [l0, l1, l2, l3] = *val.as_limbs();
    U512::from_limbs([l0, l1, l2, l3, 0, 0, 0, 0])
}

/// Narrows a [`U512`] into a [`U256`], failing closed with [`KernelMathError::Overflow`] if any
/// upper limb (`4..8`) is non-zero.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] with [`KernelMathError::Overflow`] if `val > U256::MAX`.
#[inline]
pub const fn u512_to_u256(val: U512) -> Result<U256, ProtocolError> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *val.as_limbs();
    if (l4 | l5 | l6 | l7) != 0 {
        return Err(ProtocolError::Math(KernelMathError::Overflow));
    }
    Ok(U256::from_limbs([l0, l1, l2, l3]))
}

/// Widens an [`I256`] into an [`I512`] preserving two's-complement sign.
#[inline]
#[must_use]
pub fn i256_to_i512(val: I256) -> I512 {
    let mag = u256_to_u512(val.unsigned_abs());
    let pos = I512::from_raw(mag);
    if val.is_negative() {
        pos.wrapping_neg()
    } else {
        pos
    }
}

/// Checked ceiling division `ceil(a / b)` over [`U256`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_ceil_u256(a: U256, b: U256) -> Result<U256, ProtocolError> {
    if b.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    let (q, r) = a.div_rem(b);
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    }
}

#[inline]
const fn split_u128_u64(v: u128) -> (u64, u64) {
    let b = v.to_le_bytes();
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo, hi)
}

#[inline]
fn u128_from_u64_pair(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

#[inline]
fn u256_low_u128(v: U256) -> Option<u128> {
    let limbs = v.as_limbs();
    if limbs[2] == 0 && limbs[3] == 0 {
        Some(u128_from_u64_pair(limbs[0], limbs[1]))
    } else {
        None
    }
}

#[inline]
const fn u512_as_u256(v: U512) -> Option<U256> {
    let limbs = v.as_limbs();
    if limbs[4] == 0 && limbs[5] == 0 && limbs[6] == 0 && limbs[7] == 0 {
        Some(U256::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]]))
    } else {
        None
    }
}

#[inline]
const fn u512_low_u64(v: U512) -> Option<u64> {
    let limbs = v.as_limbs();
    if limbs[1] == 0
        && limbs[2] == 0
        && limbs[3] == 0
        && limbs[4] == 0
        && limbs[5] == 0
        && limbs[6] == 0
        && limbs[7] == 0
    {
        Some(limbs[0])
    } else {
        None
    }
}

#[inline]
fn div_rem_u256_by_u64([a0, a1, a2, a3]: [u64; 4], d: u64) -> ([u64; 4], u64) {
    let d128 = u128::from(d);
    let c3 = u128::from(a3);
    let q3 = c3 / d128;
    let r3 = c3 - q3 * d128;
    let c2 = (r3 << 64) | u128::from(a2);
    let q2 = c2 / d128;
    let r2 = c2 - q2 * d128;
    let c1 = (r2 << 64) | u128::from(a1);
    let q1 = c1 / d128;
    let r1 = c1 - q1 * d128;
    let c0 = (r1 << 64) | u128::from(a0);
    let q0 = c0 / d128;
    let r0 = c0 - q0 * d128;
    (
        [
            split_u128_u64(q0).0,
            split_u128_u64(q1).0,
            split_u128_u64(q2).0,
            split_u128_u64(q3).0,
        ],
        split_u128_u64(r0).0,
    )
}

#[inline]
fn div_rem_u512_by_u64(a: [u64; 8], d: u64) -> ([u64; 8], u64) {
    let d128 = u128::from(d);
    let mut rem: u128 = 0;
    let mut q = [0u64; 8];
    for (&limb, slot) in a.iter().rev().zip(q.iter_mut().rev()) {
        let cur = (rem << 64) | u128::from(limb);
        let qv = cur / d128;
        *slot = split_u128_u64(qv).0;
        rem = cur - qv * d128;
    }
    (q, split_u128_u64(rem).0)
}

#[inline]
fn div_u192_by_u64_to_u128(hi: u64, mid: u64, lo: u64, d: u64) -> u128 {
    let d128 = u128::from(d);
    let cur1 = u128_from_u64_pair(mid, hi);
    let q1 = cur1 / d128;
    let rem1 = cur1 - q1 * d128;
    let cur0 = (rem1 << 64) | u128::from(lo);
    let q0 = cur0 / d128;
    (q1 << 64) | q0
}

#[inline]
fn div_u192_by_3(v: U256) -> U256 {
    let a = v.as_limbs();
    let q2 = a[2] / 3;
    let r2 = a[2] - q2 * 3;
    let cur1 = (u128::from(r2) << 64) | u128::from(a[1]);
    let q1 = cur1 / 3;
    let r1 = cur1 - q1 * 3;
    let cur0 = (r1 << 64) | u128::from(a[0]);
    let q0 = cur0 / 3;
    let (q1_lo, _) = split_u128_u64(q1);
    let (q0_lo, _) = split_u128_u64(q0);
    U256::from_limbs([q0_lo, q1_lo, q2, 0])
}

/// Computes `x^3` for `x < 2^171`, returning `None` if `x^3 >= 2^512` (so `x^3 > n` for all `U512`).
#[inline]
const fn checked_cube_u256_to_u512(x: U256) -> Option<U512> {
    let sq: U512 = x.widening_mul(x);
    sq.checked_mul(u256_to_u512(x))
}

/// Exact 3-limb by normalized 2-limb (`d >= 2^127`) Knuth division step.
/// Caller guarantees `(u2, u1) < (d1, d0)` and `d1 >= 2^63`.
#[inline]
fn div_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64) -> (u64, u64, u64) {
    let mut q_hat = if u2 >= d1 {
        u64::MAX
    } else {
        let num = u128_from_u64_pair(u1, u2);
        let (q_lo, _) = split_u128_u64(num / u128::from(d1));
        q_lo
    };

    let lo_prod = u128::from(d0) * u128::from(q_hat);
    let (mut p0, c0) = split_u128_u64(lo_prod);
    let hi_prod = u128::from(d1) * u128::from(q_hat) + u128::from(c0);
    let (mut p1, mut p2) = split_u128_u64(hi_prod);

    // At most two decrements because `d1 >= 2^63` (Knuth TAOCP Vol. 2 §4.3.1 Theorem B).
    while p2 > u2 || (p2 == u2 && (p1 > u1 || (p1 == u1 && p0 > u0))) {
        q_hat = q_hat.wrapping_sub(1);
        let (new_p0, b0) = p0.overflowing_sub(d0);
        let (sub_p1, b1a) = p1.overflowing_sub(d1);
        let (new_p1, b1b) = sub_p1.overflowing_sub(u64::from(b0));
        p0 = new_p0;
        p1 = new_p1;
        if b1a || b1b {
            p2 = p2.wrapping_sub(1);
        }
    }

    let (r0, b0) = u0.overflowing_sub(p0);
    let (r1_a, _) = u1.overflowing_sub(p1);
    let (r1, _) = r1_a.overflowing_sub(u64::from(b0));
    (q_hat, r1, r0)
}

/// Divides a 384-bit value `a[0..6]` by a normalized `u128` (`d >= 2^127`), returning the exact
/// 256-bit quotient when `a < d * 2^256`.
#[inline]
fn div_u384_by_norm_u128(a: [u64; 6], d: u128) -> U256 {
    let (d0, d1) = split_u128_u64(d);
    let (q3, r1, r0) = div_3by2_norm(a[5], a[4], a[3], d1, d0);
    let (q2, r1, r0) = div_3by2_norm(r1, r0, a[2], d1, d0);
    let (q1, r1, r0) = div_3by2_norm(r1, r0, a[1], d1, d0);
    let (q0, _, _) = div_3by2_norm(r1, r0, a[0], d1, d0);
    U256::from_limbs([q0, q1, q2, q3])
}

#[inline]
fn icbrt_u128(n: u128) -> u128 {
    // Upper-bound seed table: `ceil((k + 1)^(1/3) * 16)` for `k in 0..64`, giving 5+ exact bits.
    const SEED6: [u8; 64] = [
        16, 21, 24, 26, 28, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41, 42, 42, 43, 44, 45, 45, 46,
        47, 47, 48, 48, 49, 50, 50, 51, 51, 52, 52, 53, 53, 54, 54, 55, 55, 56, 56, 57, 57, 58, 58,
        58, 59, 59, 60, 60, 60, 61, 61, 62, 62, 62, 63, 63, 63, 64, 64, 64, 64,
    ];
    if n <= 1 {
        return n;
    }
    let bits = 128 - n.leading_zeros();
    let mut x = if bits <= 12 {
        1u128 << (bits.saturating_add(2) / 3)
    } else {
        // Group bits in triples so `top` is in `8..64` (`bits - 3*s` in `4..=6`).
        let s = (bits - 4) / 3;
        let top = usize::try_from(n >> (s * 3)).unwrap_or(63).min(63);
        let seed = u128::from(SEED6.get(top).copied().unwrap_or(64));
        if s >= 4 {
            seed << (s - 4)
        } else {
            (seed >> (4 - s)) + 1
        }
    };
    loop {
        let next = (2 * x + n / (x * x)) / 3;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Checked ceiling division `ceil(a / b)` over [`U512`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_ceil_u512(a: U512, b: U512) -> Result<U512, ProtocolError> {
    if b.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if let (Some(a256), Some(b256)) = (u512_as_u256(a), u512_as_u256(b)) {
        if let (Some(a128), Some(b128)) = (u256_low_u128(a256), u256_low_u128(b256)) {
            let q = a128 / b128;
            let r = a128 % b128;
            return Ok(U512::from(if r == 0 { q } else { q + 1 }));
        }
        if let Some(d64) = u512_low_u64(b) {
            let (ql, r) = div_rem_u256_by_u64(*a256.as_limbs(), d64);
            let q = U512::from_limbs([ql[0], ql[1], ql[2], ql[3], 0, 0, 0, 0]);
            return if r == 0 {
                Ok(q)
            } else {
                q.checked_add(U512::from(1u64))
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))
            };
        }
        let (q, r) = a256.div_rem(b256);
        let out = if r.is_zero() {
            u256_to_u512(q)
        } else {
            u256_to_u512(q)
                .checked_add(U512::from(1u64))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        };
        return Ok(out);
    }
    if let Some(d64) = u512_low_u64(b) {
        let (ql, r) = div_rem_u512_by_u64(*a.as_limbs(), d64);
        let q = U512::from_limbs(ql);
        return if r == 0 {
            Ok(q)
        } else {
            q.checked_add(U512::from(1u64))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))
        };
    }
    let (q, r) = a.div_rem(b);
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U512::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    }
}

/// Checked `a * b / d` over [`U512`] with directed [`Rounding`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or 512-bit overflow.
#[inline]
pub fn mul_div_u512(a: U512, b: U512, d: U512, rounding: Rounding) -> Result<U512, ProtocolError> {
    if d.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
    }
    if let (Some(a256), Some(b256), Some(d256)) =
        (u512_as_u256(a), u512_as_u256(b), u512_as_u256(d))
    {
        if let (Some(a128), Some(b128), Some(d128)) = (
            u256_low_u128(a256),
            u256_low_u128(b256),
            u256_low_u128(d256),
        ) && let Some(prod128) = a128.checked_mul(b128)
        {
            let q = prod128 / d128;
            let out = match rounding {
                Rounding::Down => q,
                Rounding::Up => {
                    if prod128 % d128 == 0 {
                        q
                    } else {
                        q + 1
                    }
                }
            };
            return Ok(U512::from(out));
        }
        if let Ok(q_limbs) = checked_mul_div_u256(
            *a256.as_limbs(),
            *b256.as_limbs(),
            *d256.as_limbs(),
            rounding,
        ) {
            return Ok(U512::from_limbs([
                q_limbs[0], q_limbs[1], q_limbs[2], q_limbs[3], 0, 0, 0, 0,
            ]));
        }
        // Quotient >= 2^256 (or 2^256 - 1 + 1 on Rounding::Up): use 4x4 widening mul -> U512.
        let prod: U512 = a256.widening_mul(b256);
        return match rounding {
            Rounding::Down => u512_low_u64(d).map_or_else(
                || {
                    prod.checked_div(d)
                        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
                },
                |d64| {
                    Ok(U512::from_limbs(
                        div_rem_u512_by_u64(*prod.as_limbs(), d64).0,
                    ))
                },
            ),
            Rounding::Up => div_ceil_u512(prod, d),
        };
    }
    let prod = a
        .checked_mul(b)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    match rounding {
        Rounding::Down => u512_low_u64(d).map_or_else(
            || {
                prod.checked_div(d)
                    .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
            },
            |d64| {
                Ok(U512::from_limbs(
                    div_rem_u512_by_u64(*prod.as_limbs(), d64).0,
                ))
            },
        ),
        Rounding::Up => div_ceil_u512(prod, d),
    }
}

/// Exact integer `floor(sqrt(n))` over [`U512`].
///
/// Delegates 256-bit inputs to [`isqrt_u256`], and for 257..=512-bit inputs seeds a 128-bit exact
/// upper bound via `isqrt_u256(n >> (2 * shift))` followed by a single 6-by-2 normalized `u128`
/// division Newton step and one `U256::widening_mul` exact verification.
#[must_use]
pub fn isqrt_u512(n: U512) -> U512 {
    if let Some(low256) = u512_as_u256(n) {
        return u256_to_u512(isqrt_u256(low256));
    }
    let bits = n.bit_len();
    let shift = (bits - 255) / 2;
    let top_u512 = n >> (shift * 2);
    let tl = top_u512.as_limbs();
    let top256 = U256::from_limbs([tl[0], tl[1], tl[2], tl[3]]);
    let r256 = isqrt_u256(top256);
    let rl = r256.as_limbs();
    let r = u128_from_u64_pair(rl[0], rl[1]);
    // `r` is in `[2^127, 2^128 - 1]`, so `(r + 1) << shift` is a strict upper bound accurate to 128 bits.
    let x0 = (u256_to_u512(r256) + U512::ONE) << shift;
    let q = if r == u128::MAX {
        n >> (shift + 128)
    } else {
        let shifted = n >> shift;
        let sl = shifted.as_limbs();
        u256_to_u512(div_u384_by_norm_u128(
            [sl[0], sl[1], sl[2], sl[3], sl[4], sl[5]],
            r + 1,
        ))
    };
    let x1_512: U512 = (x0 + q) >> 1usize;
    let xl = x1_512.as_limbs();
    let x1 = U256::from_limbs([xl[0], xl[1], xl[2], xl[3]]);
    let sq: U512 = x1.widening_mul(x1);
    if sq > n {
        u256_to_u512(x1 - U256::ONE)
    } else {
        u256_to_u512(x1)
    }
}

/// Exact integer `ceil(sqrt(n))` over [`U512`].
#[must_use]
pub fn isqrt_u512_ceil(n: U512) -> U512 {
    let root = isqrt_u512(n);
    let rl = root.as_limbs();
    let r256 = U256::from_limbs([rl[0], rl[1], rl[2], rl[3]]);
    let sq: U512 = r256.widening_mul(r256);
    if sq < n {
        root.saturating_add(U512::from(1u64))
    } else {
        root
    }
}

/// Exact integer `floor(cbrt(n))` over [`U512`].
///
/// Seeds an exact 41-bit upper bound from the top 124..=126 bits via `u128` cube root, performs the
/// first quadratic Newton step purely in `U256`, and finishes with `U256::widening_mul` and a fast
/// 3-limb division by `3`.
#[must_use]
pub fn icbrt_u512(n: U512) -> U512 {
    if n <= U512::from(1u64) {
        return n;
    }
    let bits = n.bit_len();
    if bits <= 126 {
        let nl = n.as_limbs();
        return U512::from(icbrt_u128(u128_from_u64_pair(nl[0], nl[1])));
    }
    let shift = (bits - 124) / 3;
    let top_u512 = n >> (shift * 3);
    let tl = top_u512.as_limbs();
    let r0 = icbrt_u128(u128_from_u64_pair(tl[0], tl[1]));
    let r0_up = r0 + 1;
    // Strict upper bound accurate to 41 bits (`<= 2^171`, always fits in `U256`).
    let x0 = U256::from(r0_up) << shift;
    // First Newton step in `U256`: `floor(n / ((r0 + 1) << shift)^2) = floor((n >> 2*shift) / (r0 + 1)^2)`.
    let a0_512 = n >> (shift * 2);
    let al = a0_512.as_limbs();
    let a0 = U256::from_limbs([al[0], al[1], al[2], al[3]]);
    let d0 = U256::from(r0_up * r0_up);
    let q0 = a0.checked_div(d0).unwrap_or(U256::ZERO);
    let x1 = div_u192_by_3((x0 << 1) + q0);
    // Second Newton step (82 -> 164 bits): 1 `U512` division.
    let x1_sq: U512 = x1.widening_mul(x1);
    let q1_512 = n.checked_div(x1_sq).unwrap_or(U512::ZERO);
    let q1l = q1_512.as_limbs();
    let q1 = U256::from_limbs([q1l[0], q1l[1], q1l[2], q1l[3]]);
    let x2 = div_u192_by_3((x1 << 1) + q1);
    // `x2 >= floor(cbrt(n))` always holds; for `bits <= 490`, `x2 <= floor(cbrt(n)) + 1` already.
    if checked_cube_u256_to_u512(x2).is_some_and(|c| c <= n) {
        return u256_to_u512(x2);
    }
    let x2_minus_1 = x2 - U256::ONE;
    if checked_cube_u256_to_u512(x2_minus_1).is_some_and(|c| c <= n) {
        return u256_to_u512(x2_minus_1);
    }
    // Only reached near 512-bit top when `x2 - cbrt(n) >= 2`: one final Newton step gives exact/exact+1.
    let mut x = x2;
    loop {
        let sq: U512 = x.widening_mul(x);
        if sq.is_zero() {
            return U512::from(1u64);
        }
        let q512 = n.checked_div(sq).unwrap_or(U512::ZERO);
        let ql = q512.as_limbs();
        let q = U256::from_limbs([ql[0], ql[1], ql[2], ql[3]]);
        let next = div_u192_by_3((x << 1) + q);
        if next >= x {
            return u256_to_u512(x);
        }
        x = next;
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{I256, U256, U512};
    use hpm_kernel::{KernelMathError, Rounding};
    use proptest::prelude::{ProptestConfig, prop_assert_eq, proptest};

    use super::{
        E24_TO_WAD_DIV, FOUR_WAD, HALF_LN2_E24_I128, HALF_WAD, INV_SQRT2_E24_U128, LN2_E24_U128,
        MAX_EXP_WAD_I128, POW_GUARD_DENOM, QUARTER_WAD, SCALE_E24_U128, SQRT2_E24_U128,
        TEN_POW_54_U512, THREE_WAD, TWO_WAD, WAD, WAD_U128, WAD_U512, div_ceil_u256, div_ceil_u512,
        exp_e24_to_wad, exp_wad, i128_to_i256, icbrt_u512, isqrt_u256, isqrt_u512, isqrt_u512_ceil,
        ln_wad, ln_wad_to_e24, mul_div, mul_div_down, mul_div_e24_u128, mul_div_u512,
        mul_i256_by_u256_div_wad, mul_shr_u256, mul_shr_u512, mul_wad_down, mul_wad_up,
        pow_guard_margin, pow_wad_down, pow_wad_down_general, pow_wad_up, pow_wad_up_general,
        signed_from_u256, u256_to_u512, u512_to_u256,
    };
    use crate::error::ProtocolError;

    fn assert_exact_isqrt_u256(n: U256) {
        let r = isqrt_u256(n);
        let r512 = U512::from(r);
        let n512 = U512::from(n);
        assert!(r512 * r512 <= n512, "isqrt_u256({n}) = {r} too high");
        let rp1 = r512 + U512::ONE;
        assert!(rp1 * rp1 > n512, "isqrt_u256({n}) = {r} too low");
    }

    fn assert_exact_isqrt_u512(n: U512) {
        let r = isqrt_u512(n);
        let rc = isqrt_u512_ceil(n);
        let sq = r.checked_mul(r).unwrap();
        assert!(sq <= n, "isqrt_u512({n}) = {r} too high");
        if let Some(rp1) = r.checked_add(U512::ONE)
            && let Some(sq1) = rp1.checked_mul(rp1)
        {
            assert!(sq1 > n, "isqrt_u512({n}) = {r} too low");
        }
        assert_eq!(rc, if sq == n { r } else { r + U512::ONE });
    }

    fn assert_exact_icbrt_u512(n: U512) {
        let r = icbrt_u512(n);
        let cube = r.checked_mul(r).unwrap().checked_mul(r).unwrap();
        assert!(cube <= n, "icbrt_u512({n}) = {r} too high");
        let rp1 = r + U512::ONE;
        if let Some(sq1) = rp1.checked_mul(rp1)
            && let Some(c1) = sq1.checked_mul(rp1)
        {
            assert!(c1 > n, "icbrt_u512({n}) = {r} too low");
        }
    }

    #[test]
    fn isqrt_and_icbrt_exact_small_and_power_of_two_boundaries() {
        for v in 0u64..10_000 {
            assert_exact_isqrt_u256(U256::from(v));
            assert_exact_isqrt_u512(U512::from(v));
            assert_exact_icbrt_u512(U512::from(v));
        }
        for b in 1usize..256 {
            let p = U256::ONE << b;
            assert_exact_isqrt_u256(p - U256::ONE);
            assert_exact_isqrt_u256(p);
            assert_exact_isqrt_u256(p + U256::ONE);
        }
        assert_exact_isqrt_u256(U256::MAX - U256::ONE);
        assert_exact_isqrt_u256(U256::MAX);

        for b in 1usize..512 {
            let p = U512::ONE << b;
            assert_exact_isqrt_u512(p - U512::ONE);
            assert_exact_isqrt_u512(p);
            assert_exact_isqrt_u512(p + U512::ONE);
            assert_exact_icbrt_u512(p - U512::ONE);
            assert_exact_icbrt_u512(p);
            assert_exact_icbrt_u512(p + U512::ONE);
        }
        assert_exact_isqrt_u512(U512::MAX - U512::ONE);
        assert_exact_isqrt_u512(U512::MAX);
        assert_exact_icbrt_u512(U512::MAX - U512::ONE);
        assert_exact_icbrt_u512(U512::MAX);
    }

    #[test]
    fn isqrt_and_icbrt_exact_square_cube_and_all_bit_widths() {
        let mut rng: u64 = 0x1234_5678_9abc_def0;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for i in 0usize..2_048 {
            let l0 = next_u64();
            let l1 = next_u64();
            let l2 = next_u64();
            let l3 = next_u64();
            let x256 = U256::from_limbs([l0, l1, l2, l3]) >> (i % 256);
            assert_exact_isqrt_u256(x256);

            let r128 = U256::from(u128::from(l0) | (u128::from(l1) << 64));
            let sq256 = r128.wrapping_mul(r128);
            if sq256 > U256::ZERO {
                assert_exact_isqrt_u256(sq256 - U256::ONE);
            }
            assert_exact_isqrt_u256(sq256);
            if sq256 < U256::MAX {
                assert_exact_isqrt_u256(sq256 + U256::ONE);
            }

            let x512 = U512::from_limbs([
                l0,
                l1,
                l2,
                l3,
                next_u64(),
                next_u64(),
                next_u64(),
                next_u64(),
            ]) >> (i % 512);
            assert_exact_isqrt_u512(x512);
            assert_exact_icbrt_u512(x512);

            let sq512: U512 = x256.widening_mul(x256);
            if sq512 > U512::ZERO {
                assert_exact_isqrt_u512(sq512 - U512::ONE);
            }
            assert_exact_isqrt_u512(sq512);
            if sq512 < U512::MAX {
                assert_exact_isqrt_u512(sq512 + U512::ONE);
            }

            let m170 = U256::from_limbs([l0, l1, l2 & ((1u64 << 42) - 1), 0]);
            let sq_m: U512 = m170.widening_mul(m170);
            if let Some(c512) = sq_m.checked_mul(U512::from(m170)) {
                if c512 > U512::ZERO {
                    assert_exact_icbrt_u512(c512 - U512::ONE);
                }
                assert_exact_icbrt_u512(c512);
                if c512 < U512::MAX {
                    assert_exact_icbrt_u512(c512 + U512::ONE);
                }
            }
        }
    }

    #[test]
    fn mul_div_u512_and_div_ceil_u512_fast_and_high_quotient_paths() {
        // High-quotient >= 2^256 fallback (both u64 divisor and wide U256 divisor).
        let max256 = U512::from(U256::MAX);
        let sq = max256 * max256;
        for d in [
            U512::from(1u64),
            U512::from(2u64),
            U512::from(3u64),
            U512::from(u64::MAX),
            U512::from(u128::MAX),
            max256 - U512::ONE,
        ] {
            let (rq, rr) = sq.div_rem(d);
            let up = if rr.is_zero() { rq } else { rq + U512::ONE };
            assert_eq!(mul_div_u512(max256, max256, d, Rounding::Down).unwrap(), rq);
            assert_eq!(mul_div_u512(max256, max256, d, Rounding::Up).unwrap(), up);
            assert_eq!(div_ceil_u512(sq, d).unwrap(), up);
        }
        // Rounding::Up crossing exact 2^256 boundary (`(2^256 - 1) + 1 = 2^256`).
        let q_256 = U512::ONE << 256usize;
        let a_edge = U512::from(U256::MAX);
        assert_eq!(
            mul_div_u512(a_edge, U512::from(2u64), U512::from(2u64), Rounding::Up).unwrap(),
            a_edge
        );
        assert_eq!(
            div_ceil_u512(a_edge * U512::from(2u64) + U512::ONE, U512::from(2u64)).unwrap(),
            q_256
        );
        // Full U512 (> 256-bit) inputs with both u64 and wide divisors.
        let wide_a = (U512::ONE << 300usize) + U512::from(123_456_789u64);
        let wide_b = U512::from(987_654_321u64);
        for d in [
            U512::from(7u64),
            (U512::ONE << 200usize) + U512::from(13u64),
        ] {
            let prod = wide_a * wide_b;
            let (rq, rr) = prod.div_rem(d);
            let up = if rr.is_zero() { rq } else { rq + U512::ONE };
            assert_eq!(mul_div_u512(wide_a, wide_b, d, Rounding::Down).unwrap(), rq);
            assert_eq!(mul_div_u512(wide_a, wide_b, d, Rounding::Up).unwrap(), up);
            assert_eq!(div_ceil_u512(prod, d).unwrap(), up);
        }
        // Zero divisor & 512-bit product overflow error preservation.
        assert!(mul_div_u512(U512::ONE, U512::ONE, U512::ZERO, Rounding::Down).is_err());
        assert!(div_ceil_u512(U512::ONE, U512::ZERO).is_err());
        assert!(mul_div_u512(U512::MAX, U512::from(2u64), U512::ONE, Rounding::Down).is_err());
    }

    #[test]
    fn mul_shr_and_div_ceil_edge_cases() {
        assert_eq!(
            mul_shr_u256(U256::MAX, U256::from(2u64), 1, Rounding::Down).unwrap(),
            U256::MAX
        );
        assert!(
            mul_shr_u256(U256::MAX, U256::from(3u64), 1, Rounding::Up).is_err(),
            "overflow on U256::MAX * 3 / 2"
        );
        assert_eq!(
            mul_shr_u256(U256::from(1u64), U256::from(1u64), 512, Rounding::Down).unwrap(),
            U256::ZERO
        );
        assert_eq!(
            mul_shr_u256(U256::from(1u64), U256::from(1u64), 512, Rounding::Up).unwrap(),
            U256::ONE
        );
        // 1024-bit widening fallback in mul_shr_u512 avoids spurious intermediate U512 overflow.
        assert_eq!(
            mul_shr_u512(U512::MAX, U512::from(2u64), 1, Rounding::Down).unwrap(),
            U512::MAX
        );
        assert_eq!(
            mul_shr_u512(U512::from(3u64), U512::from(5u64), 2, Rounding::Up).unwrap(),
            U512::from(4u64)
        );
        assert!(div_ceil_u256(U256::ONE, U256::ZERO).is_err(), "div by zero");
        assert!(div_ceil_u512(U512::ONE, U512::ZERO).is_err(), "div by zero");
    }

    #[test]
    fn pow_wad_fast_paths_are_strictly_conservative_and_tight() {
        let bases = [
            U256::from(1u64),
            WAD / U256::from(10u64),
            WAD / U256::from(2u64),
            U256::from(900_000_000_000_000_000u64),
            WAD,
            U256::from(1_500_000_000_000_000_000u64),
            U256::from(10u64) * WAD,
        ];
        let exps = [QUARTER_WAD, HALF_WAD, WAD, TWO_WAD, THREE_WAD, FOUR_WAD];
        for base in bases {
            for exp in exps {
                let lo = pow_wad_down(base, exp).unwrap();
                let hi = pow_wad_up(base, exp).unwrap();
                assert!(
                    lo <= hi,
                    "pow_wad_down({base}, {exp}) = {lo} > pow_wad_up = {hi}"
                );
            }
        }
        // Check square root identity: pow_wad_down/up bracket true sqrt(b) with the guard margin.
        let b = U256::from(750_000_000_000_000_000u64);
        let s_lo = pow_wad_down(b, HALF_WAD).unwrap();
        let s_hi = pow_wad_up(b, HALF_WAD).unwrap();
        assert!(
            mul_wad_down(s_lo, s_lo).unwrap() <= b,
            "s_lo^2 must be <= b"
        );
        assert!(mul_wad_up(s_hi, s_hi).unwrap() >= b, "s_hi^2 must be >= b");
        // Huge x_wad > 2^220 exercises pre-shift in ln_wad.
        let huge = U256::ONE << 230usize;
        let ln_huge = ln_wad(huge).unwrap();
        assert!(ln_huge.is_positive(), "ln(2^230 / 1e18) must be positive");
        // exp(ln(x)) roundtrip accuracy across range.
        for x in [
            WAD / U256::from(1000u64),
            WAD / U256::from(2u64),
            U256::from(100u64) * WAD,
        ] {
            let round = exp_wad(ln_wad(x).unwrap(), Rounding::Down).unwrap();
            assert!(
                round.abs_diff(x) <= x / U256::from(1_000_000_000_000u64) + U256::from(10u64),
                "exp(ln({x})) drifted too far: {round}"
            );
        }
    }

    #[test]
    fn pow_wad_special_exponents_match_general_pow_and_balancer_error_allowance() {
        // Balancer FixedPoint.powUp only skips MAX_POW_RELATIVE_ERROR for y in {1, 2, 4}.
        // Exponents 3, 1/2, and 1/4 must include the guard margin matching general pow_wad_up/down.
        let bases = [
            U256::from(1u64),
            U256::from(1_000u64),
            WAD / U256::from(100u64),
            WAD / U256::from(2u64),
            U256::from(750_000_000_000_000_000u64),
            U256::from(999_000_000_000_000_000u64),
            WAD - U256::from(5u64),
            WAD - U256::from(3u64),
            WAD - U256::from(1u64),
            U256::from(1_500_000_000_000_000_000u64),
            U256::from(10u64) * WAD,
        ];
        for exp in [THREE_WAD, HALF_WAD, QUARTER_WAD] {
            for base in bases {
                let fast_up = pow_wad_up(base, exp).unwrap();
                let gen_up = pow_wad_up_general(base, exp).unwrap();
                let tol = div_ceil_u256(gen_up, POW_GUARD_DENOM)
                    .unwrap()
                    .max(U256::from(4u64));
                assert!(
                    fast_up.abs_diff(gen_up) <= tol,
                    "pow_wad_up({base}, {exp}) fast={fast_up} drifted from general={gen_up}"
                );
                // Strictly conservative: fast_up must match general within a few wei (exact raw
                // differs from e24 ln/exp raw by <= 2 wei while carrying identical guard margin).
                assert!(
                    fast_up.abs_diff(gen_up) <= U256::from(4u64),
                    "pow_wad_up({base}, {exp}) fast={fast_up} vs general={gen_up} exceeded 4 wei"
                );

                let fast_down = pow_wad_down(base, exp).unwrap();
                let gen_down = pow_wad_down_general(base, exp).unwrap();
                assert!(
                    fast_down.abs_diff(gen_down) <= U256::from(4u64),
                    "pow_wad_down({base}, {exp}) fast={fast_down} vs general={gen_down} exceeded 4 wei"
                );
                assert!(
                    fast_down <= fast_up,
                    "pow_wad_down({base}, {exp}) = {fast_down} > pow_wad_up = {fast_up}"
                );
            }
        }
        // Near-WAD edge case for 75/25 weighted pools (exp = 3): (1 - 1e-18)^3 + guard >= WAD.
        let near_wad = WAD - U256::ONE;
        assert!(
            pow_wad_up(near_wad, THREE_WAD).unwrap() >= WAD,
            "pow_wad_up(WAD - 1, 3*WAD) must include error allowance so complement is 0"
        );
        assert!(
            pow_wad_up(WAD - U256::from(3u64), HALF_WAD).unwrap() >= WAD,
            "pow_wad_up(WAD - 3, 0.5*WAD) must include error allowance so complement is 0"
        );
        assert!(
            pow_wad_up(WAD - U256::from(5u64), QUARTER_WAD).unwrap() >= WAD,
            "pow_wad_up(WAD - 5, 0.25*WAD) must include error allowance so complement is 0"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn mul_shr_u256_matches_mul_div_for_all_power_of_two_shifts(
            a in 0u128..u128::MAX,
            b in 0u128..u128::MAX,
            shift in 0u32..255u32,
        ) {
            let a_u = U256::from(a);
            let b_u = U256::from(b);
            let denom = U256::ONE << usize::try_from(shift).unwrap();
            for rounding in [Rounding::Down, Rounding::Up] {
                prop_assert_eq!(
                    mul_shr_u256(a_u, b_u, shift, rounding).ok(),
                    mul_div(a_u, b_u, denom, rounding).ok()
                );
            }
        }

        #[test]
        fn mul_shr_u512_matches_mul_div_u512(
            a in 0u128..u128::MAX,
            b in 0u128..u128::MAX,
            shift in 0u32..256u32,
        ) {
            let a_512 = U512::from(a);
            let b_512 = U512::from(b);
            let denom = U512::ONE << usize::try_from(shift).unwrap();
            for rounding in [Rounding::Down, Rounding::Up] {
                prop_assert_eq!(
                    mul_shr_u512(a_512, b_512, shift, rounding).unwrap(),
                    mul_div_u512(a_512, b_512, denom, rounding).unwrap()
                );
            }
        }

        #[test]
        fn div_ceil_matches_quotient_plus_remainder(a in 0u128..u128::MAX, b in 1u128..u128::MAX) {
            let expected = a / b + u128::from(!a.is_multiple_of(b));
            prop_assert_eq!(div_ceil_u256(U256::from(a), U256::from(b)).unwrap(), U256::from(expected));
            prop_assert_eq!(div_ceil_u512(U512::from(a), U512::from(b)).unwrap(), U512::from(expected));
        }

        #[test]
        fn proptest_ln_wad_zero_wei_parity_u128_and_u256(
            l0 in 0u64..u64::MAX,
            l1 in 0u64..u64::MAX,
            l2 in 0u64..u64::MAX,
            l3 in 0u64..u64::MAX,
            mode in 0u8..4u8,
        ) {
            let x = match mode {
                0 => U256::from(l0.max(1)),
                1 => U256::from_limbs([l0, l1 & 0x03ff_ffff_ffff, 0, 0]).max(U256::ONE),
                2 => U256::from_limbs([l0, l1, 0, 0]).max(U256::ONE),
                _ => U256::from_limbs([l0, l1, l2, l3]).max(U256::ONE),
            };
            prop_assert_eq!(
                res_key(ln_wad_to_e24(x).map(i128_to_i256)),
                res_key(ref_ln_wad_to_e24(x)),
                "ln_wad_to_e24 0-wei mismatch for x={}",
                x
            );
            prop_assert_eq!(
                res_key(ln_wad(x)),
                res_key(ref_ln_wad(x)),
                "ln_wad 0-wei mismatch for x={}",
                x
            );
        }

        #[test]
        fn proptest_exp_wad_zero_wei_parity(
            raw in -135_000_000_000_000_000_000i128..=135_000_000_000_000_000_000i128,
        ) {
            let x = i128_to_i256(raw);
            for rounding in [Rounding::Down, Rounding::Up] {
                prop_assert_eq!(
                    res_key(exp_wad(x, rounding)),
                    res_key(ref_exp_wad(x, rounding)),
                    "exp_wad 0-wei mismatch for x={}, rounding={:?}",
                    raw,
                    rounding
                );
            }
        }

        #[test]
        fn proptest_pow_wad_zero_wei_parity(
            base_raw in 0u128..=(500u128 * WAD_U128),
            exp_raw in 0u128..=(50u128 * WAD_U128),
        ) {
            let base = U256::from(base_raw);
            let exp = U256::from(exp_raw);
            prop_assert_eq!(
                res_key(pow_wad_up(base, exp)),
                res_key(ref_pow_wad_up(base, exp)),
                "pow_wad_up 0-wei mismatch for base={}, exp={}",
                base,
                exp
            );
            prop_assert_eq!(
                res_key(pow_wad_down(base, exp)),
                res_key(ref_pow_wad_down(base, exp)),
                "pow_wad_down 0-wei mismatch for base={}, exp={}",
                base,
                exp
            );
        }
    }

    fn res_key<T>(r: Result<T, ProtocolError>) -> Result<T, String> {
        r.map_err(|e| e.to_string())
    }

    // === Exact pre-optimization U256/I256 reference implementations for 0-wei parity proofs ===

    fn ref_scale_e24() -> U256 {
        U256::from(SCALE_E24_U128)
    }

    fn ref_reduce_ln_mantissa_e24(x_wad: U256) -> Result<(U256, i32), ProtocolError> {
        let sqrt2 = U256::from(SQRT2_E24_U128);
        let inv_sqrt2 = U256::from(INV_SQRT2_E24_U128);
        let mut k: i32 = 0;
        let mut val = x_wad;
        let val_bits = val.bit_len();
        if val_bits > 220 {
            let pre_shift = val_bits - 220;
            val >>= pre_shift;
            k = i32::try_from(pre_shift)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        }
        let mut m = val
            .checked_mul(U256::from(E24_TO_WAD_DIV))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if m > sqrt2 {
            let bits = m.bit_len();
            if bits > 81 {
                let shift = bits - 81;
                let half = U256::ONE << (shift - 1);
                m = m
                    .checked_add(half)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> shift;
                let delta_k = i32::try_from(shift)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                k = k
                    .checked_add(delta_k)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            }
            if m > sqrt2 {
                m = m
                    .checked_add(U256::ONE)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> 1;
                k = k
                    .checked_add(1)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            }
        } else if m < inv_sqrt2 {
            let bits = m.bit_len();
            if bits < 80 {
                let shift = 80 - bits;
                m <<= shift;
                let delta_k = i32::try_from(shift)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Underflow))?;
                k = k
                    .checked_sub(delta_k)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            }
            if m < inv_sqrt2 {
                m <<= 1;
                k = k
                    .checked_sub(1)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            }
        }
        Ok((m, k))
    }

    fn ref_ln_wad_to_e24(x_wad: U256) -> Result<I256, ProtocolError> {
        if x_wad.is_zero() {
            return Err(ProtocolError::Math(KernelMathError::InvalidInput));
        }
        let s24 = ref_scale_e24();
        let (m, k) = ref_reduce_ln_mantissa_e24(x_wad)?;
        let z_neg = m < s24;
        let num = if z_neg {
            s24.checked_sub(m)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        } else {
            m.checked_sub(s24)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        };
        let den = m
            .checked_add(s24)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let z = mul_div_down(num, s24, den)?;
        let z2 = mul_div_down(z, z, s24)?;
        let mut term = z;
        let mut sum = z;
        let mut denom_odd: u64 = 3;
        while denom_odd <= 23 {
            term = mul_div_down(term, z2, s24)?;
            if term.is_zero() {
                break;
            }
            let contrib = term
                .checked_div(U256::from(denom_odd))
                .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
            sum = sum
                .checked_add(contrib)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            denom_odd += 2;
        }
        let ln_m_mag = sum
            .checked_mul(U256::from(2u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let ln_m = signed_from_u256(
            ln_m_mag,
            if z_neg {
                hpm_domain::Sign::Negative
            } else {
                hpm_domain::Sign::Positive
            },
        )?;
        let k_signed =
            I256::try_from(k).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let ln2 = I256::try_from(LN2_E24_U128)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let k_ln2 = k_signed
            .checked_mul(ln2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        ln_m.checked_add(k_ln2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    }

    fn ref_ln_wad(x_wad: U256) -> Result<I256, ProtocolError> {
        let e24 = ref_ln_wad_to_e24(x_wad)?;
        let div = I256::try_from(E24_TO_WAD_DIV)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        e24.checked_div(div)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
    }

    fn ref_scale_e24_by_pow2_to_wad(
        exp_r_e24: U256,
        k: i32,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        let div_u = U256::from(E24_TO_WAD_DIV);
        if k >= 0 {
            let shift =
                usize::try_from(k).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            if shift >= 256 {
                return Err(ProtocolError::Math(KernelMathError::Overflow));
            }
            let pow2 = U256::ONE.wrapping_shl(shift);
            mul_div(exp_r_e24, pow2, div_u, rounding)
        } else {
            let neg_k = k
                .checked_neg()
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let shift = usize::try_from(neg_k)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            if shift >= 192 {
                return Ok(match rounding {
                    Rounding::Down => U256::ZERO,
                    Rounding::Up => U256::ONE,
                });
            }
            let pow2 = U256::ONE.wrapping_shl(shift);
            let total_den = div_u
                .checked_mul(pow2)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            mul_div(exp_r_e24, U256::ONE, total_den, rounding)
        }
    }

    fn ref_exp_e24_to_wad(x_e24: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
        let max_e24 = I256::try_from(MAX_EXP_WAD_I128)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            .checked_mul(
                I256::try_from(E24_TO_WAD_DIV)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
            )
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if x_e24 > max_e24 {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        }
        let neg_max = max_e24
            .checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if x_e24 < neg_max {
            return Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::ONE,
            });
        }
        let ln2 = I256::try_from(LN2_E24_U128)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let half_ln2 = ln2
            .checked_div(
                I256::try_from(2i32).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
            )
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        let adjusted = if x_e24.is_negative() {
            x_e24
                .checked_sub(half_ln2)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        } else {
            x_e24
                .checked_add(half_ln2)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        };
        let k_i256 = adjusted
            .checked_div(ln2)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        let k =
            i32::try_from(k_i256).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let k_ln2 = k_i256
            .checked_mul(ln2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let r = x_e24
            .checked_sub(k_ln2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let s24_i = I256::try_from(SCALE_E24_U128)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let mut term = s24_i;
        let mut sum = s24_i;
        if !r.is_zero() {
            for n in 1u64..=24u64 {
                let denom = s24_i
                    .checked_mul(
                        I256::try_from(n)
                            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    )
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                term = term
                    .checked_mul(r)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    .checked_div(denom)
                    .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
                if term.is_zero() {
                    break;
                }
                sum = sum
                    .checked_add(term)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            }
        }
        if sum.is_negative() {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }
        ref_scale_e24_by_pow2_to_wad(sum.into_raw(), k, rounding)
    }

    fn ref_exp_wad(x_wad: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
        let scale = I256::try_from(E24_TO_WAD_DIV)
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let x_e24 = x_wad
            .checked_mul(scale)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        ref_exp_e24_to_wad(x_e24, rounding)
    }

    fn ref_pow_wad_up(base: U256, exp: U256) -> Result<U256, ProtocolError> {
        if exp.is_zero() || base == WAD {
            return Ok(WAD);
        }
        if base.is_zero() {
            return Ok(U256::ZERO);
        }
        if exp == WAD {
            return Ok(base);
        }
        if exp == TWO_WAD {
            return mul_wad_up(base, base);
        }
        if exp == FOUR_WAD {
            let sq = mul_wad_up(base, base)?;
            return mul_wad_up(sq, sq);
        }
        let raw = if exp == THREE_WAD {
            let sq = mul_wad_up(base, base)?;
            mul_wad_up(sq, base)?
        } else if exp == HALF_WAD {
            let scaled = u256_to_u512(base)
                .checked_mul(WAD_U512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            u512_to_u256(isqrt_u512_ceil(scaled))?
        } else if exp == QUARTER_WAD {
            let scaled = u256_to_u512(base)
                .checked_mul(TEN_POW_54_U512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            u512_to_u256(isqrt_u512_ceil(isqrt_u512_ceil(scaled)))?
        } else {
            let ln_b_e24 = ref_ln_wad_to_e24(base)?;
            let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Up)?;
            ref_exp_e24_to_wad(prod_e24, Rounding::Up)?
        };
        let margin = div_ceil_u256(raw, POW_GUARD_DENOM)?.max(U256::from(2u64));
        raw.checked_add(margin)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    }

    fn ref_pow_wad_down(base: U256, exp: U256) -> Result<U256, ProtocolError> {
        if exp.is_zero() || base == WAD {
            return Ok(WAD);
        }
        if base.is_zero() {
            return Ok(U256::ZERO);
        }
        if exp == WAD {
            return Ok(base);
        }
        if exp == TWO_WAD {
            return mul_wad_down(base, base);
        }
        if exp == FOUR_WAD {
            let sq = mul_wad_down(base, base)?;
            return mul_wad_down(sq, sq);
        }
        let raw = if exp == THREE_WAD {
            let sq = mul_wad_down(base, base)?;
            mul_wad_down(sq, base)?
        } else if exp == HALF_WAD {
            let scaled = u256_to_u512(base)
                .checked_mul(WAD_U512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            u512_to_u256(isqrt_u512(scaled))?
        } else if exp == QUARTER_WAD {
            let scaled = u256_to_u512(base)
                .checked_mul(TEN_POW_54_U512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            u512_to_u256(isqrt_u512(isqrt_u512(scaled)))?
        } else {
            let ln_b_e24 = ref_ln_wad_to_e24(base)?;
            let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Down)?;
            ref_exp_e24_to_wad(prod_e24, Rounding::Down)?
        };
        let margin = div_ceil_u256(raw, POW_GUARD_DENOM)?.max(U256::from(2u64));
        Ok(raw.saturating_sub(margin))
    }

    #[test]
    fn ln_zero_wei_parity_boundaries_and_overflow_fallbacks() {
        let ln_cases = [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            U256::from(E24_TO_WAD_DIV - 1),
            U256::from(E24_TO_WAD_DIV),
            U256::from(E24_TO_WAD_DIV + 1),
            HALF_WAD - U256::ONE,
            HALF_WAD,
            HALF_WAD + U256::ONE,
            U256::from(707_106_781_186_547_524u64),
            U256::from(707_106_781_186_547_525u64),
            WAD - U256::ONE,
            WAD,
            WAD + U256::ONE,
            U256::from(1_414_213_562_373_095_048u64),
            U256::from(1_414_213_562_373_095_049u64),
            TWO_WAD - U256::ONE,
            TWO_WAD,
            TWO_WAD + U256::ONE,
            U256::from((1u128 << 106) - 1),
            U256::from(1u128 << 106),
            U256::from((1u128 << 106) + 1),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            (U256::ONE << 220usize) - U256::ONE,
            U256::ONE << 220usize,
            (U256::ONE << 220usize) + U256::ONE,
            U256::ONE << 230usize,
            U256::MAX - U256::ONE,
            U256::MAX,
        ];
        for x in ln_cases {
            assert_eq!(
                res_key(ln_wad_to_e24(x).map(i128_to_i256)),
                res_key(ref_ln_wad_to_e24(x)),
                "ln_wad_to_e24 boundary mismatch at x={x}"
            );
            assert_eq!(
                res_key(ln_wad(x)),
                res_key(ref_ln_wad(x)),
                "ln_wad boundary mismatch at x={x}"
            );
        }
    }

    #[test]
    fn exp_zero_wei_parity_boundaries_and_overflow_fallbacks() {
        let ln2_wad = i128_to_i256(693_147_180_559_945_309i128);
        let max_exp = i128_to_i256(MAX_EXP_WAD_I128);
        let min_div_e6 = I256::MIN / I256::try_from(E24_TO_WAD_DIV).unwrap();
        let exp_cases = [
            I256::ZERO,
            I256::ONE,
            -I256::ONE,
            i128_to_i256(1_000_000_000_000_000_000 - 1),
            i128_to_i256(1_000_000_000_000_000_000),
            i128_to_i256(1_000_000_000_000_000_000 + 1),
            -i128_to_i256(1_000_000_000_000_000_000),
            ln2_wad * I256::try_from(5i32).unwrap(),
            ln2_wad * I256::try_from(6i32).unwrap(),
            ln2_wad * I256::try_from(7i32).unwrap(),
            ln2_wad * I256::try_from(46i32).unwrap(),
            ln2_wad * I256::try_from(47i32).unwrap(),
            ln2_wad * I256::try_from(53i32).unwrap(),
            ln2_wad * I256::try_from(54i32).unwrap(),
            ln2_wad * I256::try_from(-121i32).unwrap(),
            ln2_wad * I256::try_from(-122i32).unwrap(),
            ln2_wad * I256::try_from(-187i32).unwrap(),
            max_exp,
            max_exp + I256::ONE,
            -max_exp,
            -max_exp - I256::ONE,
            i128_to_i256(i128::MAX),
            i128_to_i256(i128::MIN),
            min_div_e6,
            min_div_e6 - I256::ONE,
            I256::MAX,
            I256::MIN,
        ];
        for x in exp_cases {
            for rounding in [Rounding::Down, Rounding::Up] {
                assert_eq!(
                    res_key(exp_wad(x, rounding)),
                    res_key(ref_exp_wad(x, rounding)),
                    "exp_wad boundary mismatch at x={x}, rounding={rounding:?}"
                );
            }
        }
        // Exact worst-case |r| == HALF_LN2_E24 boundary in exp_e24_to_wad.
        for x_e24 in [
            i128_to_i256(HALF_LN2_E24_I128),
            i128_to_i256(-HALF_LN2_E24_I128),
            i128_to_i256(HALF_LN2_E24_I128 - 1),
            i128_to_i256(-HALF_LN2_E24_I128 + 1),
            I256::MAX,
            I256::MIN,
        ] {
            for rounding in [Rounding::Down, Rounding::Up] {
                assert_eq!(
                    res_key(exp_e24_to_wad(x_e24, rounding)),
                    res_key(ref_exp_e24_to_wad(x_e24, rounding)),
                    "exp_e24_to_wad mismatch at x_e24={x_e24}, rounding={rounding:?}"
                );
            }
        }
    }

    #[test]
    fn pow_wad_guard_and_mul_div_e24_zero_wei_parity_dense_and_boundaries() {
        let bases = [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            WAD / U256::from(1_000u64),
            WAD / U256::from(2u64),
            U256::from(700_000_000_000_000_000u64),
            WAD - U256::ONE,
            WAD,
            WAD + U256::ONE,
            U256::from(1_500_000_000_000_000_000u64),
            U256::from(100u64) * WAD,
            U256::from(1u128 << 106),
            U256::from(u128::MAX),
            U256::MAX,
        ];
        let exps = [
            U256::ZERO,
            U256::ONE,
            WAD / U256::from(49u64),                // 2/98
            QUARTER_WAD,                            // 20/80
            HALF_WAD,                               // 1/2
            U256::from(666_666_666_666_666_666u64), // 40/60
            WAD - U256::ONE,
            WAD,
            WAD + U256::ONE,
            U256::from(1_500_000_000_000_000_000u64), // 60/40
            TWO_WAD,
            THREE_WAD,
            FOUR_WAD,                // 80/20
            U256::from(49u64) * WAD, // 98/2
            U256::from(1_000u64) * WAD,
            U256::from(1_000_000_000u64) * WAD, // triggers hi>>18 != 0 fallback
            U256::from(u128::MAX),
            U256::MAX,
        ];
        for base in bases {
            for exp in exps {
                assert_eq!(
                    res_key(pow_wad_up(base, exp)),
                    res_key(ref_pow_wad_up(base, exp)),
                    "pow_wad_up boundary mismatch for base={base}, exp={exp}"
                );
                assert_eq!(
                    res_key(pow_wad_down(base, exp)),
                    res_key(ref_pow_wad_down(base, exp)),
                    "pow_wad_down boundary mismatch for base={base}, exp={exp}"
                );
            }
        }

        // Dense grid over typical DeFi (base, exp) domain: 24 x 24 = 576 pairs.
        for bi in 1u64..=24u64 {
            let base = U256::from(bi * 100_000_000_000_000_000u64 + 13_579u64);
            for ei in 1u64..=24u64 {
                let exp = U256::from(ei * 210_000_000_000_000_000u64 + 7_777u64);
                assert_eq!(
                    res_key(pow_wad_up(base, exp)),
                    res_key(ref_pow_wad_up(base, exp)),
                    "dense pow_wad_up mismatch at bi={bi}, ei={ei}"
                );
                assert_eq!(
                    res_key(pow_wad_down(base, exp)),
                    res_key(ref_pow_wad_down(base, exp)),
                    "dense pow_wad_down mismatch at bi={bi}, ei={ei}"
                );
            }
        }

        // Guard margin boundaries including u64/u128/U256 transitions.
        for raw in [
            U256::ZERO,
            U256::ONE,
            POW_GUARD_DENOM - U256::ONE,
            POW_GUARD_DENOM,
            POW_GUARD_DENOM + U256::ONE,
            U256::from(u64::MAX) - POW_GUARD_DENOM,
            U256::from(u64::MAX),
            U256::from(u64::MAX) + U256::ONE,
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            U256::MAX,
        ] {
            let expected = div_ceil_u256(raw, POW_GUARD_DENOM)
                .unwrap()
                .max(U256::from(2u64));
            assert_eq!(
                pow_guard_margin(raw).unwrap(),
                expected,
                "pow_guard_margin mismatch at raw={raw}"
            );
        }

        // Verify mul_div_e24_u128 carry=1 branch for >128-bit shifted products.
        let e24 = U256::from(SCALE_E24_U128);
        for k in 1u128..=16u128 {
            // Pick a, b so (a*b) >> 24 is right below k * 2^128, forcing lo_n + hi_n*R to carry.
            let a = (1u128 << 76) + k * 999_983;
            let b = ((k << 76) - 1) / (a >> 76).max(1);
            for (aa, bb) in [(a, b), (1u128 << 85, (1u128 << 85) - k)] {
                let got = U256::from(mul_div_e24_u128(aa, bb));
                let want = (U256::from(aa) * U256::from(bb)) / e24;
                assert_eq!(got, want, "mul_div_e24_u128 mismatch for ({aa}, {bb})");
            }
        }
    }
}

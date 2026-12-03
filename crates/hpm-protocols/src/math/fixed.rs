//! Checked pure-integer fixed-point arithmetic (`WAD = 1e18`, `RAY = 1e27`, `Q96 = 2^96`),
//! exact `hpm-kernel` 512-bit `mul_div`, and pure-integer `ln`/`exp`/`pow` (zero `f32`/`f64`).

use alloy_primitives::{I256, Signed, U256, U512};
use hpm_kernel::{KernelMathError, Rounding, checked_mul_div_u256};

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

/// Internal 24-decimal scale (`10^24`) for zero-float `ln`/`exp`/`pow` series evaluation.
const SCALE_E24_U128: u128 = 1_000_000_000_000_000_000_000_000;
const E24_TO_WAD_DIV: u64 = 1_000_000;

/// Exact `10^24` as `U256` (`0xd3c21bcecceda1000000`).
#[inline]
const fn scale_e24() -> U256 {
    U256::from_limbs([0x1bce_cced_a100_0000_u64, 0x0000_0000_0000_d3c2_u64, 0, 0])
}

/// `ln(2) * 10^24` = `693_147_180_559_945_309_417_232`.
const LN2_E24_U128: u128 = 693_147_180_559_945_309_417_232;
/// `sqrt(2) * 10^24` = `1_414_213_562_373_095_048_801_689`.
const SQRT2_E24_U128: u128 = 1_414_213_562_373_095_048_801_689;
/// `sqrt(0.5) * 10^24` = `707_106_781_186_547_524_400_844`.
const INV_SQRT2_E24_U128: u128 = 707_106_781_186_547_524_400_844;
/// Maximum `|x|` in WAD permitted by [`exp_wad`] (`130 * 1e18`).
const MAX_EXP_WAD_MAG: u128 = 130_000_000_000_000_000_000;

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

/// Exact integer `floor(sqrt(n))` via Newton-Raphson over `U256`.
#[must_use]
pub fn isqrt_u256(n: U256) -> U256 {
    if n <= U256::from(1u64) {
        return n;
    }
    let bits = n.bit_len();
    let shift = bits.saturating_add(1) / 2;
    let mut x = U256::from(1u64).wrapping_shl(shift);
    loop {
        let q = n.checked_div(x).unwrap_or(U256::ZERO);
        let next = x.saturating_add(q) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Computes `ln(x / 1e18)` scaled by `10^24` using pure-integer range reduction into
/// `[sqrt(0.5), sqrt(2)]` and the rapidly convergent odd hyperbolic series
/// `2 * sum_{k=0}^{10} z^(2k+1) / (2k+1)` where `z = (m - 1) / (m + 1)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x == 0` or arithmetic overflows.
pub(crate) fn ln_wad_to_e24(x_wad: U256) -> Result<I256, ProtocolError> {
    if x_wad.is_zero() {
        return Err(ProtocolError::Math(KernelMathError::InvalidInput));
    }

    let s24 = scale_e24();
    let sqrt2 = U256::from(SQRT2_E24_U128);
    let inv_sqrt2 = U256::from(INV_SQRT2_E24_U128);

    // Promote x_wad (1e18) -> x_e24 (1e24) with power-of-2 reduction first if x_wad is huge.
    let mut k: i32 = 0;
    let mut val = x_wad;
    // Ensure val * 1e6 won't overflow U256 (threshold ~ 2^230).
    let pre_shift_limit = U256::from(1u64).wrapping_shl(220);
    while val >= pre_shift_limit {
        val >>= 1;
        k = k
            .checked_add(1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }
    let mut m = val
        .checked_mul(U256::from(E24_TO_WAD_DIV))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // Range reduce m into [inv_sqrt2, sqrt2].
    while m > sqrt2 {
        // Divide by 2 with rounding to nearest to keep 24-digit precision.
        m = m
            .checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            >> 1;
        k = k
            .checked_add(1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }
    while m < inv_sqrt2 {
        m <<= 1;
        k = k
            .checked_sub(1)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    }

    // Compute |z| = |m - 1| / (m + 1) in 1e24 precision.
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

    // Sum odd terms z^(2j+1) / (2j+1) for j = 0..=11 (all positive; sign applied at end).
    let mut term = z;
    let mut sum = z;
    let mut denom_odd: u64 = 3;
    while denom_odd <= 23 {
        term = mul_div_down(term, z2, s24)?;
        let contrib = term
            .checked_div(U256::from(denom_odd))
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        sum = sum
            .checked_add(contrib)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        denom_odd = denom_odd
            .checked_add(2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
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

    let k_signed = I256::try_from(k).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let ln2 =
        I256::try_from(LN2_E24_U128).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let k_ln2 = k_signed
        .checked_mul(ln2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    ln_m.checked_add(k_ln2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

/// Computes pure-integer natural logarithm `ln(x / 1e18) * 1e18` (`I256`, zero floats).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x_wad == 0` or overflow occurs.
pub fn ln_wad(x_wad: U256) -> Result<I256, ProtocolError> {
    let e24 = ln_wad_to_e24(x_wad)?;
    let div = I256::try_from(E24_TO_WAD_DIV)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    e24.checked_div(div)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))
}

/// Computes `exp(x_e24 / 1e24) * 1e18` using pure-integer range reduction by `ln(2)` and a
/// 24-term Taylor series at 24-decimal internal precision.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `|x|` exceeds the safe exponent domain (`130`) or overflows.
pub(crate) fn exp_e24_to_wad(x_e24: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
    let max_e24 = I256::try_from(MAX_EXP_WAD_MAG)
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
            Rounding::Up => U256::from(1u64),
        });
    }

    let ln2 =
        I256::try_from(LN2_E24_U128).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let half_ln2 = ln2
        .checked_div(
            I256::try_from(2i32).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
        )
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

    // Nearest integer k = round(x_e24 / ln2) so |r| <= ln(2)/2 ~= 0.3466.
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
    let k: i32 =
        i32::try_from(k_i256).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

    let k_ln2 = k_i256
        .checked_mul(ln2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let r = x_e24
        .checked_sub(k_ln2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // Evaluate exp(r) = sum_{n=0}^{24} r^n / n! in signed 1e24 precision.
    let s24_i = I256::try_from(SCALE_E24_U128)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let mut term = s24_i;
    let mut sum = s24_i;
    let mut n: u64 = 1;
    while n <= 24 {
        let n_i = I256::try_from(n).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = s24_i
            .checked_mul(n_i)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        term = term
            .checked_mul(r)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_div(denom)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        sum = sum
            .checked_add(term)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if term.is_zero() {
            break;
        }
        n = n
            .checked_add(1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }

    if sum.is_negative() {
        return Err(ProtocolError::Math(KernelMathError::Underflow));
    }
    scale_e24_by_pow2_to_wad(sum.into_raw(), k, rounding)
}

fn scale_e24_by_pow2_to_wad(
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
        let pow2 = U256::from(1u64).wrapping_shl(shift);
        mul_div(exp_r_e24, pow2, div_u, rounding)
    } else {
        let neg_k = k
            .checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let shift =
            usize::try_from(neg_k).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        if shift >= 192 {
            return Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::from(1u64),
            });
        }
        let pow2 = U256::from(1u64).wrapping_shl(shift);
        let total_den = div_u
            .checked_mul(pow2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        mul_div(exp_r_e24, U256::from(1u64), total_den, rounding)
    }
}

/// Computes pure-integer exponential `exp(x_wad / 1e18) * 1e18` (`U256`, zero floats).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x_wad` exceeds the safe exponent domain (`[-130e18, 130e18]`).
pub fn exp_wad(x_wad: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
    let scale = I256::try_from(E24_TO_WAD_DIV)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let x_e24 = x_wad
        .checked_mul(scale)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    exp_e24_to_wad(x_e24, rounding)
}

/// Conservative upper bound on `(base / 1e18)^(exp / 1e18) * 1e18` (guaranteed `>=` true value).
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
    let two_wad = WAD
        .checked_mul(U256::from(2u64))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if exp == two_wad {
        return mul_wad_up(base, base);
    }

    let ln_b_e24 = ln_wad_to_e24(base)?;
    let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Up)?;
    let raw = exp_e24_to_wad(prod_e24, Rounding::Up)?;
    // Add a 1e-12 relative guard margin (at least 2 wei) matching Balancer's `powUp` safety envelope
    // so truncation inside ln/exp can NEVER under-estimate `powUp`.
    let margin =
        mul_div_up(raw, U256::from(1u64), U256::from(1_000_000_000_000u64))?.max(U256::from(2u64));
    raw.checked_add(margin)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

/// Conservative lower bound on `(base / 1e18)^(exp / 1e18) * 1e18` (guaranteed `<=` true value).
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
    let two_wad = WAD
        .checked_mul(U256::from(2u64))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if exp == two_wad {
        return mul_wad_down(base, base);
    }

    let ln_b_e24 = ln_wad_to_e24(base)?;
    let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Down)?;
    let raw = exp_e24_to_wad(prod_e24, Rounding::Down)?;
    let margin =
        mul_div_up(raw, U256::from(1u64), U256::from(1_000_000_000_000u64))?.max(U256::from(2u64));
    Ok(raw.saturating_sub(margin))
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
    let q = a
        .checked_div(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    let r = a
        .checked_rem(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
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
    let q = a
        .checked_div(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
    let r = a
        .checked_rem(b)
        .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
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
    let prod = a
        .checked_mul(b)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    match rounding {
        Rounding::Down => prod
            .checked_div(d)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero)),
        Rounding::Up => div_ceil_u512(prod, d),
    }
}

/// Exact integer `floor(sqrt(n))` via Newton-Raphson over [`U512`].
#[must_use]
pub fn isqrt_u512(n: U512) -> U512 {
    if n <= U512::from(1u64) {
        return n;
    }
    let bits = n.bit_len();
    let shift = bits.saturating_add(1) / 2;
    let mut x = U512::from(1u64).wrapping_shl(shift);
    loop {
        let q = n.checked_div(x).unwrap_or(U512::ZERO);
        let next = x.saturating_add(q) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Exact integer `ceil(sqrt(n))` over [`U512`].
#[must_use]
pub fn isqrt_u512_ceil(n: U512) -> U512 {
    let root = isqrt_u512(n);
    if root.saturating_mul(root) < n {
        root.saturating_add(U512::from(1u64))
    } else {
        root
    }
}

/// Exact integer `floor(cbrt(n))` via Newton-Raphson over [`U512`].
#[must_use]
pub fn icbrt_u512(n: U512) -> U512 {
    if n <= U512::from(1u64) {
        return n;
    }
    let bits = n.bit_len();
    let shift = bits.saturating_add(2) / 3;
    let mut x = U512::from(1u64).wrapping_shl(shift);
    let two = U512::from(2u64);
    let three = U512::from(3u64);
    loop {
        let x2 = x.saturating_mul(x);
        if x2.is_zero() {
            return U512::from(1u64);
        }
        let q = n.checked_div(x2).unwrap_or(U512::ZERO);
        let next = two
            .saturating_mul(x)
            .saturating_add(q)
            .checked_div(three)
            .unwrap_or(U512::ZERO);
        if next >= x {
            return x;
        }
        x = next;
    }
}

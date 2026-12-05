//! Checked pure-integer fixed-point arithmetic (`WAD = 1e18`, `RAY = 1e27`, `Q96 = 2^96`),
//! exact `hpm-kernel` 512-bit `mul_div`, and pure-integer `ln`/`exp`/`pow` (zero `f32`/`f64`).

use alloy_primitives::{I256, Signed, U256, U512, Uint};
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

/// O(1) `bit_len()` range reduction promoting `x_wad` (`1e18`) into `(m, k)` where `m` is in
/// `[inv_sqrt2, sqrt2]` at `1e24` precision and `x_wad * 1e6 ≈ m * 2^k`.
fn reduce_ln_mantissa_e24(x_wad: U256) -> Result<(U256, i32), ProtocolError> {
    let sqrt2 = U256::from(SQRT2_E24_U128);
    let inv_sqrt2 = U256::from(INV_SQRT2_E24_U128);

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
    Ok((m, k))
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
    let (m, k) = reduce_ln_mantissa_e24(x_wad)?;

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
        if term.is_zero() {
            break;
        }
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
    if !r.is_zero() {
        let mut n: u64 = 1;
        while n <= 24 {
            let n_i =
                I256::try_from(n).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            let denom = s24_i
                .checked_mul(n_i)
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
            n = n
                .checked_add(1)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        }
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

#[inline]
fn add_pow_up_guard(raw: U256) -> Result<U256, ProtocolError> {
    // Add a 1e-12 relative guard margin (at least 2 wei) strictly dominating Balancer's
    // `FixedPoint.powUp` allowance (`mulUp(raw, MAX_POW_RELATIVE_ERROR) + 1`, where
    // `MAX_POW_RELATIVE_ERROR = 1e-14`), so `pow_wad_up` never under-estimates Balancer's
    // on-chain `powUp` or truncation inside ln/exp.
    let margin = div_ceil_u256(raw, POW_GUARD_DENOM)?.max(U256::from(2u64));
    raw.checked_add(margin)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

#[inline]
fn sub_pow_down_guard(raw: U256) -> Result<U256, ProtocolError> {
    let margin = div_ceil_u256(raw, POW_GUARD_DENOM)?.max(U256::from(2u64));
    Ok(raw.saturating_sub(margin))
}

fn pow_wad_up_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    let ln_b_e24 = ln_wad_to_e24(base)?;
    let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Up)?;
    let raw = exp_e24_to_wad(prod_e24, Rounding::Up)?;
    add_pow_up_guard(raw)
}

fn pow_wad_down_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    let ln_b_e24 = ln_wad_to_e24(base)?;
    let prod_e24 = mul_i256_by_u256_div_wad(ln_b_e24, exp, Rounding::Down)?;
    let raw = exp_e24_to_wad(prod_e24, Rounding::Down)?;
    sub_pow_down_guard(raw)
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

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, U512};
    use hpm_kernel::Rounding;
    use proptest::prelude::{ProptestConfig, prop_assert_eq, proptest};

    use super::{
        FOUR_WAD, HALF_WAD, POW_GUARD_DENOM, QUARTER_WAD, THREE_WAD, TWO_WAD, WAD, div_ceil_u256,
        div_ceil_u512, exp_wad, ln_wad, mul_div, mul_div_u512, mul_shr_u256, mul_shr_u512,
        pow_wad_down, pow_wad_down_general, pow_wad_up, pow_wad_up_general,
    };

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
            super::mul_wad_down(s_lo, s_lo).unwrap() <= b,
            "s_lo^2 must be <= b"
        );
        assert!(
            super::mul_wad_up(s_hi, s_hi).unwrap() >= b,
            "s_hi^2 must be >= b"
        );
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
    }
}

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

/// Exact `2^32` as `f64` (IEEE-754 binary64 exponent `1023 + 32 = 0x41F`, mantissa `0`).
const TWO_POW_32: f64 = f64::from_bits(0x41F0_0000_0000_0000);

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

/// Exact integer floor square root of `U256` (Babylonian / Newton's method, panic-free).
#[must_use]
pub fn u256_isqrt(n: U256) -> U256 {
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

/// Converts a `u64` to `f64` with zero `as` casts by splitting into exact 32-bit halves.
#[inline]
#[must_use]
pub fn u64_to_f64(value: u64) -> f64 {
    let hi = u32::try_from(value >> 32).unwrap_or(0);
    let lo = u32::try_from(value & 0xFFFF_FFFF).unwrap_or(0);
    f64::from(hi).mul_add(TWO_POW_32, f64::from(lo))
}

/// Converts a `usize` to `f64` with zero `as` casts.
#[inline]
#[must_use]
pub fn usize_to_f64(value: usize) -> f64 {
    let wide = u64::try_from(value).unwrap_or(u64::MAX);
    u64_to_f64(wide)
}

/// Converts a `u128` to `f64` with zero `as` casts by splitting into exact 64-bit halves.
#[inline]
#[must_use]
pub fn u128_to_f64(value: u128) -> f64 {
    let hi = u64::try_from(value >> 64).unwrap_or(0);
    let lo = u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0);
    u64_to_f64(hi).mul_add(TWO_POW_64, u64_to_f64(lo))
}

/// Converts a signed `i128` to `f64` with zero `as` casts.
#[inline]
#[must_use]
pub fn i128_to_f64(value: i128) -> f64 {
    let mag = u128_to_f64(value.unsigned_abs());
    if value < 0 { -mag } else { mag }
}

/// Converts a `U256` to a finite non-negative `f64` with zero `as` casts (`2^256 ~ 1.158e77 < f64::MAX`).
#[inline]
#[must_use]
pub fn u256_to_f64(value: U256) -> f64 {
    let limbs = value.as_limbs();
    let acc3 = u64_to_f64(limbs[3]);
    let acc2 = acc3.mul_add(TWO_POW_64, u64_to_f64(limbs[2]));
    let acc1 = acc2.mul_add(TWO_POW_64, u64_to_f64(limbs[1]));
    acc1.mul_add(TWO_POW_64, u64_to_f64(limbs[0]))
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

/// Computes `10^decimals` as `U256` safely (clamping exponents above `77` to avoid `U256` overflow).
#[must_use]
pub fn pow10_u256(decimals: u8) -> Option<U256> {
    if decimals > 77 {
        return None;
    }
    let mut acc = U256::from(1u64);
    let ten = U256::from(10u64);
    for _ in 0..decimals {
        acc = acc.checked_mul(ten)?;
    }
    Some(acc)
}

/// Computes `10^decimals` as `f64` for Stage-2 conditioning.
#[must_use]
pub fn pow10_f64(decimals: u8) -> f64 {
    let mut acc = 1.0_f64;
    for _ in 0..decimals {
        acc *= 10.0_f64;
    }
    acc
}

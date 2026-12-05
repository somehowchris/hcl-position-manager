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
}

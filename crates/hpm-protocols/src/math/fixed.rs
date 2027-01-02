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

/// `10^18` WAD fixed-point unit in `u64`.
const WAD_U64: u64 = 1_000_000_000_000_000_000;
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
const FIVE_POW_27_U128: u128 = 7_450_580_596_923_828_125;
/// Exact `floor(2^128 / 5^k)` and `2^128 mod 5^k` for single-step reduction of `> 128`-bit
/// shifted fixed-point products (`10^18`, `10^24`, `10^27`).
const Q_2_128_DIV_5POW18: u128 = 89_202_980_794_122_492_566_142_873;
const R_2_128_MOD_5POW18: u128 = 345_586_570_831;
const Q_2_128_DIV_5POW24: u128 = 5_708_990_770_823_839_524_233;
const R_2_128_MOD_5POW24: u128 = 8_575_785_039_695_831;
const Q_2_128_DIV_5POW27: u128 = 45_671_926_166_590_716_193;
const R_2_128_MOD_5POW27: u128 = 6_445_877_420_781_883_331;
/// Exact `floor(2^143 / 10^24)` for 1-multiply conversion of `|delta| <= 2^71` (`10^24`) to `Q72`.
const M_E24_TO_Q72_U64: u64 = 11_150_372_599_265_311_570;
const HALF_LN2_E24_U128: u128 = 346_573_590_279_972_654_708_616;
const EXP_LUT_STEP_SHIFT: u32 = 72;
const EXP_LUT_HALF_STEP: i128 = 1i128 << 71;
const EXP_LUT_OFFSET: i128 = 74;
const EXP_LUT_ERR_GUARD: u128 = 24;
const LN_LUT_STEP_SHIFT: u32 = 72;
const LN_LUT_HALF_STEP: u128 = 1u128 << 71;

/// Precomputed Möller–Granlund normalized reciprocal constants for `WAD = 10^18` (`shift = 4`).
const RECIP_WAD_SHIFT: u32 = 4;
const RECIP_WAD_D_NORM: u64 = 0xde0b_6b3a_7640_0000;
const RECIP_WAD_V: u64 = 0x2725_dd1d_243a_ba0e;

/// Precomputed Möller–Granlund normalized reciprocal constants for `5^27` (`shift = 1`).
const RECIP_5POW27_D_NORM: u64 = 0xcecb_8f27_f420_0f3a;
const RECIP_5POW27_V: u64 = 0x3ce9_a36f_23c0_fc90;

/// Exact `floor(2^96 / LN2_E24)` for 1-multiply `exp_e24` range reduction over `|x| <= 130e24`.
const INV_LN2_Q96_U64: u64 = 114_302;

/// Exact `10^54 = (10^18)^3` in `U256` (`< 2^180`, 3 active limbs).
const TEN_POW_54_U256: U256 = U256::from_limbs([
    0x9240_0000_0000_0000_u64,
    0xc519_9909_0b65_f67d_u64,
    0x000a_70c3_c40a_64e6_u64,
    0,
]);
/// Maximum `base: u128` for which `base * 10^18 <= u128::MAX`.
const MAX_BASE_HALF_WAD_U128: u128 = 340_282_366_920_938_463_463;
/// Maximum `base: u128` for which `base * 10^54 <= U256::MAX`.
const MAX_BASE_QUARTER_WAD_U128: u128 = 115_792_089_237_316_195_423_570;

const QUARTER_WAD_U64: u64 = 250_000_000_000_000_000;
const HALF_WAD_U64: u64 = 500_000_000_000_000_000;
const TWO_WAD_U64: u64 = 2_000_000_000_000_000_000;
const THREE_WAD_U64: u64 = 3_000_000_000_000_000_000;
const FOUR_WAD_U64: u64 = 4_000_000_000_000_000_000;

/// Möller & Granlund (2011) Algorithm 3 lookup table for division-free `reciprocal_2by1`.
const RECIP_2BY1_TABLE: [u16; 256] = [
    2045, 2037, 2029, 2021, 2013, 2005, 1998, 1990, 1983, 1975, 1968, 1960, 1953, 1946, 1938, 1931,
    1924, 1917, 1910, 1903, 1896, 1889, 1883, 1876, 1869, 1863, 1856, 1849, 1843, 1836, 1830, 1824,
    1817, 1811, 1805, 1799, 1792, 1786, 1780, 1774, 1768, 1762, 1756, 1750, 1745, 1739, 1733, 1727,
    1722, 1716, 1710, 1705, 1699, 1694, 1688, 1683, 1677, 1672, 1667, 1661, 1656, 1651, 1646, 1641,
    1636, 1630, 1625, 1620, 1615, 1610, 1605, 1600, 1596, 1591, 1586, 1581, 1576, 1572, 1567, 1562,
    1558, 1553, 1548, 1544, 1539, 1535, 1530, 1526, 1521, 1517, 1513, 1508, 1504, 1500, 1495, 1491,
    1487, 1483, 1478, 1474, 1470, 1466, 1462, 1458, 1454, 1450, 1446, 1442, 1438, 1434, 1430, 1426,
    1422, 1418, 1414, 1411, 1407, 1403, 1399, 1396, 1392, 1388, 1384, 1381, 1377, 1374, 1370, 1366,
    1363, 1359, 1356, 1352, 1349, 1345, 1342, 1338, 1335, 1332, 1328, 1325, 1322, 1318, 1315, 1312,
    1308, 1305, 1302, 1299, 1295, 1292, 1289, 1286, 1283, 1280, 1276, 1273, 1270, 1267, 1264, 1261,
    1258, 1255, 1252, 1249, 1246, 1243, 1240, 1237, 1234, 1231, 1228, 1226, 1223, 1220, 1217, 1214,
    1211, 1209, 1206, 1203, 1200, 1197, 1195, 1192, 1189, 1187, 1184, 1181, 1179, 1176, 1173, 1171,
    1168, 1165, 1163, 1160, 1158, 1155, 1153, 1150, 1148, 1145, 1143, 1140, 1138, 1135, 1133, 1130,
    1128, 1125, 1123, 1121, 1118, 1116, 1113, 1111, 1109, 1106, 1104, 1102, 1099, 1097, 1095, 1092,
    1090, 1088, 1086, 1083, 1081, 1079, 1077, 1074, 1072, 1070, 1068, 1066, 1064, 1061, 1059, 1057,
    1055, 1053, 1051, 1049, 1047, 1044, 1042, 1040, 1038, 1036, 1034, 1032, 1030, 1028, 1026, 1024,
];

#[cold]
#[inline(never)]
const fn math_err(err: KernelMathError) -> ProtocolError {
    ProtocolError::Math(err)
}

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
#[cfg(test)]
const QUARTER_WAD: U256 = U256::from_limbs([250_000_000_000_000_000u64, 0, 0, 0]);
#[cfg(test)]
const HALF_WAD: U256 = U256::from_limbs([500_000_000_000_000_000u64, 0, 0, 0]);
#[cfg(test)]
const TWO_WAD: U256 = U256::from_limbs([2_000_000_000_000_000_000u64, 0, 0, 0]);
#[cfg(test)]
const THREE_WAD: U256 = U256::from_limbs([3_000_000_000_000_000_000u64, 0, 0, 0]);
#[cfg(test)]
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

/// Exact checked `(a * b) / 2^shift` over [`U512`] using active-limb schoolbook multiplication
/// and direct bit-window extraction (single pass, zero division instructions).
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
    if shift_usize >= 1024 {
        let nonzero = !a.is_zero() && !b.is_zero();
        return Ok(if matches!(rounding, Rounding::Up) && nonzero {
            U512::ONE
        } else {
            U512::ZERO
        });
    }
    if let (Some(a256), Some(b256)) = (u512_as_u256(a), u512_as_u256(b)) {
        let prod: U512 = a256.widening_mul(b256);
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
    mul_shr_u512_wide(*a.as_limbs(), *b.as_limbs(), shift_usize, rounding)
        .map_err(ProtocolError::Math)
}

#[expect(
    clippy::inline_always,
    reason = "fully unrolled 6-limb multiply-accumulate row avoiding stack bounds checks"
)]
#[inline(always)]
fn mac_row6(
    [o0, o1, o2, o3, o4, o5]: [u64; 6],
    ai: u64,
    [b0, b1, b2, b3, b4, b5]: [u64; 6],
) -> [u64; 7] {
    let a = u128::from(ai);
    let (r0, c0) = split_u128(a.wrapping_mul(u128::from(b0)).wrapping_add(u128::from(o0)));
    let (r1, c1) = split_u128(
        a.wrapping_mul(u128::from(b1))
            .wrapping_add(u128::from(o1))
            .wrapping_add(u128::from(c0)),
    );
    let (r2, c2) = split_u128(
        a.wrapping_mul(u128::from(b2))
            .wrapping_add(u128::from(o2))
            .wrapping_add(u128::from(c1)),
    );
    let (r3, c3) = split_u128(
        a.wrapping_mul(u128::from(b3))
            .wrapping_add(u128::from(o3))
            .wrapping_add(u128::from(c2)),
    );
    let (r4, c4) = split_u128(
        a.wrapping_mul(u128::from(b4))
            .wrapping_add(u128::from(o4))
            .wrapping_add(u128::from(c3)),
    );
    let (r5, c5) = split_u128(
        a.wrapping_mul(u128::from(b5))
            .wrapping_add(u128::from(o5))
            .wrapping_add(u128::from(c4)),
    );
    [r0, r1, r2, r3, r4, r5, c5]
}

#[inline]
fn mul_u384_x_u384_to_u768([a0, a1, a2, a3, a4, a5]: [u64; 6], b: [u64; 6]) -> [u64; 12] {
    let [p0, t1, t2, t3, t4, t5, t6] = mac_row6([0; 6], a0, b);
    let [p1, t2, t3, t4, t5, t6, t7] = mac_row6([t1, t2, t3, t4, t5, t6], a1, b);
    let [p2, t3, t4, t5, t6, t7, t8] = mac_row6([t2, t3, t4, t5, t6, t7], a2, b);
    let [p3, t4, t5, t6, t7, t8, t9] = mac_row6([t3, t4, t5, t6, t7, t8], a3, b);
    let [p4, t5, t6, t7, t8, t9, t10] = mac_row6([t4, t5, t6, t7, t8, t9], a4, b);
    let [p5, p6, p7, p8, p9, p10, p11] = mac_row6([t5, t6, t7, t8, t9, t10], a5, b);
    [p0, p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11]
}

#[inline]
fn extract_shr_u512_from_slice(
    prod: &[u64],
    shift: usize,
    rounding: Rounding,
) -> Result<U512, KernelMathError> {
    let word_shift = shift >> 6;
    let bit_shift = u32::try_from(shift & 63).unwrap_or(0);
    let ov_word = word_shift.wrapping_add(8);
    if ov_word < prod.len() {
        let first_ov = prod.get(ov_word).copied().unwrap_or(0);
        if (first_ov >> bit_shift) != 0 {
            return Err(KernelMathError::Overflow);
        }
        for &limb in prod.iter().skip(ov_word.wrapping_add(1)) {
            if limb != 0 {
                return Err(KernelMathError::Overflow);
            }
        }
    }
    let mut out = [0u64; 8];
    if bit_shift == 0 {
        for (dst, &src) in out.iter_mut().zip(prod.iter().skip(word_shift)) {
            *dst = src;
        }
    } else {
        let inv = 64u32.wrapping_sub(bit_shift);
        let shifted = prod.get(word_shift..).unwrap_or(&[]);
        for (k, dst) in out.iter_mut().enumerate() {
            let lo = shifted.get(k).copied().unwrap_or(0);
            let hi = shifted.get(k.wrapping_add(1)).copied().unwrap_or(0);
            *dst = (lo >> bit_shift) | (hi << inv);
        }
    }
    let q = U512::from_limbs(out);
    if matches!(rounding, Rounding::Up) {
        let mut sticky = 0u64;
        for &limb in prod.iter().take(word_shift.min(prod.len())) {
            sticky |= limb;
        }
        if bit_shift != 0 {
            let mask = (1u64 << bit_shift).wrapping_sub(1);
            sticky |= prod.get(word_shift).copied().unwrap_or(0) & mask;
        }
        if sticky != 0 {
            return q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow);
        }
    }
    Ok(q)
}

#[cold]
#[inline(never)]
fn mul_shr_u512_full_cold(
    a: [u64; 8],
    b: [u64; 8],
    shift: usize,
    rounding: Rounding,
) -> Result<U512, KernelMathError> {
    let mut prod = [0u64; 16];
    let mut i = 0usize;
    while i < 8 {
        let ai = u128::from(a.get(i).copied().unwrap_or(0));
        let mut carry = 0u128;
        let mut j = 0usize;
        while j < 8 {
            let bj = u128::from(b.get(j).copied().unwrap_or(0));
            if let Some(slot) = prod.get_mut(i + j) {
                let acc = ai
                    .wrapping_mul(bj)
                    .wrapping_add(u128::from(*slot))
                    .wrapping_add(carry);
                let (lo, hi) = split_u128(acc);
                *slot = lo;
                carry = u128::from(hi);
            }
            j += 1;
        }
        if let Some(slot) = prod.get_mut(i + 8) {
            *slot = split_u128(carry).0;
        }
        i += 1;
    }
    extract_shr_u512_from_slice(&prod, shift, rounding)
}

#[inline]
fn mul_shr_u512_wide(
    a: [u64; 8],
    b: [u64; 8],
    shift: usize,
    rounding: Rounding,
) -> Result<U512, KernelMathError> {
    if (a[6] | a[7] | b[6] | b[7]) == 0 {
        let prod = mul_u384_x_u384_to_u768(
            [a[0], a[1], a[2], a[3], a[4], a[5]],
            [b[0], b[1], b[2], b[3], b[4], b[5]],
        );
        return extract_shr_u512_from_slice(&prod, shift, rounding);
    }
    mul_shr_u512_full_cold(a, b, shift, rounding)
}

#[inline]
fn reciprocal_2by1(d: u64) -> u64 {
    let d0 = d & 1;
    let idx = usize::from((d >> 55).to_le_bytes()[0]);
    let d40 = (d >> 24).wrapping_add(1);
    let d63 = (d >> 1).wrapping_add(d0);
    let v0 = u64::from(RECIP_2BY1_TABLE.get(idx).copied().unwrap_or(1024));
    let v1 = (v0 << 11)
        .wrapping_sub(v0.wrapping_mul(v0).wrapping_mul(d40) >> 40)
        .wrapping_sub(1);
    let e1 = (1u64 << 60).wrapping_sub(v1.wrapping_mul(d40));
    let (v2_corr, _) = split_u128(u128::from(v1).wrapping_mul(u128::from(e1)) >> 47);
    let v2 = (v1 << 13).wrapping_add(v2_corr);
    let e = v2
        .wrapping_mul(d63)
        .wrapping_neg()
        .wrapping_add((v2 >> 1).wrapping_mul(d0));
    let (_, prod_hi) = split_u128(u128::from(v2).wrapping_mul(u128::from(e)));
    let mut v3 = (v2 << 31).wrapping_add(prod_hi >> 1);
    let (p_lo, p_hi) = split_u128(u128::from(v3).wrapping_mul(u128::from(d)));
    let (_, c0) = p_lo.overflowing_add(d);
    let (s1, c1) = d.overflowing_add(p_hi);
    let (_, c2) = s1.overflowing_add(u64::from(c0));
    if !(c1 || c2) {
        v3 = v3.wrapping_add(1);
    }
    v3
}

#[expect(
    clippy::inline_always,
    reason = "hot division-free 2-by-1 limb kernel for constant/amortized divisors"
)]
#[inline(always)]
fn udiv_2by1_norm(u1: u64, u0: u64, d: u64, v: u64) -> (u64, u64) {
    let (p_lo, p_hi) = split_u128(u128::from(u1).wrapping_mul(u128::from(v)));
    let (q0, carry) = p_lo.overflowing_add(u0);
    let mut q1 = p_hi
        .wrapping_add(u1)
        .wrapping_add(u64::from(carry))
        .wrapping_add(1);
    let mut rem = u0.wrapping_sub(q1.wrapping_mul(d));
    if rem > q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(d);
    }
    if rem >= d {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(d);
    }
    (q1, rem)
}

/// Exact widening product `a * b` (`u128 * u64 -> (hi_u128, lo_u128)`) in two 64x64 multiplies.
#[expect(
    clippy::inline_always,
    reason = "2-mulq u128*u64 widening product for div_wad and pow_wad_half"
)]
#[inline(always)]
fn mul_u128_by_u64_wide(a: u128, b: u64) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let b128 = u128::from(b);
    let p0 = u128::from(a0).wrapping_mul(b128);
    let (p0_lo, p0_hi) = split_u128(p0);
    let p1 = u128::from(a1)
        .wrapping_mul(b128)
        .wrapping_add(u128::from(p0_hi));
    let (p1_lo, p1_hi) = split_u128(p1);
    (u128::from(p1_hi), u128_from_limbs(p0_lo, p1_lo))
}

/// Fast 1-shot 3-by-2 normalized division `(u2*2^128 + u1*2^64 + u0) / (d1*2^64 + d0)` using
/// single hardware `divq` (via `__udivti3`, zero `__umodti3` libcall!) when `d1 >= 2^63` and
/// `(u2, u1) < (d1, d0)`.
#[expect(
    clippy::inline_always,
    reason = "single-divq 3-by-2 normalized division avoiding __umodti3 libcalls"
)]
#[inline(always)]
fn div_3by2_single_div(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64) -> (u64, u128) {
    let d128 = u128_from_limbs(d0, d1);
    if u2 == d1 {
        let u_lo = u128_from_limbs(u0, u1);
        let (pos_lo, pos_carry) = u_lo.overflowing_add(d128);
        let neg = u128::from(d0) << 64;
        if pos_carry || pos_lo >= neg {
            return (u64::MAX, pos_lo.wrapping_sub(neg));
        }
        let deficit = neg.wrapping_sub(pos_lo);
        return (u64::MAX - 1, d128.wrapping_sub(deficit));
    }
    let num = u128_from_limbs(u1, u2);
    let d1_128 = u128::from(d1);
    let q128 = num / d1_128;
    let (q, _) = split_u128(q128);
    let (rem_hi, _) = split_u128(num.wrapping_sub(q128.wrapping_mul(d1_128)));
    let lhs = u128_from_limbs(u0, rem_hi);
    let prod = u128::from(q).wrapping_mul(u128::from(d0));
    if lhs >= prod {
        return (q, lhs.wrapping_sub(prod));
    }
    let deficit = prod.wrapping_sub(lhs);
    if deficit <= d128 {
        (q.wrapping_sub(1), d128.wrapping_sub(deficit))
    } else {
        (
            q.wrapping_sub(2),
            d128.wrapping_sub(deficit.wrapping_sub(d128)),
        )
    }
}

/// Exact fast `(hi * 2^128 + lo) / d` for `d > 0`, `hi < d`, skipping the high quotient digit
/// whenever `q < 2^64` and avoiding `__umodti3` completely.
#[inline]
fn div_u256_by_u128_fast(hi: u128, lo: u128, d: u128) -> (u128, u128) {
    if hi == 0 {
        let q = lo / d;
        return (q, lo.wrapping_sub(q.wrapping_mul(d)));
    }
    let (d0, d1) = split_u128(d);
    let (l0, l1) = split_u128(lo);
    let (h0, h1) = split_u128(hi);
    if d1 == 0 {
        let d_128 = u128::from(d0);
        let cur1 = u128_from_limbs(l1, h0);
        let q1 = cur1 / d_128;
        let r1 = cur1.wrapping_sub(q1.wrapping_mul(d_128));
        let cur0 = (r1 << 64) | u128::from(l0);
        let q0 = cur0 / d_128;
        let r0 = cur0.wrapping_sub(q0.wrapping_mul(d_128));
        return ((q1 << 64) | q0, r0);
    }
    let shift = d1.leading_zeros();
    let (dn1, dn0, u3, u2, u1, u0) = if shift == 0 {
        (d1, d0, h1, h0, l1, l0)
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            (d1 << shift) | (d0 >> inv),
            d0 << shift,
            (h1 << shift) | (h0 >> inv),
            (h0 << shift) | (l1 >> inv),
            (l1 << shift) | (l0 >> inv),
            l0 << shift,
        )
    };
    if u3 == 0 && (u2 < dn1 || (u2 == dn1 && u1 < dn0)) {
        let (q0, rem0) = div_3by2_single_div(u2, u1, u0, dn1, dn0);
        return (u128::from(q0), rem0 >> shift);
    }
    let (q1, rem1) = div_3by2_single_div(u3, u2, u1, dn1, dn0);
    let (r1_lo, r1_hi) = split_u128(rem1);
    let (q0, rem0) = div_3by2_single_div(r1_hi, r1_lo, u0, dn1, dn0);
    (u128_from_limbs(q0, q1), rem0 >> shift)
}

#[cold]
#[inline(never)]
fn mul_div_u256_fallback(
    a: U256,
    b: U256,
    d: U256,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    let limbs = checked_mul_div_u256(*a.as_limbs(), *b.as_limbs(), *d.as_limbs(), rounding)?;
    Ok(U256::from_limbs(limbs))
}

#[cold]
#[inline(never)]
fn mul_wad_wide_u128_cold(hi: u128, lo: u128, rounding: Rounding) -> Result<U256, KernelMathError> {
    let (l0, l1) = split_u128(lo);
    let (h0, h1) = split_u128(hi);
    let inv = 64u32.wrapping_sub(RECIP_WAD_SHIFT);
    let u4 = h1 >> inv;
    let u3 = (h1 << RECIP_WAD_SHIFT) | (h0 >> inv);
    let u2 = (h0 << RECIP_WAD_SHIFT) | (l1 >> inv);
    let u1 = (l1 << RECIP_WAD_SHIFT) | (l0 >> inv);
    let u0 = l0 << RECIP_WAD_SHIFT;
    let (q3, r3) = if u4 == 0 && u3 < RECIP_WAD_D_NORM {
        (0, u3)
    } else {
        udiv_2by1_norm(u4, u3, RECIP_WAD_D_NORM, RECIP_WAD_V)
    };
    let (q2, r2) = udiv_2by1_norm(r3, u2, RECIP_WAD_D_NORM, RECIP_WAD_V);
    let (q1, r1) = udiv_2by1_norm(r2, u1, RECIP_WAD_D_NORM, RECIP_WAD_V);
    let (q0, r0) = udiv_2by1_norm(r1, u0, RECIP_WAD_D_NORM, RECIP_WAD_V);
    let quot = U256::from_limbs([q0, q1, q2, q3]);
    match rounding {
        Rounding::Down => Ok(quot),
        Rounding::Up => {
            if r0 == 0 {
                Ok(quot)
            } else {
                quot.checked_add(U256::ONE).ok_or(KernelMathError::Overflow)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn mul_ray_wide_u128_cold(
    s_hi: u128,
    s_lo: u128,
    low_rem: u32,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    let (sl0, sl1) = split_u128(s_lo);
    let (sh0, sh1) = split_u128(s_hi);
    let u3 = (sh1 << 1) | (sh0 >> 63);
    let u2 = (sh0 << 1) | (sl1 >> 63);
    let u1 = (sl1 << 1) | (sl0 >> 63);
    let u0 = sl0 << 1;
    let (q2, r2) = udiv_2by1_norm(u3, u2, RECIP_5POW27_D_NORM, RECIP_5POW27_V);
    let (q1, r1) = udiv_2by1_norm(r2, u1, RECIP_5POW27_D_NORM, RECIP_5POW27_V);
    let (q0, r0) = udiv_2by1_norm(r1, u0, RECIP_5POW27_D_NORM, RECIP_5POW27_V);
    let quot = U256::from_limbs([q0, q1, q2, 0]);
    match rounding {
        Rounding::Down => Ok(quot),
        Rounding::Up => {
            if low_rem == 0 && r0 == 0 {
                Ok(quot)
            } else {
                quot.checked_add(U256::ONE).ok_or(KernelMathError::Overflow)
            }
        }
    }
}

#[inline]
fn mul_wad_down_inner(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        if (a1 | b1) == 0 {
            let prod = u128::from(a0).wrapping_mul(u128::from(b0));
            return Ok(u128_to_u256(div_5pow18_u128(prod >> 18)));
        }
        let (hi, lo) = if b1 == 0 {
            mul_u128_by_u64_wide(u128_from_limbs(a0, a1), b0)
        } else if a1 == 0 {
            mul_u128_by_u64_wide(u128_from_limbs(b0, b1), a0)
        } else {
            wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1))
        };
        let hi_n = hi >> 18;
        let lo_n = (lo >> 18) | (hi << 110);
        if hi_n == 0 {
            return Ok(u128_to_u256(div_5pow18_u128(lo_n)));
        }
        if hi_n < (1u128 << 40) {
            let rem_add = hi_n.wrapping_mul(R_2_128_MOD_5POW18);
            let (s, carry) = lo_n.overflowing_add(rem_add);
            let (q_hi, rem) = if carry {
                (
                    hi_n.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW18),
                    s.wrapping_add(R_2_128_MOD_5POW18),
                )
            } else {
                (hi_n.wrapping_mul(Q_2_128_DIV_5POW18), s)
            };
            return Ok(u128_to_u256(q_hi.wrapping_add(div_5pow18_u128(rem))));
        }
        return mul_wad_wide_u128_cold(hi, lo, Rounding::Down);
    }
    mul_div_u256_fallback(a, b, WAD, Rounding::Down)
}

#[inline]
fn mul_wad_up_inner(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        if (a1 | b1) == 0 {
            let prod = u128::from(a0).wrapping_mul(u128::from(b0));
            let shifted = prod >> 18;
            let q = div_5pow18_u128(shifted);
            let exact =
                (prod & ((1u128 << 18) - 1)) == 0 && q.wrapping_mul(FIVE_POW_18_U128) == shifted;
            return Ok(u128_to_u256(if exact { q } else { q.wrapping_add(1) }));
        }
        let (hi, lo) = if b1 == 0 {
            mul_u128_by_u64_wide(u128_from_limbs(a0, a1), b0)
        } else if a1 == 0 {
            mul_u128_by_u64_wide(u128_from_limbs(b0, b1), a0)
        } else {
            wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1))
        };
        let hi_n = hi >> 18;
        let lo_n = (lo >> 18) | (hi << 110);
        if hi_n == 0 {
            let q = div_5pow18_u128(lo_n);
            let exact = (lo & ((1u128 << 18) - 1)) == 0 && q.wrapping_mul(FIVE_POW_18_U128) == lo_n;
            return Ok(u128_to_u256(if exact { q } else { q.wrapping_add(1) }));
        }
        if hi_n < (1u128 << 40) {
            let rem_add = hi_n.wrapping_mul(R_2_128_MOD_5POW18);
            let (s, carry) = lo_n.overflowing_add(rem_add);
            let (q_hi, rem) = if carry {
                (
                    hi_n.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW18),
                    s.wrapping_add(R_2_128_MOD_5POW18),
                )
            } else {
                (hi_n.wrapping_mul(Q_2_128_DIV_5POW18), s)
            };
            let q_rem = div_5pow18_u128(rem);
            let q = q_hi.wrapping_add(q_rem);
            let exact =
                (lo & ((1u128 << 18) - 1)) == 0 && q_rem.wrapping_mul(FIVE_POW_18_U128) == rem;
            return Ok(u128_to_u256(if exact { q } else { q.wrapping_add(1) }));
        }
        return mul_wad_wide_u128_cold(hi, lo, Rounding::Up);
    }
    mul_div_u256_fallback(a, b, WAD, Rounding::Up)
}

#[inline]
fn div_wad_inner(a: U256, b: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        let b128 = u128_from_limbs(b0, b1);
        if b128 == 0 {
            return Err(KernelMathError::DivisionByZero);
        }
        let (hi, lo) = mul_u128_by_u64_wide(u128_from_limbs(a0, a1), WAD_U64);
        if hi < b128 {
            let (q, rem) = div_u256_by_u128_fast(hi, lo, b128);
            return match rounding {
                Rounding::Down => Ok(u128_to_u256(q)),
                Rounding::Up => {
                    if rem == 0 {
                        Ok(u128_to_u256(q))
                    } else if let Some(inc) = q.checked_add(1) {
                        Ok(u128_to_u256(inc))
                    } else {
                        Ok(U256::from_limbs([0, 0, 1, 0]))
                    }
                }
            };
        }
    }
    mul_div_u256_fallback(a, WAD, b, rounding)
}

/// Exact checked `a * b / d` over `U256` delegating directly to `hpm-kernel` on wide inputs and
/// skipping high-quotient steps / `__umodti3` on `u128` inputs.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or 256-bit overflow.
#[inline]
pub fn mul_div(a: U256, b: U256, d: U256, rounding: Rounding) -> Result<U256, ProtocolError> {
    mul_div_inner(a, b, d, rounding).map_err(math_err)
}

#[inline]
fn mul_div_inner(a: U256, b: U256, d: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    let [d0, d1, d2, d3] = *d.as_limbs();
    if (d0 | d1 | d2 | d3) == 0 {
        return Err(KernelMathError::DivisionByZero);
    }
    if (a2 | a3 | b2 | b3 | d2 | d3) == 0 {
        let d128 = u128_from_limbs(d0, d1);
        let (hi, lo) = wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1));
        if !d128.is_power_of_two() && hi < d128 {
            let (q, rem) = div_u256_by_u128_fast(hi, lo, d128);
            return match rounding {
                Rounding::Down => Ok(u128_to_u256(q)),
                Rounding::Up => {
                    if rem == 0 {
                        Ok(u128_to_u256(q))
                    } else if let Some(inc) = q.checked_add(1) {
                        Ok(u128_to_u256(inc))
                    } else {
                        Ok(U256::from_limbs([0, 0, 1, 0]))
                    }
                }
            };
        }
    }
    mul_div_u256_fallback(a, b, d, rounding)
}

/// Floor-rounded `a * b / d`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn mul_div_down(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    mul_div_inner(a, b, d, Rounding::Down).map_err(math_err)
}

/// Ceiling-rounded `ceil(a * b / d)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn mul_div_up(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    mul_div_inner(a, b, d, Rounding::Up).map_err(math_err)
}

/// Floor-rounded `a * b / 1e18`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_wad_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_wad_down_inner(a, b).map_err(math_err)
}

/// Ceiling-rounded `ceil(a * b / 1e18)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_wad_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_wad_up_inner(a, b).map_err(math_err)
}

/// Floor-rounded `a * 1e18 / b`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_wad_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    div_wad_inner(a, b, Rounding::Down).map_err(math_err)
}

/// Ceiling-rounded `ceil(a * 1e18 / b)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_wad_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    div_wad_inner(a, b, Rounding::Up).map_err(math_err)
}

#[inline]
fn mul_ray_down_inner(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        let (hi, lo) = wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1));
        let s_hi = hi >> 27;
        let s_lo = (lo >> 27) | (hi << 101);
        if s_hi == 0 {
            return Ok(u128_to_u256(s_lo / FIVE_POW_27_U128));
        }
        if s_hi < (1u128 << 61) {
            let rem_add = s_hi.wrapping_mul(R_2_128_MOD_5POW27);
            let (s, carry) = s_lo.overflowing_add(rem_add);
            let (q_hi, rem) = if carry {
                (
                    s_hi.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW27),
                    s.wrapping_add(R_2_128_MOD_5POW27),
                )
            } else {
                (s_hi.wrapping_mul(Q_2_128_DIV_5POW27), s)
            };
            return Ok(u128_to_u256(q_hi.wrapping_add(rem / FIVE_POW_27_U128)));
        }
        return mul_ray_wide_u128_cold(s_hi, s_lo, 0, Rounding::Down);
    }
    mul_div_u256_fallback(a, b, ray_u256(), Rounding::Down)
}

#[inline]
fn mul_ray_up_inner(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        let (hi, lo) = wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1));
        let low_rem = u32::try_from(lo & ((1u128 << 27) - 1)).unwrap_or(1);
        let s_hi = hi >> 27;
        let s_lo = (lo >> 27) | (hi << 101);
        if s_hi == 0 {
            let q = s_lo / FIVE_POW_27_U128;
            let exact = low_rem == 0 && q.wrapping_mul(FIVE_POW_27_U128) == s_lo;
            return Ok(u128_to_u256(if exact { q } else { q.wrapping_add(1) }));
        }
        if s_hi < (1u128 << 61) {
            let rem_add = s_hi.wrapping_mul(R_2_128_MOD_5POW27);
            let (s, carry) = s_lo.overflowing_add(rem_add);
            let (q_hi, rem) = if carry {
                (
                    s_hi.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW27),
                    s.wrapping_add(R_2_128_MOD_5POW27),
                )
            } else {
                (s_hi.wrapping_mul(Q_2_128_DIV_5POW27), s)
            };
            let q_rem = rem / FIVE_POW_27_U128;
            let q = q_hi.wrapping_add(q_rem);
            let exact = low_rem == 0 && q_rem.wrapping_mul(FIVE_POW_27_U128) == rem;
            return Ok(u128_to_u256(if exact { q } else { q.wrapping_add(1) }));
        }
        return mul_ray_wide_u128_cold(s_hi, s_lo, low_rem, Rounding::Up);
    }
    mul_div_u256_fallback(a, b, ray_u256(), Rounding::Up)
}

/// Floor-rounded `a * b / 1e27`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_ray_down(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_ray_down_inner(a, b).map_err(math_err)
}

/// Ceiling-rounded `ceil(a * b / 1e27)`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn mul_ray_up(a: U256, b: U256) -> Result<U256, ProtocolError> {
    mul_ray_up_inner(a, b).map_err(math_err)
}

/// Exact integer `floor(sqrt(n))` over `U256` using a zero-division certified inverse-sqrt
/// pipeline (`u64::isqrt` for `<= 64` bits, `Q2.126` Newton for `65..=128` bits, and coupled
/// `Q0.192` Newton for `129..=256` bits).
#[must_use]
#[inline]
pub fn isqrt_u256(n: U256) -> U256 {
    u128_to_u256(isqrt_u256_certified(n).0)
}

/// Splits a `u128` into little-endian `(lo, hi)` `u64` limbs without `as` casts, panics, or
/// `to_le_bytes()` byte-swizzling across PHI nodes.
#[expect(
    clippy::inline_always,
    reason = "zero-cost register split in hot inner loops"
)]
#[inline(always)]
fn split_u128(v: u128) -> (u64, u64) {
    let lo = u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(v >> 64).unwrap_or(0);
    (lo, hi)
}

/// Packs little-endian `(lo, hi)` `u64` limbs into a `u128` without `as` casts or byte-packing.
#[expect(
    clippy::inline_always,
    reason = "zero-cost register join without `as` casts"
)]
#[inline(always)]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Converts a `U256` to `Some(u128)` when its upper two 64-bit limbs are zero.
#[expect(
    clippy::inline_always,
    reason = "zero-cost fast-path guard for u128 arithmetic"
)]
#[inline(always)]
pub(crate) fn u256_to_u128_opt(x: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *x.as_limbs();
    if (l2 | l3) == 0 {
        Some(u128_from_limbs(l0, l1))
    } else {
        None
    }
}

/// Converts a `u128` into a `U256` without branches, `as` casts, or byte-swizzling.
#[expect(
    clippy::inline_always,
    reason = "zero-cost u128-to-U256 widening on hot paths"
)]
#[inline(always)]
pub(crate) fn u128_to_u256(v: u128) -> U256 {
    let (lo, hi) = split_u128(v);
    U256::from_limbs([lo, hi, 0, 0])
}

/// Converts an `i128` into an `I256` preserving two's-complement sign extension.
#[expect(
    clippy::inline_always,
    reason = "zero-cost i128-to-I256 sign extension"
)]
#[inline(always)]
fn i128_to_i256(v: i128) -> I256 {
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
fn i256_to_i128_opt(x: I256) -> Option<i128> {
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

/// Exact `floor((a * b) / 10^24)` via `10^24 = 2^24 * 5^24` for any `a * b < 10^24 * 2^128`
/// (i.e., every `(a, b)` whose quotient fits in `u128`, covering all `a, b < 2^103`).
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

/// Exact `floor(x * 2^128 / 10^24)` for any `x < 10^24` (zero overflow, single `div_5pow24_u128`).
#[expect(
    clippy::inline_always,
    reason = "single-pass Q128 scale setup for ln/exp certified series"
)]
#[inline(always)]
const fn mul_2pow128_div_e24(x: u128) -> u128 {
    let hi = x >> 24;
    let lo = x << 104;
    let rem_add = hi.wrapping_mul(R_2_128_MOD_5POW24);
    let (s, carry) = lo.overflowing_add(rem_add);
    let (q_hi, rem) = if carry {
        (
            hi.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW24),
            s.wrapping_add(R_2_128_MOD_5POW24),
        )
    } else {
        (hi.wrapping_mul(Q_2_128_DIV_5POW24), s)
    };
    q_hi.wrapping_add(div_5pow24_u128(rem))
}

#[cold]
#[inline(never)]
fn mul_div_e24_div_n_cold(term: u128, x: u128, div_n: u64) -> u128 {
    mul_div_e24_u128(term, x) / u128::from(div_n)
}

/// Certified bit-exact `floor(term * x / (div_n * 10^24))` using precomputed
/// `x_q128 = floor(x * 2^128 / (div_n * 10^24))`.
///
/// Miss rate is `term / 2^128 <= 2^-49`; on the rare boundary miss, falls back to exact wide
/// [`mul_div_e24_u128`] (handling products `>= 2^152` without truncation).
#[expect(
    clippy::inline_always,
    reason = "certified Q128 series step replacing division with a single wide_mul"
)]
#[inline(always)]
fn mul_q128_certified(term: u128, x_q128: u128, x: u128, div_n: u64) -> u128 {
    let (hi, lo) = wide_mul_u128(term, x_q128);
    if lo <= u128::MAX.wrapping_sub(term) {
        hi
    } else {
        mul_div_e24_div_n_cold(term, x, div_n)
    }
}

#[cold]
#[inline(never)]
fn mul_div_e24_u64_div_n_cold(t: u64, x_lo: u64, x_hi: u64, div_n: u64) -> u64 {
    let q = mul_div_e24_u128(u128::from(t), u128_from_limbs(x_lo, x_hi)) / u128::from(div_n);
    split_u128(q).0
}

/// Two-`mulq` certified bit-exact `floor(t * x / (div_n * 10^24))` for `t: u64`.
#[expect(
    clippy::inline_always,
    reason = "two-mulq certified u64*Q128 series step"
)]
#[inline(always)]
fn mul_u64_q128_certified(t: u64, x_q128: u128, x_lo: u64, x_hi: u64, div_n: u64) -> u64 {
    let (scale_lo, scale_hi) = split_u128(x_q128);
    let t128 = u128::from(t);
    let p0 = t128.wrapping_mul(u128::from(scale_lo));
    let (p0_lo, p0_hi) = split_u128(p0);
    let p1 = t128
        .wrapping_mul(u128::from(scale_hi))
        .wrapping_add(u128::from(p0_hi));
    let (p1_lo, hi) = split_u128(p1);
    let lo = u128_from_limbs(p0_lo, p1_lo);
    if lo <= u128::MAX.wrapping_sub(t128) {
        hi
    } else {
        mul_div_e24_u64_div_n_cold(t, x_lo, x_hi, div_n)
    }
}

/// Single-`mulq` certified bit-exact `floor(t * x / (div_n * 10^24))` for `t: u64 << 2^64`.
#[expect(
    clippy::inline_always,
    reason = "single-mulq certified Q64 tail series step"
)]
#[inline(always)]
fn mul_u64_q64_certified(t: u64, x_q64: u64, x_lo: u64, x_hi: u64, div_n: u64) -> u64 {
    let (p_lo, p_hi) = split_u128(u128::from(t).wrapping_mul(u128::from(x_q64)));
    if p_lo <= u64::MAX.wrapping_sub(t) {
        p_hi
    } else {
        mul_div_e24_u64_div_n_cold(t, x_lo, x_hi, div_n)
    }
}

/// O(1) `bit_len()` range reduction promoting `x_wad` (`1e18`) into `(m, k)` where `m` is in
/// `[inv_sqrt2, sqrt2]` at `1e24` precision (`< 2^81`) and `x_wad * 1e6 ≈ m * 2^k`.
#[inline]
fn reduce_ln_mantissa_e24_inner(x_wad: U256) -> Result<(u128, i32), KernelMathError> {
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
                k = i32::from(u8::try_from(shift).unwrap_or(0));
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
                k = i32::from(u8::try_from(shift).unwrap_or(0)).wrapping_neg();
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

/// Exact `U256` fallback for [`reduce_ln_mantissa_e24_inner`] when `x_wad > 2^106`.
#[cold]
#[inline(never)]
fn reduce_ln_mantissa_e24_u256(x_wad: U256) -> Result<(u128, i32), KernelMathError> {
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
        k = i32::try_from(pre_shift).map_err(|_| KernelMathError::Overflow)?;
    }
    let mut m = val
        .checked_mul(U256::from(E24_TO_WAD_DIV))
        .ok_or(KernelMathError::Overflow)?;

    // O(1) bit_len() range reduction of m into [inv_sqrt2, sqrt2] (sqrt2 has 81 bits, inv_sqrt2 80).
    if m > sqrt2 {
        let bits = m.bit_len();
        if bits > 81 {
            let shift = bits - 81;
            let half = U256::ONE << (shift - 1);
            m = m.checked_add(half).ok_or(KernelMathError::Overflow)? >> shift;
            let delta_k = i32::try_from(shift).map_err(|_| KernelMathError::Overflow)?;
            k = k.checked_add(delta_k).ok_or(KernelMathError::Overflow)?;
        }
        if m > sqrt2 {
            m = m.checked_add(U256::ONE).ok_or(KernelMathError::Overflow)? >> 1;
            k = k.checked_add(1).ok_or(KernelMathError::Overflow)?;
        }
    } else if m < inv_sqrt2 {
        let bits = m.bit_len();
        if bits < 80 {
            let shift = 80 - bits;
            m <<= shift;
            let delta_k = i32::try_from(shift).map_err(|_| KernelMathError::Underflow)?;
            k = k.checked_sub(delta_k).ok_or(KernelMathError::Underflow)?;
        }
        if m < inv_sqrt2 {
            m <<= 1;
            k = k.checked_sub(1).ok_or(KernelMathError::Underflow)?;
        }
    }
    let m_u128 = u256_to_u128_opt(m).ok_or(KernelMathError::Overflow)?;
    Ok((m_u128, k))
}

/// Core `KernelMathError` implementation of `ln(x_wad / 1e18) * 1e24`.
#[inline]
fn ln_wad_to_e24_inner(x_wad: U256) -> Result<i128, KernelMathError> {
    if x_wad.is_zero() {
        return Err(KernelMathError::InvalidInput);
    }

    let (m, k) = reduce_ln_mantissa_e24_inner(x_wad)?;
    let k_ln2 = i128::from(k).wrapping_mul(LN2_E24_I128);
    if m == SCALE_E24_U128 {
        return Ok(k_ln2);
    }

    // Compute |z| = |m - 1| / (m + 1) in 1e24 precision (|z| <= 1.716e23 < 2^78).
    let z_neg = m < SCALE_E24_U128;
    let num = m.abs_diff(SCALE_E24_U128);
    let den = m.wrapping_add(SCALE_E24_U128);
    let (z_hi, z_lo) = wide_mul_u128(num, SCALE_E24_U128);
    let (z, _) = div_u256_by_u128_fast(z_hi, z_lo, den);
    let z2 = mul_div_e24_u128(z, z);

    // Precompute exact Q128/Q64 scale once so all odd series terms are pure multiplies.
    let z2_q128 = mul_2pow128_div_e24(z2);
    let (_, z2_q64) = split_u128(z2_q128);
    let (sq_lo, sq_hi) = split_u128(z2);

    // Sum odd terms z^(2j+1) / (2j+1) for j = 0..=11 (all positive; sign applied at end).
    let mut sum = z;
    'ln_series: {
        let term = mul_q128_certified(z, z2_q128, z2, 1);
        if term == 0 {
            break 'ln_series;
        }
        sum = sum.wrapping_add(div_3_u128_small(term));

        let term = mul_q128_certified(term, z2_q128, z2, 1);
        if term == 0 {
            break 'ln_series;
        }
        sum = sum.wrapping_add(div_5_u128_small(term));

        let term = mul_q128_certified(term, z2_q128, z2, 1);
        if term == 0 {
            break 'ln_series;
        }
        let (t64_3, _) = split_u128(term);
        sum = sum.wrapping_add(u128::from(t64_3 / 7));

        // j = 4: t64_3 <= 4.4e18 -> use 2-mulq Q128 (0% miss), leaving t64 <= 1.3e17.
        let mut t64 = mul_u64_q128_certified(t64_3, z2_q128, sq_lo, sq_hi, 1);
        if t64 == 0 {
            break 'ln_series;
        }
        sum = sum.wrapping_add(u128::from(t64 / 9));

        macro_rules! ln_u64_step {
            ($d:literal) => {
                t64 = mul_u64_q64_certified(t64, z2_q64, sq_lo, sq_hi, 1);
                if t64 == 0 {
                    break 'ln_series;
                }
                sum = sum.wrapping_add(u128::from(t64 / $d));
            };
        }
        ln_u64_step!(11);
        ln_u64_step!(13);
        ln_u64_step!(15);
        ln_u64_step!(17);
        ln_u64_step!(19);
        ln_u64_step!(21);
        ln_u64_step!(23);
    }

    let ln_m_mag = sum.wrapping_mul(2);
    let ln_m = ln_m_mag.cast_signed();
    let ln_m_signed = if z_neg { ln_m.wrapping_neg() } else { ln_m };
    Ok(ln_m_signed.wrapping_add(k_ln2))
}

/// Precomputed `round(exp((i - 74) * 2^72 / 10^24) * 2^127)` for `i in 0..149`.
const EXP_LUT_Q127: [u128; 149] = [
    119_961_812_575_014_851_245_999_832_299_369_910_640_u128,
    120_529_655_944_915_026_698_376_821_154_990_086_480_u128,
    121_100_187_220_956_483_190_548_007_902_172_507_091_u128,
    121_673_419_126_435_480_404_873_251_484_242_449_970_u128,
    122_249_364_444_874_438_909_856_679_117_122_319_620_u128,
    122_828_036_020_307_022_766_183_110_330_956_737_769_u128,
    123_409_446_757_564_571_581_085_052_196_318_399_040_u128,
    123_993_609_622_563_888_398_700_397_650_207_572_746_u128,
    124_580_537_642_596_389_844_317_167_987_495_642_754_u128,
    125_170_243_906_618_624_970_780_973_870_894_221_712_u128,
    125_762_741_565_544_169_285_864_004_119_986_127_517_u128,
    126_358_043_832_536_900_470_061_968_757_252_089_908_u128,
    126_956_163_983_305_662_325_098_206_228_355_852_218_u128,
    127_557_115_356_400_323_524_372_801_524_519_679_331_u128,
    128_160_911_353_509_237_767_699_742_518_586_422_532_u128,
    128_767_565_439_758_111_973_927_559_853_318_889_672_u128,
    129_377_091_144_010_289_176_439_248_144_138_795_856_u128,
    129_989_502_059_168_452_818_076_253_331_415_914_182_u128,
    130_604_811_842_477_759_173_729_636_306_812_697_416_u128,
    131_223_034_215_830_404_660_689_893_341_659_792_393_u128,
    131_844_182_966_071_634_828_846_039_606_596_788_032_u128,
    132_468_271_945_307_201_854_975_156_796_436_562_551_u128,
    133_095_315_071_212_277_397_666_386_545_954_100_701_u128,
    133_725_326_327_341_827_701_879_038_318_481_346_639_u128,
    134_358_319_763_442_457_874_743_797_557_159_569_273_u128,
    134_994_309_495_765_732_286_979_694_321_883_215_867_u128,
    135_633_309_707_382_978_087_218_255_049_077_464_346_u128,
    136_275_334_648_501_578_849_600_844_580_782_776_018_u128,
    136_920_398_636_782_765_408_246_349_803_326_119_347_u128,
    137_568_516_057_660_910_965_574_801_194_796_722_872_u128,
    138_219_701_364_664_337_595_019_018_893_201_564_458_u128,
    138_873_969_079_737_641_292_361_653_676_675_370_696_u128,
    139_531_333_793_565_542_763_799_822_147_803_964_676_u128,
    140_191_810_165_898_271_172_864_664_648_312_350_185_u128,
    140_855_412_925_878_488_102_509_342_785_217_479_285_u128,
    141_522_156_872_369_759_023_027_003_303_942_828_685_u128,
    142_192_056_874_286_579_590_970_832_385_477_054_094_u128,
    142_865_127_870_925_964_138_922_278_886_900_309_217_u128,
    143_541_384_872_300_603_750_791_609_843_959_363_802_u128,
    144_220_842_959_473_601_352_337_953_627_542_565_221_u128,
    144_903_517_284_894_791_281_764_666_087_146_021_635_u128,
    145_589_423_072_738_650_840_581_007_112_960_998_067_u128,
    146_278_575_619_243_811_360_423_527_305_737_327_504_u128,
    146_970_990_293_054_176_357_201_028_591_809_684_842_u128,
    147_666_682_535_561_654_379_766_274_139_023_248_685_u128,
    148_365_667_861_250_514_196_326_581_062_602_157_475_u128,
    149_067_961_858_043_369_997_984_837_186_360_789_795_u128,
    149_773_580_187_648_804_335_153_147_373_317_924_197_u128,
    150_482_538_585_910_636_539_104_046_309_144_971_968_u128,
    151_194_852_863_158_844_417_619_827_597_601_584_320_u128,
    151_910_538_904_562_147_050_569_851_950_220_688_495_u128,
    152_629_612_670_482_256_548_289_532_337_681_546_747_u128,
    153_352_090_196_829_806_672_853_877_324_216_400_123_u128,
    154_077_987_595_421_966_259_733_835_446_100_626_475_u128,
    154_807_321_054_341_745_414_896_057_366_759_442_828_u128,
    155_540_106_838_299_002_500_156_916_537_779_363_728_u128,
    156_276_361_288_993_159_957_530_545_076_830_934_965_u128,
    157_016_100_825_477_637_061_419_095_384_853_573_096_u128,
    157_759_341_944_526_007_725_782_279_514_321_364_973_u128,
    158_506_101_220_999_891_531_893_321_339_285_250_295_u128,
    159_256_395_308_218_586_180_940_639_079_286_080_478_u128,
    160_010_240_938_330_449_614_569_719_667_229_836_421_u128,
    160_767_654_922_686_040_085_478_617_880_169_975_225_u128,
    161_528_654_152_213_022_499_384_182_225_409_293_010_u128,
    162_293_255_597_792_849_389_065_350_565_074_435_230_u128,
    163_061_476_310_639_224_920_765_549_781_389_588_523_u128,
    163_833_333_422_678_360_372_999_258_001_330_271_993_u128,
    164_608_844_146_931_029_567_759_031_759_892_809_319_u128,
    165_388_025_777_896_432_774_259_654_930_035_429_426_u128,
    166_170_895_691_937_877_645_686_426_445_913_316_787_u128,
    166_957_471_347_670_285_789_935_869_193_100_302_464_u128,
    167_747_770_286_349_533_616_050_216_591_157_229_411_u128,
    168_541_810_132_263_636_138_952_824_283_751_543_237_u128,
    169_339_608_593_125_782_466_191_074_210_869_416_034_u128,
    170_141_183_460_469_231_731_687_303_715_884_105_728_u128,
    170_946_552_610_044_078_282_987_724_125_263_795_527_u128,
    171_755_734_002_215_894_970_185_116_677_484_989_580_u128,
    172_568_745_682_366_263_426_574_238_396_918_173_356_u128,
    173_385_605_781_295_200_273_180_270_535_145_166_145_u128,
    174_206_332_515_625_488_221_581_235_984_675_997_391_u128,
    175_030_944_188_208_921_091_926_042_498_858_276_047_u128,
    175_859_459_188_534_471_805_731_622_980_619_589_251_u128,
    176_691_895_993_138_392_455_926_494_369_590_541_655_u128,
    177_528_273_166_016_255_599_694_899_105_717_826_434_u128,
    178_368_609_359_036_945_962_966_488_648_173_733_298_u128,
    179_212_923_312_358_611_788_892_222_499_994_778_409_u128,
    180_061_233_854_846_585_106_348_758_620_074_815_735_u128,
    180_913_559_904_493_280_238_422_076_575_008_797_839_u128,
    181_769_920_468_840_079_914_937_382_487_152_547_081_u128,
    182_630_334_645_401_218_397_427_478_600_497_019_857_u128,
    183_494_821_622_089_671_069_466_728_597_903_580_543_u128,
    184_363_400_677_645_059_990_043_505_826_290_172_994_u128,
    185_236_091_182_063_584_952_601_573_186_055_197_823_u128,
    186_112_912_597_029_989_637_551_213_206_365_560_236_u128,
    186_993_884_476_351_572_491_435_112_093_696_430_304_u128,
    187_879_026_466_394_252_011_533_014_410_225_295_481_u128,
    188_768_358_306_520_696_160_504_022_405_208_973_621_u128,
    189_661_899_829_530_525_681_697_137_593_668_565_715_u128,
    190_559_670_962_102_601_132_010_258_496_219_993_540_u128,
    191_461_691_725_239_403_495_646_388_924_542_611_632_u128,
    192_367_982_234_713_518_288_804_312_103_782_014_517_u128,
    193_278_562_701_516_233_112_250_488_456_432_943_897_u128,
    194_193_453_432_308_258_655_850_485_150_751_620_740_u128,
    195_112_674_829_872_583_206_492_894_611_150_759_162_u128,
    196_036_247_393_569_470_758_417_503_144_260_931_617_u128,
    196_964_191_719_793_612_872_763_490_697_154_565_410_u128,
    197_896_528_502_433_444_481_183_744_600_871_257_299_u128,
    198_833_278_533_332_633_876_629_025_076_368_913_738_u128,
    199_774_462_702_753_757_182_891_804_475_020_770_062_u128,
    200_720_101_999_844_167_643_215_196_969_602_359_291_u128,
    201_670_217_513_104_070_117_218_587_100_449_518_410_u128,
    202_624_830_430_856_811_224_569_445_753_696_333_914_u128,
    203_583_962_041_721_395_623_241_487_509_633_773_953_u128,
    204_547_633_735_087_238_959_843_875_745_971_697_506_u128,
    205_515_867_001_591_168_079_385_728_525_711_032_205_u128,
    206_488_683_433_596_679_131_955_831_495_566_708_046_u128,
    207_466_104_725_675_464_264_150_341_386_914_786_244_u128,
    208_448_152_675_091_217_633_672_488_155_844_089_800_u128,
    209_434_849_182_285_731_536_358_983_546_175_830_019_u128,
    210_426_216_251_367_293_485_959_152_473_864_167_374_u128,
    211_422_275_990_601_395_138_305_860_043_363_294_887_u128,
    212_423_050_612_903_764_003_073_255_537_865_492_844_u128,
    213_428_562_436_335_728_938_116_345_113_988_006_520_u128,
    214_438_833_884_601_930_473_432_592_358_048_267_676_u128,
    215_453_887_487_550_387_064_077_290_974_137_467_023_u128,
    216_473_745_881_674_928_423_903_522_816_372_544_432_u128,
    217_498_431_810_620_007_144_785_278_911_543_153_659_u128,
    218_527_968_125_687_899_859_019_958_252_545_034_575_u128,
    219_562_377_786_348_309_255_895_151_758_534_222_104_u128,
    220_601_683_860_750_378_316_945_555_274_412_096_455_u128,
    221_645_909_526_237_128_188_220_229_825_060_421_695_u128,
    222_695_078_069_862_331_161_929_439_205_552_997_096_u128,
    223_749_212_888_909_830_294_145_149_712_858_197_043_u128,
    224_808_337_491_415_317_239_791_185_448_293_340_829_u128,
    225_872_475_496_690_579_940_979_211_916_680_520_748_u128,
    226_941_650_635_850_231_859_826_393_150_906_406_164_u128,
    228_015_886_752_340_934_502_230_961_619_430_436_990_u128,
    229_095_207_802_473_125_034_684_289_863_536_652_624_u128,
    230_179_637_855_955_260_852_063_598_136_921_394_933_u128,
    231_269_201_096_430_593_010_479_419_128_159_235_167_u128,
    232_363_921_822_016_480_495_647_620_879_552_736_217_u128,
    233_463_824_445_846_257_353_918_419_941_876_028_341_u128,
    234_568_933_496_613_664_770_025_662_244_810_512_970_u128,
    235_679_273_619_119_860_232_819_978_720_080_837_251_u128,
    236_794_869_574_823_015_987_720_512_000_775_918_538_u128,
    237_915_746_242_390_519_032_363_041_186_583_513_508_u128,
    239_041_928_618_253_784_969_938_791_427_914_659_591_u128,
    240_173_441_817_165_698_093_009_297_754_837_180_735_u128,
    241_310_311_072_760_690_129_149_698_096_373_175_369_u128,
];

/// Precomputed `(round(ln(m_i / 10^24) * 10^24), round(10^24 * 2^127 / m_i), err_bound)`
/// for `m_i = INV_SQRT2_E24 + i * 2^72 + 2^71` (`i in 0..150`).
const LN_LUT: [(i128, u128, u16); 150] = [
    (
        -343_239_935_722_814_397_415_363_i128,
        239_815_174_174_422_018_920_729_903_979_092_226_214_u128,
        6117_u16,
    ),
    (
        -336_605_782_262_842_401_840_858_i128,
        238_229_469_227_730_155_741_208_991_148_262_867_033_u128,
        3847_u16,
    ),
    (
        -330_015_350_895_231_402_119_960_i128,
        236_664_596_518_162_843_446_959_943_524_079_880_748_u128,
        2422_u16,
    ),
    (
        -323_468_069_094_131_160_254_259_i128,
        235_120_148_198_740_556_945_044_104_875_906_202_120_u128,
        1534_u16,
    ),
    (
        -316_963_375_506_126_858_673_319_i128,
        233_595_726_999_724_153_235_667_305_006_673_712_412_u128,
        984_u16,
    ),
    (
        -310_500_719_661_420_592_842_345_i128,
        232_090_945_887_931_594_661_101_611_194_887_056_102_u128,
        645_u16,
    ),
    (
        -304_079_561_694_285_772_614_018_i128,
        230_605_427_739_138_108_615_291_779_151_635_606_883_u128,
        438_u16,
    ),
    (
        -297_699_372_072_439_447_436_833_i128,
        229_138_805_022_977_320_165_271_274_890_415_987_884_u128,
        313_u16,
    ),
    (
        -291_359_631_334_993_324_496_341_i128,
        227_690_719_499_790_341_933_971_513_027_259_258_881_u128,
        237_u16,
    ),
    (
        -285_059_829_838_659_208_833_422_i128,
        226_260_821_928_897_589_097_417_607_387_561_765_141_u128,
        192_u16,
    ),
    (
        -278_799_467_511_898_805_192_692_i128,
        224_848_771_787_794_310_329_348_645_067_230_654_513_u128,
        165_u16,
    ),
    (
        -272_578_053_616_721_324_758_779_i128,
        223_454_237_001_795_584_768_215_056_085_698_971_335_u128,
        150_u16,
    ),
    (
        -266_395_106_517_845_175_398_571_i128,
        222_076_893_683_679_920_808_235_036_717_469_019_934_u128,
        141_u16,
    ),
    (
        -260_250_153_458_952_218_485_231_i128,
        220_716_425_882_902_688_870_807_197_329_227_775_208_u128,
        135_u16,
    ),
    (
        -254_142_730_345_774_683_519_836_i128,
        219_372_525_343_971_505_802_505_091_351_825_627_250_u128,
        132_u16,
    ),
    (
        -248_072_381_535_765_876_168_707_i128,
        218_044_891_273_595_436_452_185_303_293_014_234_559_u128,
        131_u16,
    ),
    (
        -242_038_659_634_116_326_612_579_i128,
        216_733_230_116_238_556_734_399_146_119_304_665_726_u128,
        130_u16,
    ),
    (
        -236_041_125_295_887_032_035_367_i128,
        215_437_255_337_726_096_020_140_622_867_776_163_089_u128,
        129_u16,
    ),
    (
        -230_079_347_034_040_976_727_475_i128,
        214_156_687_216_568_104_759_738_888_856_619_783_502_u128,
        129_u16,
    ),
    (
        -224_152_901_033_163_191_099_317_i128,
        212_891_252_642_681_431_703_474_903_160_590_652_697_u128,
        129_u16,
    ),
    (
        -218_261_370_968_668_260_853_315_i128,
        211_640_684_923_205_796_200_409_313_991_761_778_280_u128,
        129_u16,
    ),
    (
        -212_404_347_831_302_442_201_891_i128,
        210_404_723_595_123_953_725_148_299_041_346_581_215_u128,
        129_u16,
    ),
    (
        -206_581_429_756_755_399_586_436_i128,
        209_183_114_244_409_422_782_983_764_116_691_327_915_u128,
        129_u16,
    ),
    (
        -200_792_221_860_204_078_859_692_i128,
        207_975_608_331_438_011_546_436_576_472_540_848_322_u128,
        129_u16,
    ),
    (
        -195_036_336_075_618_380_201_287_i128,
        206_781_963_022_411_493_144_586_494_063_489_928_314_u128,
        129_u16,
    ),
    (
        -189_313_390_999_665_118_923_778_i128,
        205_601_941_026_553_267_103_378_990_642_786_193_922_u128,
        129_u16,
    ),
    (
        -183_623_011_740_053_275_563_278_i128,
        204_435_310_438_846_746_313_524_351_630_892_545_892_u128,
        129_u16,
    ),
    (
        -177_964_829_768_169_755_054_334_i128,
        203_281_844_588_097_557_185_371_339_736_654_143_423_u128,
        129_u16,
    ),
    (
        -172_338_482_775_860_813_292_989_i128,
        202_141_321_890_110_466_397_000_657_501_400_619_151_u128,
        129_u16,
    ),
    (
        -166_743_614_536_219_982_089_407_i128,
        201_013_525_705_781_280_006_306_476_311_127_009_005_u128,
        129_u16,
    ),
    (
        -161_179_874_768_248_743_712_133_i128,
        199_898_244_203_912_827_054_304_590_712_779_046_790_u128,
        129_u16,
    ),
    (
        -155_646_919_005_261_386_504_009_i128,
        198_795_270_228_572_565_848_143_159_635_615_358_109_u128,
        129_u16,
    ),
    (
        -150_144_408_466_910_425_286_622_i128,
        197_704_401_170_817_361_039_054_727_620_215_284_820_u128,
        129_u16,
    ),
    (
        -144_672_009_934_713_705_697_717_i128,
        196_625_438_844_618_596_113_116_471_310_808_923_272_u128,
        129_u16,
    ),
    (
        -139_229_395_630_968_840_844_555_i128,
        195_558_189_366_828_030_345_573_029_307_678_767_965_u128,
        129_u16,
    ),
    (
        -133_816_243_100_944_961_751_089_i128,
        194_502_463_041_031_701_718_911_317_362_329_199_125_u128,
        129_u16,
    ),
    (
        -128_432_235_098_245_909_532_752_i128,
        193_458_074_245_145_736_670_752_406_867_621_796_694_u128,
        129_u16,
    ),
    (
        -123_077_059_473_242_966_045_038_i128,
        192_424_841_322_614_171_609_475_881_443_720_262_375_u128,
        129_u16,
    ),
    (
        -117_750_409_064_479_019_437_395_i128,
        191_402_586_477_074_836_663_277_378_107_650_559_116_u128,
        129_u16,
    ),
    (
        -112_451_981_592_949_699_667_327_i128,
        190_391_135_670_365_014_888_389_300_636_944_128_809_u128,
        129_u16,
    ),
    (
        -107_181_479_559_170_504_231_076_i128,
        189_390_318_523_743_985_018_543_316_935_371_321_582_u128,
        129_u16,
    ),
    (
        -101_938_610_142_942_273_386_390_i128,
        188_399_968_222_214_696_799_505_368_422_454_797_437_u128,
        129_u16,
    ),
    (
        -96_723_085_105_730_573_841_447_i128,
        187_419_921_421_831_728_227_133_907_346_428_851_503_u128,
        129_u16,
    ),
    (
        -91_534_620_695_577_616_768_035_i128,
        186_450_018_159_887_346_050_525_400_771_441_135_322_u128,
        129_u16,
    ),
    (
        -86_372_937_554_468_276_236_475_i128,
        185_490_101_767_871_946_463_653_415_075_310_776_853_u128,
        129_u16,
    ),
    (
        -81_237_760_628_074_593_617_845_i128,
        184_540_018_787_109_403_077_680_797_102_112_907_324_u128,
        129_u16,
    ),
    (
        -76_128_819_077_805_857_709_887_i128,
        183_599_618_886_971_904_508_480_921_322_596_763_380_u128,
        129_u16,
    ),
    (
        -71_045_846_195_093_944_588_418_i128,
        182_668_754_785_582_734_112_761_999_724_986_674_728_u128,
        129_u16,
    ),
    (
        -65_988_579_317_846_090_471_388_i128,
        181_747_282_172_919_138_896_068_132_547_171_610_565_u128,
        129_u16,
    ),
    (
        -60_956_759_748_999_659_961_169_i128,
        180_835_059_636_230_962_215_984_071_479_304_444_344_u128,
        129_u16,
    ),
    (
        -55_950_132_677_115_765_417_731_i128,
        179_931_948_587_694_083_948_767_099_776_818_522_709_u128,
        129_u16,
    ),
    (
        -50_968_447_098_950_795_201_382_i128,
        179_037_813_194_220_930_156_446_550_400_243_027_543_u128,
        129_u16,
    ),
    (
        -46_011_455_743_947_023_186_529_i128,
        178_152_520_309_353_389_434_688_174_707_249_724_113_u128,
        129_u16,
    ),
    (
        -41_078_915_000_585_503_163_978_i128,
        177_275_939_407_166_412_086_681_215_620_010_730_168_u128,
        129_u16,
    ),
    (
        -36_170_584_844_546_403_205_092_i128,
        176_407_942_518_113_377_722_673_970_536_175_098_286_u128,
        129_u16,
    ),
    (
        -31_286_228_768_623_810_262_769_i128,
        175_548_404_166_747_003_138_893_847_567_196_548_936_u128,
        129_u16,
    ),
    (
        -26_425_613_714_343_837_567_636_i128,
        174_697_201_311_252_131_357_200_861_204_364_633_711_u128,
        129_u16,
    ),
    (
        -21_588_510_005_236_599_917_542_i128,
        173_854_213_284_729_200_164_614_436_215_843_246_184_u128,
        129_u16,
    ),
    (
        -16_774_691_281_714_287_775_968_i128,
        173_019_321_738_169_539_737_685_037_246_969_880_362_u128,
        129_u16,
    ),
    (
        -11_983_934_437_509_173_067_326_i128,
        172_192_410_585_065_899_046_742_125_473_782_575_814_u128,
        129_u16,
    ),
    (
        -7_216_019_557_626_920_423_973_i128,
        171_373_365_947_603_754_519_928_413_391_763_897_664_u128,
        129_u16,
    ),
    (
        -2_470_729_857_772_060_010_848_i128,
        170_562_076_104_381_016_466_708_251_782_384_884_343_u128,
        129_u16,
    ),
    (
        2_252_148_374_796_095_584_605_i128,
        169_758_431_439_605_723_338_950_925_213_718_283_532_u128,
        129_u16,
    ),
    (
        6_952_825_839_017_435_187_524_i128,
        168_962_324_393_723_205_145_428_625_649_546_738_542_u128,
        129_u16,
    ),
    (
        11_631_510_276_433_957_045_045_i128,
        168_173_649_415_426_009_122_773_595_684_309_989_582_u128,
        129_u16,
    ),
    (
        16_288_406_526_279_352_345_866_i128,
        167_392_302_915_001_616_793_936_599_564_458_943_499_u128,
        129_u16,
    ),
    (
        20_923_716_579_291_790_646_134_i128,
        166_618_183_218_974_645_317_527_343_797_475_879_741_u128,
        129_u16,
    ),
    (
        25_537_639_630_285_253_873_002_i128,
        165_851_190_526_001_820_874_238_064_662_786_630_020_u128,
        129_u16,
    ),
    (
        30_130_372_129_513_629_198_345_i128,
        165_091_226_863_979_540_908_343_994_829_190_941_267_u128,
        129_u16,
    ),
    (
        34_702_107_832_860_676_258_600_i128,
        164_338_196_048_325_308_343_053_527_286_111_156_334_u128,
        129_u16,
    ),
    (
        39_253_037_850_887_929_240_212_i128,
        163_592_003_641_395_727_268_421_111_349_219_765_032_u128,
        129_u16,
    ),
    (
        43_783_350_696_771_577_628_512_i128,
        162_852_556_913_005_098_768_098_982_357_849_115_120_u128,
        129_u16,
    ),
    (
        48_293_232_333_158_389_379_007_i128,
        162_119_764_802_009_950_080_790_749_346_188_140_562_u128,
        129_u16,
    ),
    (
        52_782_866_217_969_795_431_866_i128,
        161_393_537_878_926_072_631_427_328_893_724_802_466_u128,
        129_u16,
    ),
    (
        57_252_433_349_182_343_436_779_i128,
        160_673_788_309_545_836_943_294_708_325_464_367_227_u128,
        129_u16,
    ),
    (
        61_702_112_308_611_849_933_349_i128,
        159_960_429_819_524_697_269_415_644_735_959_877_786_u128,
        129_u16,
    ),
    (
        66_132_079_304_727_732_748_740_i128,
        159_253_377_659_906_898_065_596_091_567_967_161_429_u128,
        129_u16,
    ),
    (
        70_542_508_214_523_187_793_342_i128,
        158_552_548_573_561_450_172_908_962_317_700_348_766_u128,
        129_u16,
    ),
    (
        74_933_570_624_466_085_575_079_i128,
        157_857_860_762_500_458_691_625_029_529_047_036_738_u128,
        129_u16,
    ),
    (
        79_305_435_870_554_701_483_464_i128,
        157_169_233_856_052_858_827_797_256_073_321_404_950_u128,
        129_u16,
    ),
    (
        83_658_271_077_501_659_134_830_i128,
        156_486_588_879_867_552_207_177_327_894_426_652_141_u128,
        129_u16,
    ),
    (
        87_992_241_197_068_756_786_193_i128,
        155_809_848_225_720_835_925_943_786_504_629_129_667_u128,
        129_u16,
    ),
    (
        92_307_509_045_574_662_027_563_i128,
        155_138_935_622_103_881_512_888_390_608_090_345_304_u128,
        129_u16,
    ),
    (
        96_604_235_340_596_798_704_239_i128,
        154_473_776_105_566_852_508_279_690_736_351_918_659_u128,
        129_u16,
    ),
    (
        100_882_578_736_888_111_395_431_i128,
        153_814_295_992_797_048_945_429_926_021_369_616_314_u128,
        129_u16,
    ),
    (
        105_142_695_861_528_775_915_453_i128,
        153_160_422_853_409_236_010_235_563_429_291_124_817_u128,
        129_u16,
    ),
    (
        109_384_741_348_332_328_377_987_i128,
        152_512_085_483_427_053_846_602_530_565_716_345_182_u128,
        129_u16,
    ),
    (
        113_608_867_871_525_109_576_483_i128,
        151_869_213_879_435_117_106_619_985_562_654_046_684_u128,
        129_u16,
    ),
    (
        117_815_226_178_717_365_022_304_i128,
        151_231_739_213_382_097_591_507_400_072_846_895_953_u128,
        129_u16,
    ),
    (
        122_003_965_123_183_803_216_343_i128,
        150_599_593_808_015_742_316_465_500_534_632_025_791_u128,
        129_u16,
    ),
    (
        126_175_231_695_470_894_909_397_i128,
        149_972_711_112_931_413_631_894_845_562_317_050_953_u128,
        129_u16,
    ),
    (
        130_329_171_054_347_693_560_870_i128,
        149_351_025_681_216_348_668_394_596_202_182_156_971_u128,
        129_u16,
    ),
    (
        134_465_926_557_116_471_291_038_i128,
        148_734_473_146_672_423_320_434_063_116_243_047_636_u128,
        129_u16,
    ),
    (
        138_585_639_789_298_994_722_628_i128,
        148_122_990_201_600_772_176_336_921_034_543_938_228_u128,
        129_u16,
    ),
    (
        142_688_450_593_713_810_631_409_i128,
        147_516_514_575_132_161_130_959_598_884_295_167_581_u128,
        129_u16,
    ),
    (
        146_774_497_098_959_471_705_696_i128,
        146_914_985_012_087_534_732_954_925_112_716_139_044_u128,
        129_u16,
    ),
    (
        150_843_915_747_318_207_407_008_i128,
        146_318_341_252_353_666_433_556_962_033_182_034_100_u128,
        129_u16,
    ),
    (
        154_896_841_322_094_133_406_513_i128,
        145_726_524_010_759_327_595_008_819_876_524_055_726_u128,
        129_u16,
    ),
    (
        158_933_406_974_399_694_843_437_i128,
        145_139_474_957_437_861_126_274_303_201_103_941_992_u128,
        129_u16,
    ),
    (
        162_953_744_249_403_653_231_320_i128,
        144_557_136_698_662_498_650_962_109_652_224_255_312_u128,
        129_u16,
    ),
    (
        166_957_983_112_053_553_764_424_i128,
        143_979_452_758_141_196_855_697_807_695_538_469_911_u128,
        129_u16,
    ),
    (
        170_946_251_972_285_248_606_453_i128,
        143_406_367_558_758_189_765_057_587_800_818_831_019_u128,
        129_u16,
    ),
    (
        174_918_677_709_731_702_051_532_i128,
        142_837_826_404_749_859_761_899_004_545_763_773_549_u128,
        129_u16,
    ),
    (
        178_875_385_697_942_964_824_291_i128,
        142_273_775_464_302_921_812_814_629_104_803_328_485_u128,
        129_u16,
    ),
    (
        182_816_499_828_128_876_839_363_i128,
        141_714_161_752_563_293_135_150_292_026_667_885_750_u128,
        129_u16,
    ),
    (
        186_742_142_532_435_740_093_377_i128,
        141_158_933_115_044_384_997_761_502_549_537_334_884_u128,
        129_u16,
    ),
    (
        190_652_434_806_767_895_652_153_i128,
        140_608_038_211_423_905_002_301_996_698_994_979_373_u128,
        129_u16,
    ),
    (
        194_547_496_233_164_840_573_900_i128,
        140_061_426_499_718_597_542_988_548_829_671_263_964_u128,
        129_u16,
    ),
    (
        198_427_445_001_744_231_741_069_i128,
        139_519_048_220_826_677_666_909_634_192_001_056_851_u128,
        129_u16,
    ),
    (
        202_292_397_932_220_843_637_047_i128,
        138_980_854_383_428_029_710_269_054_224_748_205_097_u128,
        129_u16,
    ),
    (
        206_142_470_495_011_275_789_800_i128,
        138_446_796_749_232_547_305_421_610_153_756_199_775_u128,
        129_u16,
    ),
    (
        209_977_776_831_933_942_615_085_i128,
        137_916_827_818_567_286_057_710_130_724_513_795_415_u128,
        129_u16,
    ),
    (
        213_798_429_776_513_623_440_826_i128,
        137_390_900_816_293_384_780_938_766_940_808_464_773_u128,
        129_u16,
    ),
    (
        217_604_540_873_899_603_306_240_i128,
        136_868_969_678_043_986_040_047_291_713_703_005_027_u128,
        129_u16,
    ),
    (
        221_396_220_400_406_195_439_452_i128,
        136_350_989_036_774_652_247_420_678_358_875_123_090_u128,
        129_u16,
    ),
    (
        225_173_577_382_684_203_870_696_i128,
        135_836_914_209_618_030_048_241_307_336_287_326_225_u128,
        129_u16,
    ),
    (
        228_936_719_616_531_659_189_467_i128,
        135_326_701_185_034_763_548_748_266_714_344_134_805_u128,
        129_u16,
    ),
    (
        232_685_753_685_351_941_767_053_i128,
        134_820_306_610_252_896_413_661_394_948_748_652_889_u128,
        129_u16,
    ),
    (
        236_420_784_978_267_194_613_390_i128,
        134_317_687_778_988_234_296_503_631_329_616_638_911_u128,
        129_u16,
    ),
    (
        240_141_917_707_894_722_200_399_i128,
        133_818_802_619_438_362_767_548_224_815_766_708_902_u128,
        129_u16,
    ),
    (
        243_849_254_927_793_871_851_989_i128,
        133_323_609_682_543_232_154_913_908_963_508_084_280_u128,
        130_u16,
    ),
    (
        247_542_898_549_590_700_471_026_i128,
        132_832_068_130_505_429_789_607_394_332_684_470_624_u128,
        130_u16,
    ),
    (
        251_222_949_359_787_541_250_032_i128,
        132_344_137_725_563_462_308_645_966_768_513_204_262_u128,
        131_u16,
    ),
    (
        254_889_507_036_264_402_407_145_i128,
        131_859_778_819_011_566_174_749_938_669_524_416_141_u128,
        132_u16,
    ),
    (
        258_542_670_164_478_952_720_281_i128,
        131_378_952_340_459_753_659_294_654_559_700_539_803_u128,
        134_u16,
    ),
    (
        262_182_536_253_371_676_525_816_i128,
        130_901_619_787_327_984_440_369_713_919_363_976_155_u128,
        136_u16,
    ),
    (
        265_809_201_750_982_613_734_918_i128,
        130_427_743_214_568_529_913_741_166_489_557_479_000_u128,
        139_u16,
    ),
    (
        269_422_762_059_785_938_138_470_i128,
        129_957_285_224_610_768_516_201_697_535_299_669_114_u128,
        143_u16,
    ),
    (
        273_023_311_551_748_469_663_835_i128,
        129_490_208_957_522_816_024_677_239_818_429_292_266_u128,
        148_u16,
    ),
    (
        276_610_943_583_118_063_162_596_i128,
        129_026_478_081_384_555_118_856_159_000_873_319_766_u128,
        156_u16,
    ),
    (
        280_185_750_508_947_667_602_224_i128,
        128_566_056_782_866_783_670_554_698_024_644_223_802_u128,
        166_u16,
    ),
    (
        283_747_823_697_360_705_066_194_i128,
        128_108_909_758_011_351_432_612_835_936_509_115_197_u128,
        179_u16,
    ),
    (
        287_297_253_543_563_278_600_830_i128,
        127_655_002_203_207_300_219_775_644_086_463_469_665_u128,
        197_u16,
    ),
    (
        290_834_129_483_608_581_552_672_i128,
        127_204_299_806_358_163_472_870_875_088_430_593_385_u128,
        221_u16,
    ),
    (
        294_358_540_007_918_748_491_373_i128,
        126_756_768_738_235_717_438_213_395_704_339_446_897_u128,
        253_u16,
    ),
    (
        297_870_572_674_569_258_988_486_i128,
        126_312_375_644_015_608_232_851_244_600_134_843_436_u128,
        295_u16,
    ),
    (
        301_370_314_122_340_880_304_722_i128,
        125_871_087_634_990_406_953_310_039_121_716_786_952_u128,
        350_u16,
    ),
    (
        304_857_850_083_544_013_314_140_i128,
        125_432_872_280_455_768_865_430_000_545_389_835_995_u128,
        422_u16,
    ),
    (
        308_333_265_396_620_187_653_927_i128,
        124_997_697_599_765_492_724_744_815_347_643_668_739_u128,
        515_u16,
    ),
    (
        311_796_644_018_525_337_027_529_i128,
        124_565_532_054_551_392_554_358_526_162_776_685_456_u128,
        637_u16,
    ),
    (
        315_248_069_036_899_373_705_024_i128,
        124_136_344_541_104_006_879_101_702_090_387_051_918_u128,
        794_u16,
    ),
    (
        318_687_622_682_026_472_459_373_i128,
        123_710_104_382_910_279_604_697_596_491_662_416_033_u128,
        997_u16,
    ),
    (
        322_115_386_338_590_368_355_698_i128,
        123_286_781_323_344_452_557_889_008_595_926_969_572_u128,
        1256_u16,
    ),
    (
        325_531_440_557_228_869_881_139_i128,
        122_866_345_518_508_512_282_643_801_981_375_947_237_u128,
        1588_u16,
    ),
    (
        328_935_865_065_891_688_776_652_i128,
        122_448_767_530_218_633_129_060_989_937_322_214_426_u128,
        2010_u16,
    ),
    (
        332_328_738_781_005_590_523_605_i128,
        122_034_018_319_134_155_081_716_534_125_434_721_431_u128,
        2546_u16,
    ),
    (
        335_710_139_818_450_774_664_634_i128,
        121_622_069_238_025_728_255_248_753_567_948_840_382_u128,
        3225_u16,
    ),
    (
        339_080_145_504_352_301_919_873_i128,
        121_212_892_025_179_346_635_530_737_029_185_590_008_u128,
        4080_u16,
    ),
    (
        342_438_832_385_690_295_319_248_i128,
        120_806_458_797_933_081_559_719_997_316_976_899_515_u128,
        5155_u16,
    ),
    (
        345_786_276_240_732_555_234_310_i128,
        120_402_742_046_343_410_699_233_534_108_668_378_004_u128,
        6117_u16,
    ),
];

/// Precomputed `round(2^63 / k!)` for `k = 2..=7` (zero-division Estrin `exp` tail).
const EXP_C2_Q63: u64 = 4_611_686_018_427_387_904;
const EXP_C3_Q63: u64 = 1_537_228_672_809_129_216;
const EXP_C4_Q63: u64 = 384_307_168_202_282_304;
const EXP_C5_Q63: u64 = 76_861_433_640_456_464;
const EXP_C6_Q63: u64 = 12_810_238_940_076_078;
const EXP_C7_Q63: u64 = 1_830_034_134_296_582;

/// Precomputed `round(2^63 / k)` for `k = 2..=8` (zero-division Estrin `ln` tail).
const LN_C2_Q63: u64 = 4_611_686_018_427_387_904;
const LN_C3_Q63: u64 = 3_074_457_345_618_258_432;
const LN_C4_Q63: u64 = 2_305_843_009_213_693_952;
const LN_C5_Q63: u64 = 1_844_674_407_370_955_264;
const LN_C6_Q63: u64 = 1_537_228_672_809_129_216;
const LN_C7_Q63: u64 = 1_317_624_576_693_539_328;
const LN_C8_Q63: u64 = 1_152_921_504_606_846_976;

/// Fast 150-entry LUT + zero-division depth-4 Estrin degree-8 Taylor approximation of
/// `ln(m / 1e24) * 1e24` for `m in [INV_SQRT2_E24, SQRT2_E24]`, returning
/// `(approx_e24, provable_err_bound)`.
///
/// The returned `err_bound` strictly bounds `|approx_e24 - ln_wad_to_e24(m)|` (including both
/// the reference 12-term series tail and integer truncation), enabling 100% 0-wei certified
/// Exact-WAD fast paths for [`ln_wad`] and [`pow_wad_up`]/[`pow_wad_down`].
#[expect(
    clippy::inline_always,
    reason = "eliminate call overhead in ln_wad and pow_wad_general_inner"
)]
#[inline(always)]
fn fast_ln_m_e24(m: u128) -> (i128, u16) {
    let idx = usize::try_from(m.wrapping_sub(INV_SQRT2_E24_U128) >> LN_LUT_STEP_SHIFT).unwrap_or(0);
    let (ln_i, inv_q127, bound) = LN_LUT.get(idx).copied().unwrap_or((0, 0, u16::MAX));
    let mi = INV_SQRT2_E24_U128.wrapping_add(
        (u128::try_from(idx).unwrap_or(0) << LN_LUT_STEP_SHIFT).wrapping_add(LN_LUT_HALF_STEP),
    );
    let dm_neg = m < mi;
    let dm_abs = m.abs_diff(mi);
    let (u_hi, u_lo) = wide_mul_u128(dm_abs, inv_q127);
    let u_e24 = (u_hi << 1) | (u_lo >> 127);
    let (u_sh, _) = split_u128(u_e24 >> 8);
    let (frac_q72, _) =
        split_u128(u128::from(u_sh).wrapping_mul(u128::from(M_E24_TO_Q72_U64)) >> 63);
    let frac_wide = u128::from(frac_q72);
    let (sq_q80, _) = split_u128(frac_wide.wrapping_mul(frac_wide) >> 64);
    let sq_q72 = u128::from(sq_q80 >> 8);
    let (t3, _) = split_u128(u128::from(LN_C3_Q63).wrapping_mul(frac_wide) >> 72);
    let (t5, _) = split_u128(u128::from(LN_C5_Q63).wrapping_mul(frac_wide) >> 72);
    let (t7, _) = split_u128(u128::from(LN_C7_Q63).wrapping_mul(frac_wide) >> 72);
    let (p0, p1, p2) = if dm_neg {
        (
            LN_C2_Q63.wrapping_add(t3),
            LN_C4_Q63.wrapping_add(t5),
            LN_C6_Q63.wrapping_add(t7),
        )
    } else {
        (
            LN_C2_Q63.wrapping_sub(t3),
            LN_C4_Q63.wrapping_sub(t5),
            LN_C6_Q63.wrapping_sub(t7),
        )
    };
    let (q3, _) = split_u128(sq_q72.wrapping_mul(u128::from(LN_C8_Q63)) >> 72);
    let (q2, _) = split_u128(sq_q72.wrapping_mul(u128::from(p2.wrapping_add(q3))) >> 72);
    let (q1, _) = split_u128(sq_q72.wrapping_mul(u128::from(p1.wrapping_add(q2))) >> 72);
    let poly_q63 = p0.wrapping_add(q1);
    let (tail_q80, _) = split_u128(u128::from(sq_q80).wrapping_mul(u128::from(poly_q63)) >> 63);
    let corr_e24 = u128::from(tail_q80).wrapping_mul(FIVE_POW_24_U128) >> 56;
    if dm_neg {
        (
            ln_i.wrapping_sub(u_e24.cast_signed())
                .wrapping_sub(corr_e24.cast_signed()),
            bound,
        )
    } else {
        (
            ln_i.wrapping_add(u_e24.cast_signed())
                .wrapping_sub(corr_e24.cast_signed()),
            bound,
        )
    }
}

/// Fast 149-entry LUT + zero-division depth-4 Estrin degree-7 Taylor approximation of
/// `exp(r / 1e24) * 1e24` for `|r| <= HALF_LN2_E24` with provable
/// `|approx - ref_series| <= EXP_LUT_ERR_GUARD (24)`.
#[expect(
    clippy::inline_always,
    reason = "eliminate call overhead in exp_wad and pow_wad_general_inner"
)]
#[inline(always)]
fn fast_exp_r_e24(r: i128) -> u128 {
    let shifted = r
        .wrapping_add(EXP_LUT_OFFSET << EXP_LUT_STEP_SHIFT)
        .wrapping_add(EXP_LUT_HALF_STEP);
    let idx = usize::try_from(shifted.cast_unsigned() >> EXP_LUT_STEP_SHIFT).unwrap_or(0);
    let tab_q127 = EXP_LUT_Q127.get(idx).copied().unwrap_or(1u128 << 127);
    let ri = i128::try_from(idx)
        .unwrap_or(0)
        .wrapping_sub(EXP_LUT_OFFSET)
        << EXP_LUT_STEP_SHIFT;
    let delta = r.wrapping_sub(ri);
    let d_neg = delta < 0;
    let d_abs = delta.unsigned_abs();
    let (d_sh, _) = split_u128(d_abs >> 8);
    let (delta_q72, _) =
        split_u128(u128::from(d_sh).wrapping_mul(u128::from(M_E24_TO_Q72_U64)) >> 63);
    let delta_wide = u128::from(delta_q72);
    let (sq_q80, _) = split_u128(delta_wide.wrapping_mul(delta_wide) >> 64);
    let sq_q72 = u128::from(sq_q80 >> 8);
    let (t3, _) = split_u128(u128::from(EXP_C3_Q63).wrapping_mul(delta_wide) >> 72);
    let (t5, _) = split_u128(u128::from(EXP_C5_Q63).wrapping_mul(delta_wide) >> 72);
    let (t7, _) = split_u128(u128::from(EXP_C7_Q63).wrapping_mul(delta_wide) >> 72);
    let (p0, p1, p2) = if d_neg {
        (
            EXP_C2_Q63.wrapping_sub(t3),
            EXP_C4_Q63.wrapping_sub(t5),
            EXP_C6_Q63.wrapping_sub(t7),
        )
    } else {
        (
            EXP_C2_Q63.wrapping_add(t3),
            EXP_C4_Q63.wrapping_add(t5),
            EXP_C6_Q63.wrapping_add(t7),
        )
    };
    let (q2, _) = split_u128(sq_q72.wrapping_mul(u128::from(p2)) >> 72);
    let (q1, _) = split_u128(sq_q72.wrapping_mul(u128::from(p1.wrapping_add(q2))) >> 72);
    let poly_q63 = p0.wrapping_add(q1);
    let (tail_q80, _) = split_u128(u128::from(sq_q80).wrapping_mul(u128::from(poly_q63)) >> 63);
    let corr_e24 = u128::from(tail_q80).wrapping_mul(FIVE_POW_24_U128) >> 56;
    let exp_d = if d_neg {
        SCALE_E24_U128.wrapping_sub(d_abs).wrapping_add(corr_e24)
    } else {
        SCALE_E24_U128.wrapping_add(d_abs).wrapping_add(corr_e24)
    };
    let (hi, lo) = wide_mul_u128(exp_d, tab_q127);
    (hi << 1) | (lo >> 127)
}

/// Computes `ln(x / 1e18)` scaled by `10^24` as an exact `i128` using pure-integer range
/// reduction into `[sqrt(0.5), sqrt(2)]` and the rapidly convergent odd hyperbolic series
/// `2 * sum_{k=0}^{11} z^(2k+1) / (2k+1)` where `z = (m - 1) / (m + 1)`.
///
/// Across the entire `1..=U256::MAX` domain, `|ln(x / 1e18)| * 1e24 < 1.37e26 << i128::MAX`, so the
/// result always fits in `i128` with 0-wei bit-exact parity to the `U256`/`I256` series.
#[cfg(test)]
pub(crate) fn ln_wad_to_e24(x_wad: U256) -> Result<i128, ProtocolError> {
    ln_wad_to_e24_inner(x_wad).map_err(math_err)
}

/// Computes pure-integer natural logarithm `ln(x / 1e18) * 1e18` (`I256`, zero floats).
///
/// Uses a 150-entry LUT + degree-8 64-bit Taylor polynomial with a certified Exact-WAD interval
/// guard (`> 99.7%` hit rate) and `#[cold]` exact series fallback on `1e6` boundary ties.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if `x_wad == 0` or overflow occurs.
pub fn ln_wad(x_wad: U256) -> Result<I256, ProtocolError> {
    if x_wad.is_zero() {
        return Err(math_err(KernelMathError::InvalidInput));
    }
    let (m, k) = reduce_ln_mantissa_e24_inner(x_wad).map_err(math_err)?;
    let k_ln2 = i128::from(k).wrapping_mul(LN2_E24_I128);
    if m == SCALE_E24_U128 {
        let mag = div_1e6_u128(k_ln2.unsigned_abs());
        let wad = mag.cast_signed();
        return Ok(i128_to_i256(if k_ln2 < 0 {
            wad.wrapping_neg()
        } else {
            wad
        }));
    }
    let (ln_m_fast, bnd) = fast_ln_m_e24(m);
    let ln_fast = ln_m_fast.wrapping_add(k_ln2);
    let mag = ln_fast.unsigned_abs();
    let q = div_1e6_u128(mag);
    let rem = mag.wrapping_sub(q.wrapping_mul(E24_TO_WAD_DIV_U128));
    let bnd_u128 = u128::from(bnd);
    if rem > bnd_u128 && rem < E24_TO_WAD_DIV_U128.wrapping_sub(bnd_u128) {
        let wad = q.cast_signed();
        return Ok(i128_to_i256(if ln_fast < 0 {
            wad.wrapping_neg()
        } else {
            wad
        }));
    }
    ln_wad_exact_cold(x_wad).map_err(math_err)
}

#[cold]
#[inline(never)]
fn ln_wad_exact_cold(x_wad: U256) -> Result<I256, KernelMathError> {
    let e24 = ln_wad_to_e24_inner(x_wad)?;
    let mag = div_1e6_u128(e24.unsigned_abs());
    let wad = mag.cast_signed();
    Ok(i128_to_i256(if e24 < 0 { wad.wrapping_neg() } else { wad }))
}

/// Evaluates terms `n = 8..=17` of `exp(r)` via single-`mulq` certified Q64 steps, reusing
/// shifted `r_q64 / {1, 3, 5, 7}` factors so even denominators require zero divisions.
///
/// Because `|r| <= ln(2) / 2 * 1e24`, term 7 is strictly `< 1.2e17` (Q64 miss rate `< 0.65%`)
/// and term 18 strictly truncates to `0` (`41 * |r| / (1e24 * 18) <= 0`).
#[inline]
fn exp_series_q64_tail(
    mut t64: u64,
    [base_q64, third_q64, fifth_q64, seventh_q64]: [u64; 4],
    (r_lo, r_hi): (u64, u64),
    r_sign: hpm_domain::Sign,
    mut sum: u128,
) -> u128 {
    macro_rules! exp_q64_step {
        ($rq:expr, $n:literal, odd) => {
            t64 = mul_u64_q64_certified(t64, $rq, r_lo, r_hi, $n);
            if t64 == 0 {
                return sum;
            }
            let t128 = u128::from(t64);
            sum = match r_sign {
                hpm_domain::Sign::Negative => sum.wrapping_sub(t128),
                hpm_domain::Sign::Positive => sum.wrapping_add(t128),
            };
        };
        ($rq:expr, $n:literal, even) => {
            t64 = mul_u64_q64_certified(t64, $rq, r_lo, r_hi, $n);
            if t64 == 0 {
                return sum;
            }
            sum = sum.wrapping_add(u128::from(t64));
        };
    }
    exp_q64_step!(base_q64 >> 3, 8, even);
    exp_q64_step!(third_q64 / 3, 9, odd);
    exp_q64_step!(fifth_q64 >> 1, 10, even);
    exp_q64_step!(base_q64 / 11, 11, odd);
    exp_q64_step!(third_q64 >> 2, 12, even);
    exp_q64_step!(base_q64 / 13, 13, odd);
    exp_q64_step!(seventh_q64 >> 1, 14, even);
    exp_q64_step!(fifth_q64 / 3, 15, odd);
    exp_q64_step!(base_q64 >> 4, 16, even);
    exp_q64_step!(base_q64 / 17, 17, odd);
    sum
}

/// Scales certified `sum_fast` (`1e24`) by `2^k / 1e6` when `sum_fast` is provably separated by
/// `margin` from any `1e6` WAD rounding boundary.
#[expect(
    clippy::inline_always,
    reason = "hot certified Exact-WAD guard inside exp_e24_to_wad_i128_certified"
)]
#[inline(always)]
fn scale_certified_e24_to_wad(
    sum_fast: u128,
    k: i32,
    margin: u128,
    rounding: Rounding,
) -> Option<U256> {
    if k < 6 {
        let shift = u32::try_from(6i32.wrapping_sub(k)).ok()?;
        if shift >= 82 {
            return Some(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::ONE,
            });
        }
        if shift >= 64 {
            if margin >= (1u128 << 60) {
                return None;
            }
            let q_pow2 = sum_fast >> shift;
            let q = div_5pow6_u128(q_pow2);
            let rem_5 = q_pow2.wrapping_sub(q.wrapping_mul(FIVE_POW_6_U128));
            let rem_2 = sum_fast & ((1u128 << shift) - 1);
            let away_from_lo = rem_5 > 0 || rem_2 > margin;
            let away_from_hi =
                rem_5 + 1 < FIVE_POW_6_U128 || rem_2 < (1u128 << shift).wrapping_sub(margin);
            if away_from_lo && away_from_hi {
                let res = match rounding {
                    Rounding::Down => q,
                    Rounding::Up => q.wrapping_add(1),
                };
                return Some(u128_to_u256(res));
            }
            return None;
        }
        let d = FIVE_POW_6_U128 << shift;
        let q_pow2 = sum_fast >> shift;
        let q = div_5pow6_u128(q_pow2);
        let rem_5 = q_pow2.wrapping_sub(q.wrapping_mul(FIVE_POW_6_U128));
        let rem_2 = sum_fast & ((1u128 << shift) - 1);
        let rem = (rem_5 << shift) | rem_2;
        if rem > margin && rem < d.saturating_sub(margin) {
            let res = match rounding {
                Rounding::Down => q,
                Rounding::Up => q.wrapping_add(1),
            };
            return Some(u128_to_u256(res));
        }
        return None;
    }

    // k >= 6: `sum_fast << (k - 6)` divided by `5^6 = 15_625` (certify while margin << 15_625/2).
    let shift_u32 = u32::try_from(k.wrapping_sub(6)).ok()?;
    if shift_u32 < 10 && shift_u32 <= sum_fast.leading_zeros() {
        let scaled_margin = margin.saturating_mul(1u128 << shift_u32);
        if scaled_margin < (FIVE_POW_6_U128 >> 1) {
            let num = sum_fast << shift_u32;
            let q = div_5pow6_u128(num);
            let rem = num.wrapping_sub(q.wrapping_mul(FIVE_POW_6_U128));
            if rem > scaled_margin && rem < FIVE_POW_6_U128.wrapping_sub(scaled_margin) {
                let res = match rounding {
                    Rounding::Down => q,
                    Rounding::Up => q.wrapping_add(1),
                };
                return Some(u128_to_u256(res));
            }
        }
    }
    None
}

/// Certified LUT fast path for `exp(x_ref / 1e24) * 1e18` given `x_e24` with
/// `|x_e24 - x_ref| <= err_x`. Returns `Some(res)` only when the exact WAD quotient and
/// rounding bit are mathematically guaranteed 0-wei identical to the exact 24-term `I256` series.
#[expect(
    clippy::inline_always,
    reason = "fuse certified exp path into exp_wad and pow_wad_general_inner without stack bloat"
)]
#[inline(always)]
fn exp_e24_to_wad_i128_certified(
    x_e24: i128,
    err_x: u128,
    rounding: Rounding,
) -> Option<Result<U256, KernelMathError>> {
    let err_i128 = i128::try_from(err_x).ok()?;
    if x_e24 > MAX_EXP_E24_I128.wrapping_sub(err_i128) {
        return if err_x == 0 {
            Some(Err(KernelMathError::Overflow))
        } else {
            None
        };
    }
    if x_e24 < (-MAX_EXP_E24_I128).wrapping_add(err_i128) {
        return if err_x == 0 {
            Some(Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::ONE,
            }))
        } else {
            None
        };
    }

    // Nearest integer k = round(x_e24 / ln2) in one 64x64 multiply (|x_e24| <= 130e24 => k <= 188).
    let x_neg = x_e24 < 0;
    let adj_abs = x_e24.unsigned_abs().wrapping_add(HALF_LN2_E24_U128);
    let (adj_hi, _) = split_u128(adj_abs >> 32);
    let (_, mut k_u64) = split_u128(u128::from(adj_hi).wrapping_mul(u128::from(INV_LN2_Q96_U64)));
    let mut rem_k = adj_abs.wrapping_sub(u128::from(k_u64).wrapping_mul(LN2_E24_U128));
    if rem_k >= LN2_E24_U128 {
        k_u64 = k_u64.wrapping_add(1);
        rem_k = rem_k.wrapping_sub(LN2_E24_U128);
    }
    let k_mag = i32::from(u16::try_from(k_u64).unwrap_or(0));
    let k = if x_neg { k_mag.wrapping_neg() } else { k_mag };
    let r = if x_neg {
        HALF_LN2_E24_I128.wrapping_sub(rem_k.cast_signed())
    } else {
        rem_k.cast_signed().wrapping_sub(HALF_LN2_E24_I128)
    };

    // Ensure x_ref reduces to the exact same `k` when `err_x > 0`.
    if err_x > 0 && r.unsigned_abs().saturating_add(err_x) >= HALF_LN2_E24_U128 {
        return None;
    }

    let sum_fast = if r == 0 && err_x == 0 {
        SCALE_E24_U128
    } else {
        fast_exp_r_e24(r)
    };
    let margin = err_x
        .saturating_add(err_x >> 1)
        .saturating_add(EXP_LUT_ERR_GUARD);
    scale_certified_e24_to_wad(sum_fast, k, margin, rounding).map(Ok)
}

/// Exact 1-multiply `ln(2)` range reduction `(k, r)` for `|x_e24| <= MAX_EXP_E24_I128`.
#[expect(
    clippy::inline_always,
    reason = "1-mulq range reduction shared by exp certified fast path and exact fallback"
)]
#[inline(always)]
fn reduce_exp_e24_k_r(x_e24: i128) -> (i32, i128) {
    let x_neg = x_e24 < 0;
    let adj_abs = x_e24.unsigned_abs().wrapping_add(HALF_LN2_E24_U128);
    let (adj_hi, _) = split_u128(adj_abs >> 32);
    let (_, mut k_u64) = split_u128(u128::from(adj_hi).wrapping_mul(u128::from(INV_LN2_Q96_U64)));
    let mut rem_k = adj_abs.wrapping_sub(u128::from(k_u64).wrapping_mul(LN2_E24_U128));
    if rem_k >= LN2_E24_U128 {
        k_u64 = k_u64.wrapping_add(1);
        rem_k = rem_k.wrapping_sub(LN2_E24_U128);
    }
    let k_mag = i32::from(u16::try_from(k_u64).unwrap_or(0));
    let k = if x_neg { k_mag.wrapping_neg() } else { k_mag };
    let r = if x_neg {
        HALF_LN2_E24_I128.wrapping_sub(rem_k.cast_signed())
    } else {
        rem_k.cast_signed().wrapping_sub(HALF_LN2_E24_I128)
    };
    (k, r)
}

/// Core exact `i128`/`u128` fallback for `exp(x_e24 / 1e24) * 1e18` returning `KernelMathError`.
///
/// Reached only on the `< 0.1%` certified-guard boundary misses or large `k >= 16`.
#[cold]
#[inline(never)]
fn exp_e24_to_wad_i128_exact_cold(
    x_e24: i128,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    if x_e24 > MAX_EXP_E24_I128 {
        return Err(KernelMathError::Overflow);
    }
    if x_e24 < -MAX_EXP_E24_I128 {
        return Ok(match rounding {
            Rounding::Down => U256::ZERO,
            Rounding::Up => U256::ONE,
        });
    }

    let (k, r) = reduce_exp_e24_k_r(x_e24);

    // Evaluate exp(r) = sum_{n=0}^{17} r^n / n! in 1e24 precision (n >= 18 always truncates to 0).
    let mut sum: u128 = SCALE_E24_U128;
    if r != 0 {
        let r_neg = r < 0;
        let r_abs = r.unsigned_abs();
        sum = if r_neg {
            sum.wrapping_sub(r_abs)
        } else {
            sum.wrapping_add(r_abs)
        };
        let r_q128 = mul_2pow128_div_e24(r_abs);
        'exp_series: {
            // n = 2 (even): r2_q128 = floor(r_q128 / 2)
            let term = mul_q128_certified(r_abs, r_q128 >> 1, r_abs, 2);
            if term == 0 {
                break 'exp_series;
            }
            sum = sum.wrapping_add(term);

            // n = 3 (odd)
            let third_q128 = div_3_u128_small(r_q128);
            let term = mul_q128_certified(term, third_q128, r_abs, 3);
            if term == 0 {
                break 'exp_series;
            }
            sum = if r_neg {
                sum.wrapping_sub(term)
            } else {
                sum.wrapping_add(term)
            };

            // n = 4 (even)
            let term = mul_q128_certified(term, r_q128 >> 2, r_abs, 4);
            if term == 0 {
                break 'exp_series;
            }
            sum = sum.wrapping_add(term);

            // n = 5 (odd)
            let fifth_q128 = div_5_u128_small(r_q128);
            let term = mul_q128_certified(term, fifth_q128, r_abs, 5);
            if term == 0 {
                break 'exp_series;
            }
            sum = if r_neg {
                sum.wrapping_sub(term)
            } else {
                sum.wrapping_add(term)
            };

            // n = 6 (even): reuses third_q128 >> 1; term <= 2.41e18 < u64::MAX
            let term = mul_q128_certified(term, third_q128 >> 1, r_abs, 6);
            if term == 0 {
                break 'exp_series;
            }
            let (t64_6, _) = split_u128(term);
            sum = sum.wrapping_add(u128::from(t64_6));

            // n = 7 (odd): 2-mulq Q128 (0% miss); result <= 1.2e17 for Q64 tail
            let seventh_q128 = r_q128 / 7;
            let (r_lo, r_hi) = split_u128(r_abs);
            let t64_7 = mul_u64_q128_certified(t64_6, seventh_q128, r_lo, r_hi, 7);
            if t64_7 == 0 {
                break 'exp_series;
            }
            sum = if r_neg {
                sum.wrapping_sub(u128::from(t64_7))
            } else {
                sum.wrapping_add(u128::from(t64_7))
            };

            let (_, base_q64) = split_u128(r_q128);
            let (_, third_q64) = split_u128(third_q128);
            let (_, fifth_q64) = split_u128(fifth_q128);
            let (_, seventh_q64) = split_u128(seventh_q128);
            let r_sign = if r_neg {
                hpm_domain::Sign::Negative
            } else {
                hpm_domain::Sign::Positive
            };
            sum = exp_series_q64_tail(
                t64_7,
                [base_q64, third_q64, fifth_q64, seventh_q64],
                (r_lo, r_hi),
                r_sign,
                sum,
            );
        }
    }

    scale_e24_by_pow2_to_wad_u128_inner(sum, k, rounding)
}

/// Computes `exp(x_e24 / 1e24) * 1e18` using pure-integer range reduction by `ln(2)` and a
/// certified LUT fast path backed by the exact 24-term Taylor series at 24-decimal precision.
#[cfg(test)]
pub(crate) fn exp_e24_to_wad(x_e24: I256, rounding: Rounding) -> Result<U256, ProtocolError> {
    exp_e24_to_wad_inner(x_e24, rounding).map_err(math_err)
}

#[inline]
fn exp_e24_to_wad_i128_fast(x_e24: i128, rounding: Rounding) -> Result<U256, KernelMathError> {
    if let Some(res) = exp_e24_to_wad_i128_certified(x_e24, 0, rounding) {
        return res;
    }
    exp_e24_to_wad_i128_exact_cold(x_e24, rounding)
}

#[inline]
fn exp_e24_to_wad_inner(x_e24: I256, rounding: Rounding) -> Result<U256, KernelMathError> {
    if let Some(x_i128) = i256_to_i128_opt(x_e24) {
        return exp_e24_to_wad_i128_fast(x_i128, rounding);
    }
    if x_e24.is_negative() {
        Ok(match rounding {
            Rounding::Down => U256::ZERO,
            Rounding::Up => U256::ONE,
        })
    } else {
        Err(KernelMathError::Overflow)
    }
}

#[inline]
fn scale_e24_by_pow2_to_wad_u128_inner(
    exp_r_e24: u128,
    k: i32,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    if k < 6 {
        let shift_i32 = 6i32.checked_sub(k).ok_or(KernelMathError::Overflow)?;
        let shift = u32::try_from(shift_i32).map_err(|_| KernelMathError::Overflow)?;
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
    let shift_u32 = u32::try_from(k.wrapping_sub(6)).map_err(|_| KernelMathError::Overflow)?;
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

    scale_e24_by_pow2_wide_cold(exp_r_e24, k, rounding)
}

#[cold]
#[inline(never)]
fn scale_e24_by_pow2_wide_cold(
    exp_r_e24: u128,
    k: i32,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    let shift = usize::try_from(k).map_err(|_| KernelMathError::Overflow)?;
    if shift >= 256 {
        return Err(KernelMathError::Overflow);
    }
    let pow2 = U256::ONE.wrapping_shl(shift);
    mul_div_u256_fallback(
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
            return Err(math_err(KernelMathError::Overflow));
        }
        if x_i128 < -MAX_EXP_WAD_I128 {
            return Ok(match rounding {
                Rounding::Down => U256::ZERO,
                Rounding::Up => U256::ONE,
            });
        }
        return exp_e24_to_wad_i128_fast(x_i128.wrapping_mul(i128::from(E24_TO_WAD_DIV)), rounding)
            .map_err(math_err);
    }
    exp_wad_wide_cold(x_wad, rounding).map_err(math_err)
}

#[cold]
#[inline(never)]
fn exp_wad_wide_cold(x_wad: I256, rounding: Rounding) -> Result<U256, KernelMathError> {
    let scale = I256::try_from(E24_TO_WAD_DIV).map_err(|_| KernelMathError::Overflow)?;
    let x_e24 = x_wad.checked_mul(scale).ok_or(KernelMathError::Overflow)?;
    exp_e24_to_wad_inner(x_e24, rounding)
}

#[inline]
fn pow_guard_margin_u64(raw: u64) -> u64 {
    let ceil_q = raw.checked_add(POW_GUARD_DENOM_U64 - 1).map_or_else(
        || {
            let q = raw / POW_GUARD_DENOM_U64;
            if raw.is_multiple_of(POW_GUARD_DENOM_U64) {
                q
            } else {
                q.wrapping_add(1)
            }
        },
        |adj| adj / POW_GUARD_DENOM_U64,
    );
    ceil_q.max(2)
}

#[inline]
fn pow_guard_margin_inner(raw: U256) -> Result<U256, KernelMathError> {
    if let Some(raw_u128) = u256_to_u128_opt(raw) {
        let (lo, hi) = split_u128(raw_u128);
        if hi == 0 {
            return Ok(U256::from(pow_guard_margin_u64(lo)));
        }
        let q_pow2 = raw_u128 >> 12;
        let q = div_5pow12_u128(q_pow2);
        let exact = raw_u128.trailing_zeros() >= 12 && q.wrapping_mul(FIVE_POW_12_U128) == q_pow2;
        let ceil_q = if exact { q } else { q.wrapping_add(1) };
        return Ok(u128_to_u256(ceil_q.max(2)));
    }
    Ok(div_ceil_u256_inner(raw, POW_GUARD_DENOM)?.max(U256::from(2u64)))
}

#[cfg(test)]
#[inline]
fn pow_guard_margin(raw: U256) -> Result<U256, ProtocolError> {
    pow_guard_margin_inner(raw).map_err(math_err)
}

#[inline]
fn add_pow_up_guard_inner(raw: U256) -> Result<U256, KernelMathError> {
    let margin = pow_guard_margin_inner(raw)?;
    raw.checked_add(margin).ok_or(KernelMathError::Overflow)
}

#[inline]
fn sub_pow_down_guard_inner(raw: U256) -> Result<U256, KernelMathError> {
    let margin = pow_guard_margin_inner(raw)?;
    Ok(raw.saturating_sub(margin))
}

#[expect(
    clippy::inline_always,
    reason = "inline u64 guard margin in pow_wad_half/quarter/general"
)]
#[inline(always)]
fn apply_pow_guard_u64(raw: u64, rounding: Rounding) -> U256 {
    let margin = pow_guard_margin_u64(raw);
    match rounding {
        Rounding::Up => u128_to_u256(u128::from(raw).wrapping_add(u128::from(margin))),
        Rounding::Down => U256::from(raw.saturating_sub(margin)),
    }
}

/// Fast exact `base^(1/2)` in WAD using `u128::isqrt` for `base <= 340.28 WAD` and `isqrt_u256`
/// for `base <= u128::MAX`, with `#[cold]` `U512` fallback above `2^196`.
#[inline]
fn pow_wad_half_inner(base: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    if let Some(b128) = u256_to_u128_opt(base) {
        if b128 <= MAX_BASE_HALF_WAD_U128 {
            let scaled = b128.wrapping_mul(WAD_U128);
            let r = scaled.isqrt();
            let raw = match rounding {
                Rounding::Down => r,
                Rounding::Up => {
                    if r.wrapping_mul(r) < scaled {
                        r.wrapping_add(1)
                    } else {
                        r
                    }
                }
            };
            // `scaled <= u128::MAX` => `r <= u64::MAX`; `raw == 2^64` only when `scaled > (2^64 - 1)^2`.
            let (raw_lo, raw_hi) = split_u128(raw);
            if raw_hi == 0 {
                return Ok(apply_pow_guard_u64(raw_lo, rounding));
            }
            let raw_u256 = u128_to_u256(raw);
            return match rounding {
                Rounding::Up => add_pow_up_guard_inner(raw_u256),
                Rounding::Down => sub_pow_down_guard_inner(raw_u256),
            };
        }
        let (hi, lo) = mul_u128_by_u64_wide(b128, WAD_U64);
        let (l0, l1) = split_u128(lo);
        let (h0, h1) = split_u128(hi);
        let scaled = U256::from_limbs([l0, l1, h0, h1]);
        let r = isqrt_u256(scaled);
        let raw = match rounding {
            Rounding::Down => r,
            Rounding::Up => {
                if r.wrapping_mul(r) < scaled {
                    r.wrapping_add(U256::ONE)
                } else {
                    r
                }
            }
        };
        return match rounding {
            Rounding::Up => add_pow_up_guard_inner(raw),
            Rounding::Down => sub_pow_down_guard_inner(raw),
        };
    }
    pow_wad_half_u512_cold(base, rounding)
}

#[cold]
#[inline(never)]
fn pow_wad_half_u512_cold(base: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    let scaled = u256_to_u512(base)
        .checked_mul(WAD_U512)
        .ok_or(KernelMathError::Overflow)?;
    let root = match rounding {
        Rounding::Up => isqrt_u512_ceil(scaled),
        Rounding::Down => isqrt_u512(scaled),
    };
    let raw = u512_to_u256_inner(root)?;
    match rounding {
        Rounding::Up => add_pow_up_guard_inner(raw),
        Rounding::Down => sub_pow_down_guard_inner(raw),
    }
}

/// Computes exact `v^4` in `U256` using five `mulq` instructions (`v: u64`).
#[expect(
    clippy::inline_always,
    reason = "5-mulq exact u64^4 verification in i4throot_u256_fast"
)]
#[inline(always)]
fn pow4_u64_to_u256(v: u64) -> U256 {
    let v128 = u128::from(v);
    let sq = v128.wrapping_mul(v128);
    let (hi, lo) = wide_mul_u128(sq, sq);
    let (l0, l1) = split_u128(lo);
    let (h0, h1) = split_u128(hi);
    U256::from_limbs([l0, l1, h0, h1])
}

/// Fast `u256 >> shift` returning the lower 128 bits (`shift` in `0..=128`, inline 4-limb).
#[expect(
    clippy::inline_always,
    reason = "inline 4-limb variable right shift avoiding ruint::Uint::shr call"
)]
#[inline(always)]
fn u256_shr_low128(x: U256, shift: usize) -> u128 {
    let [l0, l1, l2, l3] = *x.as_limbs();
    let s = u32::try_from(shift & 63).unwrap_or(0);
    let inv = 64u32.wrapping_sub(s);
    match shift >> 6 {
        0 => {
            if s == 0 {
                u128_from_limbs(l0, l1)
            } else {
                u128_from_limbs((l0 >> s) | (l1 << inv), (l1 >> s) | (l2 << inv))
            }
        }
        1 => {
            if s == 0 {
                u128_from_limbs(l1, l2)
            } else {
                u128_from_limbs((l1 >> s) | (l2 << inv), (l2 >> s) | (l3 << inv))
            }
        }
        2 => {
            if s == 0 {
                u128_from_limbs(l2, l3)
            } else {
                u128_from_limbs((l2 >> s) | (l3 << inv), l3 >> s)
            }
        }
        _ => {
            if s == 0 {
                u128::from(l3)
            } else {
                u128::from(l3 >> s)
            }
        }
    }
}

/// Fast `u256 >> shift` returning `(hi_u128, lo_u128)` (`shift` in `0..=128`, inline 4-limb).
#[expect(
    clippy::inline_always,
    reason = "inline 4-limb variable right shift avoiding ruint::Uint::shr call"
)]
#[inline(always)]
fn u256_shr_u128_pair(x: U256, shift: usize) -> (u128, u128) {
    let [l0, l1, l2, l3] = *x.as_limbs();
    let s = u32::try_from(shift & 63).unwrap_or(0);
    let inv = 64u32.wrapping_sub(s);
    match shift >> 6 {
        0 => {
            if s == 0 {
                (u128_from_limbs(l2, l3), u128_from_limbs(l0, l1))
            } else {
                (
                    u128_from_limbs((l2 >> s) | (l3 << inv), l3 >> s),
                    u128_from_limbs((l0 >> s) | (l1 << inv), (l1 >> s) | (l2 << inv)),
                )
            }
        }
        1 => {
            if s == 0 {
                (u128::from(l3), u128_from_limbs(l1, l2))
            } else {
                (
                    u128::from(l3 >> s),
                    u128_from_limbs((l1 >> s) | (l2 << inv), (l2 >> s) | (l3 << inv)),
                )
            }
        }
        2 => {
            if s == 0 {
                (0, u128_from_limbs(l2, l3))
            } else {
                (0, u128_from_limbs((l2 >> s) | (l3 << inv), l3 >> s))
            }
        }
        _ => (
            0,
            if s == 0 {
                u128::from(l3)
            } else {
                u128::from(l3 >> s)
            },
        ),
    }
}

/// Direct exact 64-bit integer 4th root `(floor(x^(1/4)), exact)` for any `x: U256`,
/// bypassing `isqrt_u256` and `u128::isqrt` via `u64::isqrt` seeding and two quadratic Newton steps.
#[inline]
fn i4throot_u256_fast(x: U256) -> (u64, bool) {
    let [x0, x1, x2, x3] = *x.as_limbs();
    if (x1 | x2 | x3) == 0 {
        let r = x0.isqrt().isqrt();
        let sq = r.wrapping_mul(r);
        return (r, sq.wrapping_mul(sq) == x0);
    }
    if (x2 | x3) == 0 {
        let x128 = u128_from_limbs(x0, x1);
        let r128 = x128.isqrt().isqrt();
        let (r, _) = split_u128(r128);
        let sq = r128.wrapping_mul(r128);
        return (r, sq.wrapping_mul(sq) == x128);
    }
    let bits = if x3 != 0 {
        256usize - usize::try_from(x3.leading_zeros()).unwrap_or(0)
    } else {
        192usize - usize::try_from(x2.leading_zeros()).unwrap_or(0)
    };
    let s2 = (bits - 125) >> 2;
    let top128 = u256_shr_low128(x, s2 << 2);
    let (_, tl1) = split_u128(top128);
    let r32_sq = u32::try_from(tl1.isqrt()).unwrap_or(u32::MAX);
    let r16 = u64::from(r32_sq.isqrt()).wrapping_add(1);
    let r16_cube = r16.wrapping_mul(r16).wrapping_mul(r16);
    let q_32 = (top128 >> 48) / u128::from(r16_cube);
    let x0_32 = u128::from(r16) << 16;
    let r32_128 = (x0_32.wrapping_mul(3).wrapping_add(q_32) >> 2).wrapping_add(1);
    let (r32, _) = split_u128(r32_128);

    let root32 = u128::from(r32);
    let d_cube = root32.wrapping_mul(root32).wrapping_mul(root32);
    let (a_hi, a_lo) = u256_shr_u128_pair(x, s2 * 3);
    // `d_cube >= 2^93` => `d1 >= 2^29 != 0`, and `q_64 < 2^64` strictly since `r32` is an upper bound.
    let (d0, d1) = split_u128(d_cube);
    let (al0, al1) = split_u128(a_lo);
    let (ah0, _) = split_u128(a_hi);
    let norm = d1.leading_zeros();
    let (dn1, dn0, u2, u1, u0) = if norm == 0 {
        (d1, d0, ah0, al1, al0)
    } else {
        let inv = 64u32.wrapping_sub(norm);
        (
            (d1 << norm) | (d0 >> inv),
            d0 << norm,
            (ah0 << norm) | (al1 >> inv),
            (al1 << norm) | (al0 >> inv),
            al0 << norm,
        )
    };
    let (q_64_u64, _) = div_3by2_single_div(u2, u1, u0, dn1, dn0);
    let x1_u128 = root32 << s2;
    let r128 = x1_u128
        .wrapping_mul(3)
        .wrapping_add(u128::from(q_64_u64))
        .wrapping_add(3)
        >> 2;
    let mut r = u64::try_from(r128).unwrap_or(u64::MAX);
    let mut p = pow4_u64_to_u256(r);
    if p > x {
        loop {
            r = r.wrapping_sub(1);
            p = pow4_u64_to_u256(r);
            if p <= x {
                return (r, p == x);
            }
        }
    }
    while r < u64::MAX {
        let np = pow4_u64_to_u256(r.wrapping_add(1));
        if np <= x {
            r = r.wrapping_add(1);
            p = np;
        } else {
            break;
        }
    }
    (r, p == x)
}

#[cold]
#[inline(never)]
fn add_pow_up_guard_2pow64_cold() -> Result<U256, KernelMathError> {
    add_pow_up_guard_inner(U256::from_limbs([0, 1, 0, 0]))
}

/// Fast exact `base^(1/4)` in WAD using direct 64-bit [`i4throot_u256_fast`] for
/// `base <= 115_792 WAD`, with `#[cold]` `U512` fallback above.
#[inline(never)]
fn pow_wad_quarter_inner(base: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    if let Some(b128) = u256_to_u128_opt(base)
        && b128 <= MAX_BASE_QUARTER_WAD_U128
    {
        let (b0, b1) = split_u128(b128);
        let scaled = if b1 == 0 {
            let [t0, t1, t2, _] = *TEN_POW_54_U256.as_limbs();
            let b = u128::from(b0);
            let p0 = b.wrapping_mul(u128::from(t0));
            let (s0, c0) = split_u128(p0);
            let p1 = b.wrapping_mul(u128::from(t1)).wrapping_add(u128::from(c0));
            let (s1, c1) = split_u128(p1);
            let p2 = b.wrapping_mul(u128::from(t2)).wrapping_add(u128::from(c1));
            let (s2, s3) = split_u128(p2);
            U256::from_limbs([s0, s1, s2, s3])
        } else {
            base.wrapping_mul(TEN_POW_54_U256)
        };
        let (r, exact) = i4throot_u256_fast(scaled);
        return match rounding {
            Rounding::Down => Ok(apply_pow_guard_u64(r, Rounding::Down)),
            Rounding::Up => {
                if exact {
                    Ok(apply_pow_guard_u64(r, Rounding::Up))
                } else if let Some(inc) = r.checked_add(1) {
                    Ok(apply_pow_guard_u64(inc, Rounding::Up))
                } else {
                    add_pow_up_guard_2pow64_cold()
                }
            }
        };
    }
    pow_wad_quarter_u512_cold(base, rounding)
}

#[cold]
#[inline(never)]
fn pow_wad_quarter_u512_cold(base: U256, rounding: Rounding) -> Result<U256, KernelMathError> {
    let scaled = u256_to_u512(base)
        .checked_mul(TEN_POW_54_U512)
        .ok_or(KernelMathError::Overflow)?;
    let root = match rounding {
        Rounding::Up => isqrt_u512_ceil(isqrt_u512_ceil(scaled)),
        Rounding::Down => isqrt_u512(isqrt_u512(scaled)),
    };
    let raw = u512_to_u256_inner(root)?;
    match rounding {
        Rounding::Up => add_pow_up_guard_inner(raw),
        Rounding::Down => sub_pow_down_guard_inner(raw),
    }
}

#[inline(never)]
fn pow_wad_general_inner(
    base: U256,
    exp: U256,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    if let Some(exp_u128) = u256_to_u128_opt(exp)
        && exp_u128 <= (64u128 * WAD_U128)
    {
        let (m, k) = reduce_ln_mantissa_e24_inner(base)?;
        let k_ln2 = i128::from(k).wrapping_mul(LN2_E24_I128);
        let (ln_fast, bnd_m) = if m == SCALE_E24_U128 {
            (k_ln2, 0u16)
        } else {
            let (ln_m, bnd) = fast_ln_m_e24(m);
            (ln_m.wrapping_add(k_ln2), bnd)
        };
        if let Some(prod_fast) = mul_i128_by_u128_div_wad_fast(ln_fast, exp_u128, rounding) {
            // `(exp >> 60) + (exp >> 62) + 2 >= 1.0842 * exp / 10^18 > exp / 10^18`, giving a
            // tight division-free upper bound on `|prod_fast - prod_ref|`.
            let exp_hi_bound = (exp_u128 >> 60)
                .wrapping_add(exp_u128 >> 62)
                .wrapping_add(2);
            let e_prod = u128::from(bnd_m).wrapping_mul(exp_hi_bound).wrapping_add(2);
            if let Some(res) = exp_e24_to_wad_i128_certified(prod_fast, e_prod, rounding) {
                let raw = res?;
                let [r0, r1, r2, r3] = *raw.as_limbs();
                if (r1 | r2 | r3) == 0 {
                    return Ok(apply_pow_guard_u64(r0, rounding));
                }
                return match rounding {
                    Rounding::Up => add_pow_up_guard_inner(raw),
                    Rounding::Down => sub_pow_down_guard_inner(raw),
                };
            }
        }
    }
    pow_wad_general_exact_cold(base, exp, rounding)
}

#[cold]
#[inline(never)]
fn pow_wad_general_exact_cold(
    base: U256,
    exp: U256,
    rounding: Rounding,
) -> Result<U256, KernelMathError> {
    let ln_b_e24 = ln_wad_to_e24_inner(base)?;
    let raw = if let Some(exp_u128) = u256_to_u128_opt(exp)
        && let Some(prod_i128) = mul_i128_by_u128_div_wad_fast(ln_b_e24, exp_u128, rounding)
    {
        exp_e24_to_wad_i128_exact_cold(prod_i128, rounding)?
    } else {
        let prod_e24 = mul_i256_by_u256_div_wad_inner(i128_to_i256(ln_b_e24), exp, rounding)?;
        exp_e24_to_wad_inner(prod_e24, rounding)?
    };
    match rounding {
        Rounding::Up => add_pow_up_guard_inner(raw),
        Rounding::Down => sub_pow_down_guard_inner(raw),
    }
}

#[cfg(test)]
fn pow_wad_up_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    pow_wad_general_inner(base, exp, Rounding::Up).map_err(math_err)
}

#[cfg(test)]
fn pow_wad_down_general(base: U256, exp: U256) -> Result<U256, ProtocolError> {
    pow_wad_general_inner(base, exp, Rounding::Down).map_err(math_err)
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

#[inline]
fn pow_wad_up_inner(base: U256, exp: U256) -> Result<U256, KernelMathError> {
    let [e0, e1, e2, e3] = *exp.as_limbs();
    let [b0, b1, b2, b3] = *base.as_limbs();
    if (e0 | e1 | e2 | e3) == 0 || ((b1 | b2 | b3) == 0 && b0 == WAD_U64) {
        return Ok(WAD);
    }
    if (b0 | b1 | b2 | b3) == 0 {
        return Ok(U256::ZERO);
    }
    if (e1 | e2 | e3) == 0 {
        match e0 {
            WAD_U64 => return Ok(base),
            TWO_WAD_U64 => return mul_wad_up_inner(base, base),
            FOUR_WAD_U64 => {
                let sq = mul_wad_up_inner(base, base)?;
                return mul_wad_up_inner(sq, sq);
            }
            THREE_WAD_U64 => {
                let sq = mul_wad_up_inner(base, base)?;
                let raw = mul_wad_up_inner(sq, base)?;
                return add_pow_up_guard_inner(raw);
            }
            HALF_WAD_U64 => return pow_wad_half_inner(base, Rounding::Up),
            QUARTER_WAD_U64 => return pow_wad_quarter_inner(base, Rounding::Up),
            _ => {}
        }
    }
    pow_wad_general_inner(base, exp, Rounding::Up)
}

#[inline]
fn pow_wad_down_inner(base: U256, exp: U256) -> Result<U256, KernelMathError> {
    let [e0, e1, e2, e3] = *exp.as_limbs();
    let [b0, b1, b2, b3] = *base.as_limbs();
    if (e0 | e1 | e2 | e3) == 0 || ((b1 | b2 | b3) == 0 && b0 == WAD_U64) {
        return Ok(WAD);
    }
    if (b0 | b1 | b2 | b3) == 0 {
        return Ok(U256::ZERO);
    }
    if (e1 | e2 | e3) == 0 {
        match e0 {
            WAD_U64 => return Ok(base),
            TWO_WAD_U64 => return mul_wad_down_inner(base, base),
            FOUR_WAD_U64 => {
                let sq = mul_wad_down_inner(base, base)?;
                return mul_wad_down_inner(sq, sq);
            }
            THREE_WAD_U64 => {
                let sq = mul_wad_down_inner(base, base)?;
                let raw = mul_wad_down_inner(sq, base)?;
                return sub_pow_down_guard_inner(raw);
            }
            HALF_WAD_U64 => return pow_wad_half_inner(base, Rounding::Down),
            QUARTER_WAD_U64 => return pow_wad_quarter_inner(base, Rounding::Down),
            _ => {}
        }
    }
    pow_wad_general_inner(base, exp, Rounding::Down)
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
    pow_wad_up_inner(base, exp).map_err(math_err)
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
    pow_wad_down_inner(base, exp).map_err(math_err)
}

fn signed_from_u256_inner(mag: U256, sign: hpm_domain::Sign) -> Result<I256, KernelMathError> {
    let pos = I256::try_from(mag).map_err(|_| KernelMathError::Overflow)?;
    match sign {
        hpm_domain::Sign::Negative => pos.checked_neg().ok_or(KernelMathError::Overflow),
        hpm_domain::Sign::Positive => Ok(pos),
    }
}

#[cfg(test)]
fn signed_from_u256(mag: U256, sign: hpm_domain::Sign) -> Result<I256, ProtocolError> {
    signed_from_u256_inner(mag, sign).map_err(math_err)
}

/// Computes `signed * unsigned / WAD` with directed rounding toward `+inf` (`Rounding::Up`) or
/// `-inf` (`Rounding::Down`).
#[cold]
#[inline(never)]
fn mul_i256_by_u256_div_wad_inner(
    signed: I256,
    unsigned: U256,
    rounding: Rounding,
) -> Result<I256, KernelMathError> {
    let sign = if signed.is_negative() {
        hpm_domain::Sign::Negative
    } else {
        hpm_domain::Sign::Positive
    };
    let mag = signed.unsigned_abs();
    let mag_rounding = match (sign, rounding) {
        (hpm_domain::Sign::Positive, Rounding::Up)
        | (hpm_domain::Sign::Negative, Rounding::Down) => Rounding::Up,
        (hpm_domain::Sign::Positive, Rounding::Down)
        | (hpm_domain::Sign::Negative, Rounding::Up) => Rounding::Down,
    };
    let scaled = mul_div_inner(mag, unsigned, WAD, mag_rounding)?;
    signed_from_u256_inner(scaled, sign)
}

#[cfg(test)]
fn mul_i256_by_u256_div_wad(
    signed: I256,
    unsigned: U256,
    rounding: Rounding,
) -> Result<I256, ProtocolError> {
    mul_i256_by_u256_div_wad_inner(signed, unsigned, rounding).map_err(math_err)
}

/// Widens a [`U256`] into a [`U512`] without loss or `as` casts.
#[inline]
#[must_use]
pub const fn u256_to_u512(val: U256) -> U512 {
    let [l0, l1, l2, l3] = *val.as_limbs();
    U512::from_limbs([l0, l1, l2, l3, 0, 0, 0, 0])
}

#[inline]
const fn u512_to_u256_inner(val: U512) -> Result<U256, KernelMathError> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *val.as_limbs();
    if (l4 | l5 | l6 | l7) != 0 {
        return Err(KernelMathError::Overflow);
    }
    Ok(U256::from_limbs([l0, l1, l2, l3]))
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

#[inline]
fn div_ceil_u256_inner(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let [b0, b1, b2, b3] = *b.as_limbs();
    if (b0 | b1 | b2 | b3) == 0 {
        return Err(KernelMathError::DivisionByZero);
    }
    let [a0, a1, a2, a3] = *a.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        if (a1 | b1) == 0 {
            let q = a0 / b0;
            let r = a0.wrapping_sub(q.wrapping_mul(b0));
            return Ok(U256::from(if r == 0 { q } else { q.wrapping_add(1) }));
        }
        let a128 = u128_from_limbs(a0, a1);
        let b128 = u128_from_limbs(b0, b1);
        let q = a128 / b128;
        let r = a128.wrapping_sub(q.wrapping_mul(b128));
        return Ok(u128_to_u256(if r == 0 { q } else { q.wrapping_add(1) }));
    }
    if (b1 | b2 | b3) == 0 {
        let (ql, r) = div_rem_u256_by_u64([a0, a1, a2, a3], b0);
        let q = U256::from_limbs(ql);
        return if r == 0 {
            Ok(q)
        } else {
            q.checked_add(U256::ONE).ok_or(KernelMathError::Overflow)
        };
    }
    div_ceil_u256_cold(a, b)
}

#[cold]
#[inline(never)]
fn div_ceil_u256_cold(a: U256, b: U256) -> Result<U256, KernelMathError> {
    let (q, r) = a.div_rem(b);
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U256::ONE).ok_or(KernelMathError::Overflow)
    }
}

/// Checked ceiling division `ceil(a / b)` over [`U256`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_ceil_u256(a: U256, b: U256) -> Result<U256, ProtocolError> {
    div_ceil_u256_inner(a, b).map_err(math_err)
}

#[inline]
fn u256_low_u128(v: U256) -> Option<u128> {
    u256_to_u128_opt(v)
}

#[inline]
const fn u512_as_u256(v: U512) -> Option<U256> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        Some(U256::from_limbs([l0, l1, l2, l3]))
    } else {
        None
    }
}

#[inline]
const fn u512_low_u64(v: U512) -> Option<u64> {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *v.as_limbs();
    if (l1 | l2 | l3 | l4 | l5 | l6 | l7) == 0 {
        Some(l0)
    } else {
        None
    }
}

#[inline]
fn div_rem_u256_by_u64([a0, a1, a2, a3]: [u64; 4], d: u64) -> ([u64; 4], u64) {
    let d128 = u128::from(d);
    let c3 = u128::from(a3);
    let q3 = c3 / d128;
    let r3 = c3.wrapping_sub(q3.wrapping_mul(d128));
    let c2 = (r3 << 64) | u128::from(a2);
    let q2 = c2 / d128;
    let r2 = c2.wrapping_sub(q2.wrapping_mul(d128));
    let c1 = (r2 << 64) | u128::from(a1);
    let q1 = c1 / d128;
    let r1 = c1.wrapping_sub(q1.wrapping_mul(d128));
    let c0 = (r1 << 64) | u128::from(a0);
    let q0 = c0 / d128;
    let r0 = c0.wrapping_sub(q0.wrapping_mul(d128));
    (
        [
            split_u128(q0).0,
            split_u128(q1).0,
            split_u128(q2).0,
            split_u128(q3).0,
        ],
        split_u128(r0).0,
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
        *slot = split_u128(qv).0;
        rem = cur.wrapping_sub(qv.wrapping_mul(d128));
    }
    (q, split_u128(rem).0)
}

/// One division-free normalized 4-by-3 Knuth step using precomputed `v = reciprocal_2by1(dn2)`.
#[inline]
fn knuth_4by3_step(
    [u0, u1, u2, u3]: [u64; 4],
    [dn0, dn1, dn2]: [u64; 3],
    v: u64,
) -> (u64, [u64; 3]) {
    let (mut q_hat, mut r_hat, mut r_overflow) = if u3 >= dn2 {
        let (rh, ov) = u2.overflowing_add(dn2);
        (u64::MAX, rh, ov)
    } else {
        let (qh, rh) = udiv_2by1_norm(u3, u2, dn2, v);
        (qh, rh, false)
    };
    while !r_overflow {
        let prod = u128::from(q_hat).wrapping_mul(u128::from(dn1));
        let rhs = u128_from_limbs(u1, r_hat);
        if prod > rhs {
            q_hat = q_hat.wrapping_sub(1);
            let (next_r, ov) = r_hat.overflowing_add(dn2);
            r_hat = next_r;
            r_overflow = ov;
        } else {
            break;
        }
    }
    if q_hat == 0 {
        return (0, [u0, u1, u2]);
    }
    let q128 = u128::from(q_hat);
    let (p0_lo, c0) = split_u128(q128.wrapping_mul(u128::from(dn0)));
    let (p1_lo, c1) = split_u128(
        q128.wrapping_mul(u128::from(dn1))
            .wrapping_add(u128::from(c0)),
    );
    let (p2_lo, c2) = split_u128(
        q128.wrapping_mul(u128::from(dn2))
            .wrapping_add(u128::from(c1)),
    );

    let (mut r0, b0) = u0.overflowing_sub(p0_lo);
    let (r1a, b1a) = u1.overflowing_sub(p1_lo);
    let (mut r1, b1b) = r1a.overflowing_sub(u64::from(b0));
    let b1 = b1a || b1b;
    let (r2a, b2a) = u2.overflowing_sub(p2_lo);
    let (mut r2, b2b) = r2a.overflowing_sub(u64::from(b1));
    let b2 = b2a || b2b;
    let (r3a, b3a) = u3.overflowing_sub(c2);
    let (_, b3b) = r3a.overflowing_sub(u64::from(b2));
    if b3a || b3b {
        q_hat = q_hat.wrapping_sub(1);
        let (s0, ac0) = r0.overflowing_add(dn0);
        let (s1a, carry_mid_a) = r1.overflowing_add(dn1);
        let (s1, carry_mid_b) = s1a.overflowing_add(u64::from(ac0));
        let (s2a, _) = r2.overflowing_add(dn2);
        let (s2, _) = s2a.overflowing_add(u64::from(carry_mid_a || carry_mid_b));
        r0 = s0;
        r1 = s1;
        r2 = s2;
    }
    (q_hat, [r0, r1, r2])
}

/// Division-free exact `(a * b) / d` for 3-limb (<= 192-bit) inputs when quotient fits in `U256`.
#[inline]
fn mul_div_u192_recip(
    [a0, a1, a2]: [u64; 3],
    [b0, b1, b2]: [u64; 3],
    [d0, d1, d2]: [u64; 3],
    rounding: Rounding,
) -> Option<U256> {
    let p00 = u128::from(a0).wrapping_mul(u128::from(b0));
    let (n0, c0) = split_u128(p00);

    let p01 = u128::from(a0).wrapping_mul(u128::from(b1));
    let p10 = u128::from(a1).wrapping_mul(u128::from(b0));
    let (s1a, ov1_first) = p01.overflowing_add(p10);
    let (s1, ov1_second) = s1a.overflowing_add(u128::from(c0));
    let (n1, c1_lo) = split_u128(s1);
    let c1 = u128::from(c1_lo)
        .wrapping_add(u128::from(u8::from(ov1_first) + u8::from(ov1_second)) << 64);

    let p02 = u128::from(a0).wrapping_mul(u128::from(b2));
    let p11 = u128::from(a1).wrapping_mul(u128::from(b1));
    let p20 = u128::from(a2).wrapping_mul(u128::from(b0));
    let (s2a, ov2_first) = p02.overflowing_add(p11);
    let (s2_mid, ov2_second) = s2a.overflowing_add(p20);
    let (s2, ov2_third) = s2_mid.overflowing_add(c1);
    let (n2, c2_lo) = split_u128(s2);
    let c2 = u128::from(c2_lo).wrapping_add(
        u128::from(u8::from(ov2_first) + u8::from(ov2_second) + u8::from(ov2_third)) << 64,
    );

    let p12 = u128::from(a1).wrapping_mul(u128::from(b2));
    let p21 = u128::from(a2).wrapping_mul(u128::from(b1));
    let (s3a, ov3_first) = p12.overflowing_add(p21);
    let (s3, ov3_second) = s3a.overflowing_add(c2);
    let (n3, c3_lo) = split_u128(s3);
    let c3 = u128::from(c3_lo)
        .wrapping_add(u128::from(u8::from(ov3_first) + u8::from(ov3_second)) << 64);

    let p22 = u128::from(a2).wrapping_mul(u128::from(b2));
    let s4 = p22.wrapping_add(c3);
    let (n4, n5) = split_u128(s4);

    let shift = d2.leading_zeros();
    let (dn, u0, u1, u2, u3, u4, u5, u6) = if shift == 0 {
        ([d0, d1, d2], n0, n1, n2, n3, n4, n5, 0u64)
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            [
                d0 << shift,
                (d1 << shift) | (d0 >> inv),
                (d2 << shift) | (d1 >> inv),
            ],
            n0 << shift,
            (n1 << shift) | (n0 >> inv),
            (n2 << shift) | (n1 >> inv),
            (n3 << shift) | (n2 >> inv),
            (n4 << shift) | (n3 >> inv),
            (n5 << shift) | (n4 >> inv),
            n5 >> inv,
        )
    };
    let v = reciprocal_2by1(dn[2]);
    let (q3, [r0, r1, r2]) = knuth_4by3_step([u3, u4, u5, u6], dn, v);
    let (q2, [r0, r1, r2]) = knuth_4by3_step([u2, r0, r1, r2], dn, v);
    let (q1, [r0, r1, r2]) = knuth_4by3_step([u1, r0, r1, r2], dn, v);
    let (q0, [r0, r1, r2]) = knuth_4by3_step([u0, r0, r1, r2], dn, v);

    let quot = U256::from_limbs([q0, q1, q2, q3]);
    match rounding {
        Rounding::Down => Some(quot),
        Rounding::Up => {
            if (r0 | r1 | r2) == 0 {
                Some(quot)
            } else {
                quot.checked_add(U256::ONE)
            }
        }
    }
}

/// Compile-time exact ceiling table `ceil((i / 512)^(-1/3) * 2^30)` (`Q2.30`) for `i in 64..=512`,
/// covering normalized cube-root mantissas `m in [1/8, 1]`.
///
/// By convexity of `m^(-1/3)` together with ceiling node rounding, secant interpolation on every
/// interval plus the `2^-28` bias in [`inv_cbrt_q2_62_quartic`] guarantees `m * y0^3 > 1`
/// strictly for every 64-bit mantissa.
const CBRT_INV_LUT449: [u32; 449] = {
    const RHS: u128 = 1u128 << 99;
    let mut lut = [0u32; 449];
    let mut rem: &mut [u32] = &mut lut;
    let mut i: u128 = 64;
    while let Some((slot, tail)) = rem.split_first_mut() {
        if i == 64 {
            *slot = 0x8000_0000;
        } else {
            let mut v32: u32 = 0x7fff_ffff;
            let mut v128: u128 = 0x7fff_ffff;
            let mut b32: u32 = 1u32 << 29;
            let mut b128: u128 = 1u128 << 29;
            while b32 > 0 {
                let cand = v128 - b128;
                if cand * cand * cand * i >= RHS {
                    v32 -= b32;
                    v128 = cand;
                }
                b32 >>= 1;
                b128 >>= 1;
            }
            *slot = v32;
        }
        i += 1;
        rem = tail;
    }
    lut
};

/// High 64 bits of the 128-bit unsigned product `a * b`.
#[expect(
    clippy::inline_always,
    reason = "single-mulq high-word product in division-free cube root"
)]
#[inline(always)]
fn mul_hi_u64(a: u64, b: u64) -> u64 {
    split_u128(u128::from(a).wrapping_mul(u128::from(b))).1
}

/// Exact `(floor((r * 2^64 + a) / 3), (r * 2^64 + a) % 3)` for `r in 0..3` via `2^64 = 3 * M3 + 1`.
#[inline]
const fn div_limb_with_rem3(r: u64, a: u64) -> (u64, u64) {
    const M3: u64 = 0x5555_5555_5555_5555;
    let qa = a / 3;
    let ra = a.wrapping_sub(qa.wrapping_mul(3));
    let rem_sum = ra.wrapping_add(r);
    let base = r.wrapping_mul(M3).wrapping_add(qa);
    if rem_sum >= 3 {
        (base.wrapping_add(1), rem_sum.wrapping_sub(3))
    } else {
        (base, rem_sum)
    }
}

/// Exact division-free `floor(v / 3)` over `u128` using two 64-bit magic multiplies (zero `__udivti3`).
#[expect(
    clippy::inline_always,
    reason = "hot division-free u128/3 for Newton inverse cube root"
)]
#[inline(always)]
fn div_u128_by_3_exact(v: u128) -> u128 {
    let (a0, a1) = split_u128(v);
    let (q1, r1) = div_limb_with_rem3(0, a1);
    let (q0, _) = div_limb_with_rem3(r1, a0);
    u128_from_limbs(q0, q1)
}

/// Computes `m^(-1/3)` in `Q2.62` to 56.5+ exact bits using one secant LUT lookup and one
/// branchless 4th-order Householder/Taylor update `(1 + e)^(-1/3) = 1 - e/3 + 2e^2/9 - 14e^3/81`.
///
/// Precondition: `m_64 >= 2^61` (corresponding to `m in [1/8, 1)`).
#[inline]
fn inv_cbrt_q2_62_quartic(m_64: u64) -> u64 {
    const ONE_THIRD_Q64: u64 = 0x5555_5555_5555_5555;
    const TWO_NINTHS_Q64: u64 = 0x38e3_8e38_e38e_38e4;
    const FOURTEEN_81ST_Q64: u64 = 0x2c3c_9eec_bfb1_5b57;

    let raw_idx = usize::try_from((m_64 >> 55).saturating_sub(64)).unwrap_or(0);
    let idx = raw_idx.min(447);
    let sub = (m_64 >> 39) & 0xffff;
    let y_lo = u64::from(CBRT_INV_LUT449.get(idx).copied().unwrap_or(0x4000_0000));
    let y_hi = u64::from(
        CBRT_INV_LUT449
            .get(idx.wrapping_add(1))
            .copied()
            .unwrap_or(0x4000_0000),
    );
    let y0 = ((y_lo << 16).wrapping_sub(y_lo.wrapping_sub(y_hi).wrapping_mul(sub)) << 16)
        .wrapping_add(1u64 << 34);
    let y2 = mul_hi_u64(y0, y0);
    let my = mul_hi_u64(m_64, y0);
    let my3 = mul_hi_u64(my, y2);
    let e_q64 = my3.saturating_sub(1u64 << 58) << 6;
    let p2 = TWO_NINTHS_Q64.wrapping_sub(mul_hi_u64(e_q64, FOURTEEN_81ST_Q64));
    let p1 = ONE_THIRD_Q64.wrapping_sub(mul_hi_u64(e_q64, p2));
    let corr = mul_hi_u64(e_q64, p1);
    y0.wrapping_sub(mul_hi_u64(y0, corr))
}

/// Refines `m^(-1/3)` to `Q2.126` (111+ exact bits) via one branchless `u128` Newton iteration
/// `y1 = y0 * ((4 - m * y0^3) / 3)` with zero divisions.
#[expect(
    clippy::inline_always,
    reason = "single-step 128-bit Newton inverse cube root for 129..=512-bit inputs"
)]
#[inline(always)]
fn inv_cbrt_q2_126(m_128: u128) -> u128 {
    let (_, m_64) = split_u128(m_128);
    let y64 = inv_cbrt_q2_62_quartic(m_64);
    let y2_q4_124 = u128::from(y64).wrapping_mul(u128::from(y64));
    let (my_hi, my_lo) = mul_u128_by_u64_wide(m_128, y64);
    let my_q2_126 = (my_hi << 64) | (my_lo >> 64);
    let (my3_q6_122, _) = wide_mul_u128(my_q2_126, y2_q4_124);
    let f = (4u128 << 122).wrapping_sub(my3_q6_122);
    let f_div3 = div_u128_by_3_exact(f);
    let (p_hi, p_lo) = mul_u128_by_u64_wide(f_div3, y64);
    (p_hi << 70) | (p_lo >> 58)
}

/// Extracts the top 192 bits of `n` shifted right by `three_k - 192` (`three_k in 258..=513`).
#[inline]
const fn u512_top_bits_192(nl: [u64; 8], three_k: u32) -> [u64; 3] {
    let sh = three_k.wrapping_sub(192);
    let [b0, b1, b2, b3] = match sh >> 6 {
        1 => [nl[1], nl[2], nl[3], nl[4]],
        2 => [nl[2], nl[3], nl[4], nl[5]],
        3 => [nl[3], nl[4], nl[5], nl[6]],
        4 => [nl[4], nl[5], nl[6], nl[7]],
        _ => [nl[5], nl[6], nl[7], 0],
    };
    let s = sh & 63;
    if s == 0 {
        [b0, b1, b2]
    } else {
        let inv = 64u32.wrapping_sub(s);
        [
            (b0 >> s) | (b1 << inv),
            (b1 >> s) | (b2 << inv),
            (b2 >> s) | (b3 << inv),
        ]
    }
}

/// Cold exact boundary verifier for `u128` cube roots landing within the `2^-10` integer-boundary band.
#[cold]
#[inline(never)]
const fn verify_icbrt_u128_boundary(n: u128, mut x: u128) -> u128 {
    loop {
        let sq = x.wrapping_mul(x);
        if let Some(c) = sq.checked_mul(x) {
            if c > n {
                x = x.saturating_sub(1);
                continue;
            }
            let rem = n - c;
            let step = sq.wrapping_add(x).saturating_mul(3).saturating_add(1);
            if rem >= step {
                x = x.wrapping_add(1);
                continue;
            }
            return x;
        }
        x = x.saturating_sub(1);
    }
}

/// Cold exact boundary verifier for `U256` cube roots landing within the `2^-12` integer-boundary band.
#[cold]
#[inline(never)]
fn verify_icbrt_u256_boundary(n: U256, mut x: u128) -> u128 {
    loop {
        let (sq_hi, sq_lo) = wide_mul_u128(x, x);
        let (p0_hi, p0_lo) = wide_mul_u128(sq_lo, x);
        let (p1_hi, p1_lo) = wide_mul_u128(sq_hi, x);
        let (hi, ov) = p0_hi.overflowing_add(p1_lo);
        if p1_hi != 0 || ov {
            x = x.saturating_sub(1);
            continue;
        }
        let (l0, l1) = split_u128(p0_lo);
        let (l2, l3) = split_u128(hi);
        let c = U256::from_limbs([l0, l1, l2, l3]);
        if c > n {
            x = x.saturating_sub(1);
            continue;
        }
        let rem = n - c;
        let (s0, s1) = split_u128(sq_lo);
        let (s2, s3) = split_u128(sq_hi);
        let sq256 = U256::from_limbs([s0, s1, s2, s3]);
        let sum = sq256.wrapping_add(u128_to_u256(x));
        let step = (sum << 1usize).wrapping_add(sum).wrapping_add(U256::ONE);
        if rem >= step {
            x = x.wrapping_add(1);
            continue;
        }
        return x;
    }
}

/// Cold exact boundary verifier for `U512` cube roots landing within the `2^-11` integer-boundary band.
#[cold]
#[inline(never)]
fn verify_icbrt_u512_boundary(n: U512, mut cur: [u64; 3]) -> U512 {
    loop {
        let [x0, x1, x2] = cur;
        let x_lo = u128_from_limbs(x0, x1);
        let (sq0_hi, s0) = wide_mul_u128(x_lo, x_lo);
        let (m_hi, m_lo) = mul_u128_by_u64_wide(x_lo, x2);
        let (s1, c1) = sq0_hi.overflowing_add(m_lo << 1);
        let s2 = u128::from(x2)
            .wrapping_mul(u128::from(x2))
            .wrapping_add(m_hi << 1)
            .wrapping_add(m_lo >> 127)
            .wrapping_add(u128::from(c1));
        let (p0_hi, c0) = wide_mul_u128(s0, x_lo);
        let (p1_hi, p1_lo) = wide_mul_u128(s1, x_lo);
        let (q0_hi, q0_lo) = mul_u128_by_u64_wide(s0, x2);
        let (t1a, carry_c1_first) = p0_hi.overflowing_add(p1_lo);
        let (c1_out, carry_c1_second) = t1a.overflowing_add(q0_lo);
        let k1 = u128::from(u8::from(carry_c1_first) + u8::from(carry_c1_second));
        let (p2_hi, p2_lo) = wide_mul_u128(s2, x_lo);
        let (q1_hi, q1_lo) = mul_u128_by_u64_wide(s1, x2);
        let (t2a, carry_c2_first) = p1_hi.overflowing_add(q0_hi);
        let (t2b, carry_c2_second) = t2a.overflowing_add(p2_lo);
        let (t2c, carry_c2_third) = t2b.overflowing_add(q1_lo);
        let (c2_out, carry_c2_fourth) = t2c.overflowing_add(k1);
        let k2 = u128::from(
            u8::from(carry_c2_first)
                + u8::from(carry_c2_second)
                + u8::from(carry_c2_third)
                + u8::from(carry_c2_fourth),
        );
        let (q2_hi, q2_lo) = mul_u128_by_u64_wide(s2, x2);
        let cube_opt = if q2_hi != 0 {
            None
        } else {
            p2_hi
                .checked_add(q1_hi)
                .and_then(|v| v.checked_add(q2_lo))
                .and_then(|v| v.checked_add(k2))
                .map(|c3_out| {
                    let (l0, l1) = split_u128(c0);
                    let (l2, l3) = split_u128(c1_out);
                    let (l4, l5) = split_u128(c2_out);
                    let (l6, l7) = split_u128(c3_out);
                    U512::from_limbs([l0, l1, l2, l3, l4, l5, l6, l7])
                })
        };
        if let Some(cube) = cube_opt {
            if cube > n {
                let (n0, b0) = cur[0].overflowing_sub(1);
                let (n1, b1) = cur[1].overflowing_sub(u64::from(b0));
                cur = [n0, n1, cur[2].wrapping_sub(u64::from(b1))];
                continue;
            }
            let rem = n - cube;
            let (sl0, sl1) = split_u128(s0);
            let (sl2, sl3) = split_u128(s1);
            let (sl4, sl5) = split_u128(s2);
            let sq_512 = U512::from_limbs([sl0, sl1, sl2, sl3, sl4, sl5, 0, 0]);
            let cur_512 = U512::from_limbs([cur[0], cur[1], cur[2], 0, 0, 0, 0, 0]);
            let sum = sq_512.wrapping_add(cur_512);
            let step = (sum << 1usize).wrapping_add(sum).wrapping_add(U512::ONE);
            if rem >= step {
                let (n0, carry0) = cur[0].overflowing_add(1);
                let (n1, carry1) = cur[1].overflowing_add(u64::from(carry0));
                cur = [n0, n1, cur[2].wrapping_add(u64::from(carry1))];
                continue;
            }
            return cur_512;
        }
        let (n0, b0) = cur[0].overflowing_sub(1);
        let (n1, b1) = cur[1].overflowing_sub(u64::from(b0));
        cur = [n0, n1, cur[2].wrapping_sub(u64::from(b1))];
    }
}

/// Certified zero-division `floor(cbrt(n))` for `n: u128`.
#[inline]
fn icbrt_u128_cert(n: u128) -> u128 {
    if n < 64 {
        return if n == 0 {
            0
        } else if n < 8 {
            1
        } else if n < 27 {
            2
        } else {
            3
        };
    }
    let bits = 128u32.wrapping_sub(n.leading_zeros());
    let k = bits.div_ceil(3);
    let three_k = k * 3;
    let m_64 = split_u128(if three_k >= 64 {
        n >> (three_k - 64)
    } else {
        n << (64 - three_k)
    })
    .0;
    let y64 = inv_cbrt_q2_62_quartic(m_64);
    let y2_q4_60 = mul_hi_u64(y64, y64);
    let r_q4_124 = u128::from(m_64).wrapping_mul(u128::from(y2_q4_60));
    let rsh = 124 - k;
    let x = r_q4_124 >> rsh;
    // Relative error < 2^-55.4 on k <= 43 => root error < 2^-12.4; top 16 frac bits in
    // [64, 0xffc0] (2^-10 guard band, >6x safety margin) certifies floor(cbrt(n)) == x.
    let frac16 = (r_q4_124 >> (rsh - 16)) & 0xffff;
    if (64..=0xffc0).contains(&frac16) {
        return x;
    }
    verify_icbrt_u128_boundary(n, x)
}

/// Certified zero-division `floor(cbrt(n))` for `n: U256`.
#[inline]
fn icbrt_u256_cert(n: U256) -> u128 {
    let [n0, n1, n2, n3] = *n.as_limbs();
    if (n2 | n3) == 0 {
        return icbrt_u128_cert(u128_from_limbs(n0, n1));
    }
    let bits = if n3 != 0 {
        256u32.wrapping_sub(n3.leading_zeros())
    } else {
        192u32.wrapping_sub(n2.leading_zeros())
    };
    let k = bits.div_ceil(3);
    let three_k = k * 3;
    let sh = three_k - 128;
    let [b0, b1, b2] = match sh >> 6 {
        0 => [n0, n1, n2],
        1 => [n1, n2, n3],
        2 => [n2, n3, 0],
        _ => [n3, 0, 0],
    };
    let s = sh & 63;
    let m_128 = if s == 0 {
        u128_from_limbs(b0, b1)
    } else {
        let inv = 64u32.wrapping_sub(s);
        u128_from_limbs((b0 >> s) | (b1 << inv), (b1 >> s) | (b2 << inv))
    };
    let y128 = inv_cbrt_q2_126(m_128);
    let (y2_hi, _) = wide_mul_u128(y128, y128);
    let (r_q4_124, _) = wide_mul_u128(m_128, y2_hi);
    let rsh = 124 - k;
    let x = r_q4_124 >> rsh;
    // Relative error < 2^-109.9 on k <= 86 => root error < 2^-23.9; top 16 frac bits in
    // [16, 0xfff0] (2^-12 guard band, >3800x safety margin) certifies floor(cbrt(n)) == x.
    let frac16 = (r_q4_124 >> (rsh - 16)) & 0xffff;
    if (16..=0xfff0).contains(&frac16) {
        return x;
    }
    verify_icbrt_u256_boundary(n, x)
}

/// Checked ceiling division `ceil(a / b)` over [`U512`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or overflow.
#[inline]
pub fn div_ceil_u512(a: U512, b: U512) -> Result<U512, ProtocolError> {
    div_ceil_u512_inner(a, b).map_err(math_err)
}

#[inline]
fn div_ceil_u512_inner(a: U512, b: U512) -> Result<U512, KernelMathError> {
    if b.is_zero() {
        return Err(KernelMathError::DivisionByZero);
    }
    if let Some(d64) = u512_low_u64(b) {
        if let Some(a256) = u512_as_u256(a) {
            if let Some(a128) = u256_low_u128(a256) {
                let d128 = u128::from(d64);
                let q = a128 / d128;
                let r = a128.wrapping_sub(q.wrapping_mul(d128));
                return Ok(U512::from(if r == 0 { q } else { q.wrapping_add(1) }));
            }
            let (ql, r) = div_rem_u256_by_u64(*a256.as_limbs(), d64);
            let q = U512::from_limbs([ql[0], ql[1], ql[2], ql[3], 0, 0, 0, 0]);
            return if r == 0 {
                Ok(q)
            } else {
                q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow)
            };
        }
        let (ql, r) = div_rem_u512_by_u64(*a.as_limbs(), d64);
        let q = U512::from_limbs(ql);
        return if r == 0 {
            Ok(q)
        } else {
            q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow)
        };
    }
    if let (Some(a256), Some(b256)) = (u512_as_u256(a), u512_as_u256(b)) {
        return Ok(u256_to_u512(div_ceil_u256_inner(a256, b256)?));
    }
    div_ceil_u512_cold(a, b)
}

#[cold]
#[inline(never)]
fn div_ceil_u512_cold(a: U512, b: U512) -> Result<U512, KernelMathError> {
    let (q, r) = a.div_rem(b);
    if r.is_zero() {
        Ok(q)
    } else {
        q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow)
    }
}

/// Checked `a * b / d` over [`U512`] with directed [`Rounding`].
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on division by zero or 512-bit overflow.
#[inline]
pub fn mul_div_u512(a: U512, b: U512, d: U512, rounding: Rounding) -> Result<U512, ProtocolError> {
    mul_div_u512_inner(a, b, d, rounding).map_err(math_err)
}

#[inline]
fn mul_div_u512_inner(
    a: U512,
    b: U512,
    d: U512,
    rounding: Rounding,
) -> Result<U512, KernelMathError> {
    if d.is_zero() {
        return Err(KernelMathError::DivisionByZero);
    }
    if let (Some(a256), Some(b256), Some(d256)) =
        (u512_as_u256(a), u512_as_u256(b), u512_as_u256(d))
    {
        let [a0, a1, a2, a3] = *a256.as_limbs();
        let [b0, b1, b2, b3] = *b256.as_limbs();
        let [d0, d1, d2, d3] = *d256.as_limbs();
        if (a2 | a3 | b2 | b3 | d2 | d3) == 0 {
            let d128 = u128_from_limbs(d0, d1);
            let (hi, lo) = wide_mul_u128(u128_from_limbs(a0, a1), u128_from_limbs(b0, b1));
            if hi < d128 {
                let (quot, rem) = div_u256_by_u128_fast(hi, lo, d128);
                let out = match rounding {
                    Rounding::Down => U512::from(quot),
                    Rounding::Up => {
                        if rem == 0 {
                            U512::from(quot)
                        } else if let Some(inc) = quot.checked_add(1) {
                            U512::from(inc)
                        } else {
                            U512::from_limbs([0, 0, 1, 0, 0, 0, 0, 0])
                        }
                    }
                };
                return Ok(out);
            }
        }
        if (d1 | d2 | d3) == 0 {
            let prod: U512 = a256.widening_mul(b256);
            let (ql, rem) = div_rem_u512_by_u64(*prod.as_limbs(), d0);
            let q = U512::from_limbs(ql);
            return match rounding {
                Rounding::Down => Ok(q),
                Rounding::Up if rem == 0 => Ok(q),
                Rounding::Up => q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow),
            };
        }
        if (a3 | b3 | d3) == 0
            && d2 != 0
            && let Some(q256) =
                mul_div_u192_recip([a0, a1, a2], [b0, b1, b2], [d0, d1, d2], rounding)
        {
            return Ok(u256_to_u512(q256));
        }
    }
    mul_div_u512_cold(a, b, d, rounding)
}

#[cold]
#[inline(never)]
fn mul_div_u512_cold(
    a: U512,
    b: U512,
    d: U512,
    rounding: Rounding,
) -> Result<U512, KernelMathError> {
    if let (Some(a256), Some(b256), Some(d256)) =
        (u512_as_u256(a), u512_as_u256(b), u512_as_u256(d))
    {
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
        let prod: U512 = a256.widening_mul(b256);
        return match rounding {
            Rounding::Down => u512_low_u64(d).map_or_else(
                || prod.checked_div(d).ok_or(KernelMathError::DivisionByZero),
                |d64| {
                    Ok(U512::from_limbs(
                        div_rem_u512_by_u64(*prod.as_limbs(), d64).0,
                    ))
                },
            ),
            Rounding::Up => div_ceil_u512_inner(prod, d),
        };
    }
    let prod = a.checked_mul(b).ok_or(KernelMathError::Overflow)?;
    match rounding {
        Rounding::Down => u512_low_u64(d).map_or_else(
            || prod.checked_div(d).ok_or(KernelMathError::DivisionByZero),
            |d64| {
                Ok(U512::from_limbs(
                    div_rem_u512_by_u64(*prod.as_limbs(), d64).0,
                ))
            },
        ),
        Rounding::Up => div_ceil_u512_inner(prod, d),
    }
}

/// Compile-time exact ceiling table `ceil((i / 512)^(-1/2) * 2^30)` (`Q2.30`) for `i in 128..=512`,
/// covering normalized square-root mantissas `m in [1/4, 1]`.
const SQRT_INV_LUT385: [u32; 385] = {
    const RHS: u128 = 1u128 << 69;
    let mut lut = [0u32; 385];
    let mut rem: &mut [u32] = &mut lut;
    let mut i: u128 = 128;
    while let Some((slot, tail)) = rem.split_first_mut() {
        if i == 128 {
            *slot = 0x8000_0000;
        } else {
            let mut v32: u32 = 0x7fff_ffff;
            let mut v128: u128 = 0x7fff_ffff;
            let mut b32: u32 = 1u32 << 29;
            let mut b128: u128 = 1u128 << 29;
            while b32 > 0 {
                let cand = v128 - b128;
                if cand * cand * i >= RHS {
                    v32 -= b32;
                    v128 = cand;
                }
                b32 >>= 1;
                b128 >>= 1;
            }
            *slot = v32;
        }
        i += 1;
        rem = tail;
    }
    lut
};

/// Exact 3-`mulq` symmetric square `a * a == hi * 2^128 + lo` over `u128`.
#[expect(
    clippy::inline_always,
    reason = "3-mulq symmetric u128 square inside certified inverse square root"
)]
#[inline(always)]
fn square_u128_wide(a: u128) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let p00 = u128::from(a0).wrapping_mul(u128::from(a0));
    let p01 = u128::from(a0).wrapping_mul(u128::from(a1));
    let p11 = u128::from(a1).wrapping_mul(u128::from(a1));
    let (lo_0, lo_1) = split_u128(p00);
    let (cross_lo, cross_hi) = split_u128(p01);
    let (t1, c1) = cross_lo.overflowing_add(cross_lo);
    let (r1, c2) = t1.overflowing_add(lo_1);
    let hi_add = u128::from(cross_hi)
        .wrapping_add(u128::from(cross_hi))
        .wrapping_add(u128::from(u8::from(c1) + u8::from(c2)));
    (p11.wrapping_add(hi_add), u128_from_limbs(lo_0, r1))
}

/// Computes `m^(-1/2)` in `Q2.62` (59.5+ exact bits) via secant LUT + Estrin-parallelized
/// 4th-order Taylor update `(1 + e)^(-1/2) = 1 - e/2 + e^2 * (3/8 - 5e/16)` (zero divisions).
#[inline(always)]
fn inv_sqrt_q2_62_quartic(m_64: u64) -> u64 {
    const THREE_EIGHTHS_Q64: u64 = 0x6000_0000_0000_0000;
    const FIVE_SIXTEENTHS_Q64: u64 = 0x5000_0000_0000_0000;
    let idx = usize::try_from((m_64 >> 55).saturating_sub(128))
        .unwrap_or(0)
        .min(383);
    let sub = (m_64 >> 39) & 0xffff;
    let y_lo = u64::from(SQRT_INV_LUT385.get(idx).copied().unwrap_or(0x4000_0000));
    let y_hi = u64::from(
        SQRT_INV_LUT385
            .get(idx.wrapping_add(1))
            .copied()
            .unwrap_or(0x4000_0000),
    );
    let y0 = ((y_lo << 16).wrapping_sub(y_lo.wrapping_sub(y_hi).wrapping_mul(sub)) << 16)
        .wrapping_add(1u64 << 35);
    let y2 = mul_hi_u64(y0, y0);
    let my2 = mul_hi_u64(m_64, y2);
    let e_q64 = my2.saturating_sub(1u64 << 60) << 4;
    let e2 = mul_hi_u64(e_q64, e_q64);
    let t = THREE_EIGHTHS_Q64.wrapping_sub(mul_hi_u64(e_q64, FIVE_SIXTEENTHS_Q64));
    let corr = (e_q64 >> 1).wrapping_sub(mul_hi_u64(e2, t));
    y0.wrapping_sub(mul_hi_u64(y0, corr))
}

/// Computes `sqrt(m)` to 115+ exact bits in `Q0.128` directly from `(m_128, y64)` via one
/// Karp–Markstein coupled step (4 `mulq`s, zero `inv_sqrt_q2_126`, zero divisions).
#[expect(
    clippy::inline_always,
    reason = "4-mulq Karp-Markstein 115-bit sqrt avoiding 128-bit reciprocal chain"
)]
#[inline(always)]
fn karp_sqrt_q0_128(m_128: u128, y64: u64) -> u128 {
    let (_, m_64) = split_u128(m_128);
    let m64_y = u128::from(m_64).wrapping_mul(u128::from(y64));
    // `m64_y >> 62` is `sqrt(m) * 2^64` within ~2 ULPs; subtracting `64` guarantees
    // `h0 <= floor(sqrt(m) * 2^64)` and `h0 <= u64::MAX`, with `|h0 - sqrt(m)| <= 2^-57.8`.
    let h0 = split_u128((m64_y >> 62).saturating_sub(64)).0;
    let h0_sq = u128::from(h0).wrapping_mul(u128::from(h0));
    let rem = m_128.wrapping_sub(h0_sq);
    let (c_hi, c_lo) = mul_u128_by_u64_wide(rem, y64);
    let corr = (c_hi << 65) | (c_lo >> 63);
    (u128::from(h0) << 64).saturating_add(corr)
}

/// Refines `m^(-1/2)` to `Q2.126` (118+ exact bits) from `(m_128, y64)` via one streamlined
/// 5-`mulq` division-free Newton step (executes in parallel with `karp_sqrt_q0_128`).
#[expect(
    clippy::inline_always,
    reason = "parallel 5-mulq 118-bit inverse square root refinement in isqrt_u512"
)]
#[inline(always)]
fn refine_inv_sqrt_q2_126(m_128: u128, y64: u64) -> u128 {
    let y2 = u128::from(y64).wrapping_mul(u128::from(y64));
    let (y2_lo, y2_hi) = split_u128(y2);
    let (m_lo, m_hi) = split_u128(m_128);
    let my2_hi = u128::from(m_hi)
        .wrapping_mul(u128::from(y2_hi))
        .wrapping_add(u128::from(m_hi).wrapping_mul(u128::from(y2_lo)) >> 64)
        .wrapping_add(u128::from(m_lo).wrapping_mul(u128::from(y2_hi)) >> 64);
    // `1 - m * y64^2` in Q4.124 has magnitude `< 2^-58`; biasing by `+2^-57` (`1 << 67`) yields
    // a strictly positive 68-bit value whose `>> 4` fits in `u64` with zero overflow.
    let e_pos = ((1u128 << 124) + (1u128 << 67)).wrapping_sub(my2_hi);
    let e_u64 = split_u128(e_pos >> 4).0;
    let prod = u128::from(e_u64).wrapping_mul(u128::from(y64));
    (u128::from(y64) << 64)
        .wrapping_add(prod >> 57)
        .wrapping_sub(u128::from(y64) << 6)
}

#[cold]
#[inline(never)]
const fn verify_isqrt_u128_boundary(n: u128, mut x: u128) -> (u128, bool) {
    loop {
        if let Some(sq) = x.checked_mul(x) {
            if sq > n {
                x = x.saturating_sub(1);
                continue;
            }
            let rem = n - sq;
            if rem >= (x << 1).wrapping_add(1) {
                x = x.wrapping_add(1);
                continue;
            }
            return (x, rem != 0);
        }
        x = x.saturating_sub(1);
    }
}

#[cold]
#[inline(never)]
fn verify_isqrt_u256_boundary(n: U256, mut x: u128) -> (u128, bool) {
    loop {
        let (sq_hi, sq_lo) = wide_mul_u128(x, x);
        let (s0, s1) = split_u128(sq_lo);
        let (s2, s3) = split_u128(sq_hi);
        let sq = U256::from_limbs([s0, s1, s2, s3]);
        if sq > n {
            x = x.saturating_sub(1);
            continue;
        }
        let rem = n - sq;
        let step = (u128_to_u256(x) << 1usize).wrapping_add(U256::ONE);
        if rem >= step {
            if x == u128::MAX {
                return (x, !rem.is_zero());
            }
            x = x.wrapping_add(1);
            continue;
        }
        return (x, !rem.is_zero());
    }
}

#[cold]
#[inline(never)]
fn verify_isqrt_u512_boundary(n: U512, cur: [u64; 4]) -> (U512, bool) {
    let mut x = U256::from_limbs(cur);
    loop {
        let sq: U512 = x.widening_mul(x);
        if sq > n {
            x = x.saturating_sub(U256::ONE);
            continue;
        }
        let rem = n - sq;
        let step = (u256_to_u512(x) << 1usize).wrapping_add(U512::ONE);
        if rem >= step {
            if x == U256::MAX {
                return (u256_to_u512(x), !rem.is_zero());
            }
            x = x.wrapping_add(U256::ONE);
            continue;
        }
        return (u256_to_u512(x), !rem.is_zero());
    }
}

/// Certified zero-division `(floor(sqrt(n)), sq < n)` for `n: u128`.
#[inline]
fn isqrt_u128_certified(n: u128) -> (u128, bool) {
    let (n0, n1) = split_u128(n);
    if n1 == 0 {
        let r = n0.isqrt();
        return (u128::from(r), r.wrapping_mul(r) < n0);
    }
    let bits = 128u32.wrapping_sub(n.leading_zeros());
    let k = bits.div_ceil(2);
    let m_128 = n << 128u32.wrapping_sub(k << 1);
    let y64 = inv_sqrt_q2_62_quartic(split_u128(m_128).1);
    let r_q0_128 = karp_sqrt_q0_128(m_128, y64);
    let rsh = 128u32.wrapping_sub(k);
    let x = r_q0_128 >> rsh;
    let frac16 = (r_q0_128 >> rsh.wrapping_sub(16)) & 0xffff;
    if (16..=0xfff0).contains(&frac16) {
        return (x, true);
    }
    verify_isqrt_u128_boundary(n, x)
}

/// Register-resident `(floor(sqrt(n)), sq < n)` for `n: U256` (zero `sret`, zero divisions):
/// - `<= 128` bits: `isqrt_u128_certified`
/// - `129..=192` bits (3 limbs, `k <= 96`): 10-`mulq` Karp–Markstein (`115+` bits -> `>19` frac bits)
/// - `193..=256` bits (4 limbs, `k <= 128`): 15-`mulq` coupled `Q0.192` Newton (`174+` bits)
#[inline]
fn isqrt_u256_certified(n: U256) -> (u128, bool) {
    let nl = *n.as_limbs();
    if (nl[2] | nl[3]) == 0 {
        return isqrt_u128_certified(u128_from_limbs(nl[0], nl[1]));
    }
    if nl[3] == 0 {
        // 3-limb fast path (`129..=192` bits, `k in 65..=96`): `karp_sqrt_q0_128` alone reaches
        // 115+ exact bits (`>= 19` fractional bits vs `2^-12` guard band -> >110x safety margin!).
        let s = nl[2].leading_zeros() & !1u32;
        let inv1 = 63u32.wrapping_sub(s);
        let m2 = (nl[2] << s) | ((nl[1] >> 1) >> inv1);
        let m1 = (nl[1] << s) | ((nl[0] >> 1) >> inv1);
        let k = 192u32.wrapping_sub(s) >> 1;
        let m_128 = u128_from_limbs(m1, m2);
        let y64 = inv_sqrt_q2_62_quartic(m2);
        let r_q0_128 = karp_sqrt_q0_128(m_128, y64);
        let rsh = 128u32.wrapping_sub(k);
        let x = r_q0_128 >> rsh;
        let frac16 = (r_q0_128 >> rsh.wrapping_sub(16)) & 0xffff;
        if (16..=0xfff0).contains(&frac16) {
            return (x, true);
        }
        return verify_isqrt_u256_boundary(n, x);
    }
    // 4-limb path (`193..=256` bits, `k in 97..=128`): coupled `Q0.192` Newton (`174+` bits).
    let s = nl[3].leading_zeros() & !1u32;
    let inv1 = 63u32.wrapping_sub(s);
    let m2 = (nl[3] << s) | ((nl[2] >> 1) >> inv1);
    let m1 = (nl[2] << s) | ((nl[1] >> 1) >> inv1);
    let m0 = (nl[1] << s) | ((nl[0] >> 1) >> inv1);
    let k = 256u32.wrapping_sub(s) >> 1;

    let m_128 = u128_from_limbs(m1, m2);
    let y64 = inv_sqrt_q2_62_quartic(m2);
    let r0 = karp_sqrt_q0_128(m_128, y64).saturating_sub(1u128 << 15);
    let (sq_hi, sq_lo) = square_u128_wide(r0);
    let (_, sq_lo_hi) = split_u128(sq_lo);
    let (sq_hi_lo, _) = split_u128(sq_hi);
    let diff_q192 = u128_from_limbs(m0, m1).wrapping_sub(u128_from_limbs(sq_lo_hi, sq_hi_lo));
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
    // `k in 97..=128` => `rsh = 192 - k in 64..=95` (`rsh >> 6 == 1` always).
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
        return (x, true);
    }
    verify_isqrt_u256_boundary(n, x)
}

#[inline]
const fn shift_limbs4_to_u256_and_frac16([l0, l1, l2, l3]: [u64; 4], rsh: u32) -> ([u64; 4], u64) {
    // Used by Stage B (`k in 161..=204` => `rsh = 256 - k in 52..=95`).
    let hi_w = rsh >= 64;
    let b0 = if hi_w { l1 } else { l0 };
    let b1 = if hi_w { l2 } else { l1 };
    let b2 = if hi_w { l3 } else { l2 };
    let b3 = if hi_w { 0 } else { l3 };
    let s = rsh & 63;
    let inv1 = 63u32.wrapping_sub(s);
    let cur = [
        (b0 >> s) | ((b1 << 1) << inv1),
        (b1 >> s) | ((b2 << 1) << inv1),
        (b2 >> s) | ((b3 << 1) << inv1),
        b3 >> s,
    ];
    let fsh = rsh.wrapping_sub(16);
    let fhi = fsh >= 64;
    let fl = if fhi { l1 } else { l0 };
    let fh = if fhi { l2 } else { l1 };
    let fs = fsh & 63;
    let finv1 = 63u32.wrapping_sub(fs);
    let frac_word = (fl >> fs) | ((fh << 1) << finv1);
    (cur, frac_word & 0xffff)
}

#[inline]
const fn shift_limbs5_stage_c([l0, l1, l2, l3, l4]: [u64; 5], rsh: u32) -> ([u64; 4], u64) {
    // Used by Stage C (`k in 205..=256` => `rsh = 320 - k in 64..=115`, `rsh >> 6 == 1` ALWAYS!).
    let s = rsh & 63;
    let inv1 = 63u32.wrapping_sub(s);
    let cur = [
        (l1 >> s) | ((l2 << 1) << inv1),
        (l2 >> s) | ((l3 << 1) << inv1),
        (l3 >> s) | ((l4 << 1) << inv1),
        l4 >> s,
    ];
    // `fsh = rsh - 16 in 48..=99` (`fsh >> 6` is strictly 0 or 1!).
    let fsh = rsh.wrapping_sub(16);
    let fhi = fsh >= 64;
    let fl = if fhi { l1 } else { l0 };
    let fh = if fhi { l2 } else { l1 };
    let fs = fsh & 63;
    let finv1 = 63u32.wrapping_sub(fs);
    let frac_word = (fl >> fs) | ((fh << 1) << finv1);
    (cur, frac_word & 0xffff)
}

/// 5-limb fast path (`257..=320` bits, `k in 129..=160`) for `isqrt_u512_impl`: 15-`mulq`
/// coupled `Q0.192` Newton reaches 174+ exact bits (`>= 14` fractional bits vs `2^-10` guard
/// band), skipping `refine_inv_sqrt_q2_126`, `wide_mul_u128`, and Stage C completely.
#[inline]
fn isqrt_u512_5limb<const CEIL: bool>(n: U512, nl: [u64; 8]) -> U512 {
    let s = nl[4].leading_zeros() & !1u32;
    let inv1 = 63u32.wrapping_sub(s);
    let m2 = (nl[4] << s) | ((nl[3] >> 1) >> inv1);
    let m1 = (nl[3] << s) | ((nl[2] >> 1) >> inv1);
    let m0 = (nl[2] << s) | ((nl[1] >> 1) >> inv1);
    let k = 320u32.wrapping_sub(s) >> 1;
    let m_128 = u128_from_limbs(m1, m2);
    let y64 = inv_sqrt_q2_62_quartic(m2);
    let r0 = karp_sqrt_q0_128(m_128, y64).saturating_sub(1u128 << 15);
    let (sq_hi, sq_lo) = square_u128_wide(r0);
    let (_, sq_lo_hi) = split_u128(sq_lo);
    let (sq_hi_lo, _) = split_u128(sq_hi);
    let diff_q192 = u128_from_limbs(m0, m1).wrapping_sub(u128_from_limbs(sq_lo_hi, sq_hi_lo));
    let (c_hi, c_lo) = mul_u128_by_u64_wide(diff_q192, y64);
    let corr_q192 = (c_hi << 65) | (c_lo >> 63);
    let (corr_lo, corr_hi) = split_u128(corr_q192);
    let (r0_lo64, r0_hi64) = split_u128(r0);
    let (r1_1, c1) = r0_lo64.overflowing_add(corr_hi);
    let (r1_2, ov2) = r0_hi64.overflowing_add(u64::from(c1));
    if ov2 {
        let top_cur =
            *(U256::MAX >> usize::try_from(256u32.wrapping_sub(k)).unwrap_or(0)).as_limbs();
        let (r, inexact) = verify_isqrt_u512_boundary(n, top_cur);
        return if CEIL && inexact {
            r.wrapping_add(U512::ONE)
        } else {
            r
        };
    }
    // `k in 129..=160` => `rsh = 192 - k in 32..=63` and `fsh = rsh - 16 in 16..=47` (single word).
    let rsh = 192u32.wrapping_sub(k);
    let rinv1 = 63u32.wrapping_sub(rsh);
    let cur = [
        (corr_lo >> rsh) | ((r1_1 << 1) << rinv1),
        (r1_1 >> rsh) | ((r1_2 << 1) << rinv1),
        r1_2 >> rsh,
        0,
    ];
    let frac16 = (corr_lo >> rsh.wrapping_sub(16)) & 0xffff;
    if (64..=0xffc0).contains(&frac16) {
        if CEIL {
            let (q0, q_c0) = cur[0].overflowing_add(1);
            let (q1, q_c1) = cur[1].overflowing_add(u64::from(q_c0));
            let (q2, q_c2) = cur[2].overflowing_add(u64::from(q_c1));
            return U512::from_limbs([q0, q1, q2, u64::from(q_c2), 0, 0, 0, 0]);
        }
        return U512::from_limbs([cur[0], cur[1], cur[2], 0, 0, 0, 0, 0]);
    }
    let (r, inexact) = verify_isqrt_u512_boundary(n, cur);
    if CEIL && inexact {
        r.wrapping_add(U512::ONE)
    } else {
        r
    }
}

#[inline]
fn finalize_isqrt_u512_cur<const CEIL: bool>(cur: [u64; 4]) -> U512 {
    if CEIL {
        let (q0, q_c0) = cur[0].overflowing_add(1);
        let (q1, q_c1) = cur[1].overflowing_add(u64::from(q_c0));
        let (q2, q_c2) = cur[2].overflowing_add(u64::from(q_c1));
        let (q3, q_c3) = cur[3].overflowing_add(u64::from(q_c2));
        U512::from_limbs([q0, q1, q2, q3, u64::from(q_c3), 0, 0, 0])
    } else {
        U512::from_limbs([cur[0], cur[1], cur[2], cur[3], 0, 0, 0, 0])
    }
}

#[inline]
fn verify_isqrt_u512_final<const CEIL: bool>(n: U512, cur: [u64; 4]) -> U512 {
    let (r, inexact) = verify_isqrt_u512_boundary(n, cur);
    if CEIL && inexact {
        r.wrapping_add(U512::ONE)
    } else {
        r
    }
}

/// Zero-division certified `isqrt_u512` (`CEIL = false`) / `isqrt_u512_ceil` (`CEIL = true`).
#[inline]
fn isqrt_u512_impl<const CEIL: bool>(n: U512) -> U512 {
    let nl = *n.as_limbs();
    if (nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
        let (r128, inexact) = isqrt_u256_certified(U256::from_limbs([nl[0], nl[1], nl[2], nl[3]]));
        let (l0, l1) = split_u128(r128);
        if CEIL && inexact {
            let (q0, c0) = l0.overflowing_add(1);
            let (q1, c1) = l1.overflowing_add(u64::from(c0));
            return U512::from_limbs([q0, q1, u64::from(c1), 0, 0, 0, 0, 0]);
        }
        return U512::from_limbs([l0, l1, 0, 0, 0, 0, 0, 0]);
    }
    if (nl[5] | nl[6] | nl[7]) == 0 {
        return isqrt_u512_5limb::<CEIL>(n, nl);
    }
    let (w0, w1, w2, w3, w4, w5, base_bits) = if nl[7] != 0 {
        (nl[2], nl[3], nl[4], nl[5], nl[6], nl[7], 512u32)
    } else if nl[6] != 0 {
        (nl[1], nl[2], nl[3], nl[4], nl[5], nl[6], 448u32)
    } else {
        (nl[0], nl[1], nl[2], nl[3], nl[4], nl[5], 384u32)
    };
    let s = w5.leading_zeros() & !1u32;
    let inv1 = 63u32.wrapping_sub(s);
    let m4 = (w5 << s) | ((w4 >> 1) >> inv1);
    let m3 = (w4 << s) | ((w3 >> 1) >> inv1);
    let m2 = (w3 << s) | ((w2 >> 1) >> inv1);
    let m1 = (w2 << s) | ((w1 >> 1) >> inv1);
    let k = base_bits.wrapping_sub(s) >> 1;

    let m_128 = u128_from_limbs(m3, m4);
    let y64 = inv_sqrt_q2_62_quartic(m4);
    // Karp–Markstein `r0` (115b) and streamlined `y128` (118b) run on independent chains after `y64`.
    let r0 = karp_sqrt_q0_128(m_128, y64).saturating_sub(1u128 << 15);
    let y128 = refine_inv_sqrt_q2_126(m_128, y64);
    let (sq0_hi, sq0_lo) = square_u128_wide(r0);
    let m_lo128 = u128_from_limbs(m1, m2);
    let (e_lo, borrow) = m_lo128.overflowing_sub(sq0_lo);
    let e_hi = m_128.wrapping_sub(sq0_hi).wrapping_sub(u128::from(borrow));
    let r1_128 = (e_hi << 110) | (e_lo >> 18);
    let (d1_hi, d1_lo) = wide_mul_u128(r1_128, y128);
    let d1_w1 = d1_hi >> 109;
    let d1_w0 = (d1_lo >> 109) | (d1_hi << 19);
    let (s1_lo, sub_b) = d1_w0.overflowing_sub(1u128 << 34);
    let (s1_hi_a, ov_hi_a) = r0.overflowing_add(d1_w1);
    let (s1_hi, sub_hi_b) = s1_hi_a.overflowing_sub(u128::from(sub_b));
    if ov_hi_a && !sub_hi_b {
        let top_cur =
            *(U256::MAX >> usize::try_from(256u32.wrapping_sub(k)).unwrap_or(0)).as_limbs();
        return verify_isqrt_u512_final::<CEIL>(n, top_cur);
    }
    let (s1_0, s1_1) = split_u128(s1_lo);
    let (s1_2, s1_3) = split_u128(s1_hi);
    // Stage B already reaches 221+ exact bits: for `k <= 204` (`321..=408` bits), skip Stage C
    // completely (`>17` fractional bits vs `2^-11` guard band -> >64x safety margin!).
    if k <= 204 {
        let (cur, frac16) =
            shift_limbs4_to_u256_and_frac16([s1_0, s1_1, s1_2, s1_3], 256u32.wrapping_sub(k));
        if (32..=0xffe0).contains(&frac16) {
            return finalize_isqrt_u512_cur::<CEIL>(cur);
        }
        return verify_isqrt_u512_final::<CEIL>(n, cur);
    }
    // Stage C (`k in 205..=256`, `409..=512` bits): `(s1^2 >> 192) mod 2^128` -> 281+ bits.
    let m0 = (w1 << s) | ((w0 >> 1) >> inv1);
    let term1 = u128::from(s1_2.wrapping_mul(s1_2)) << 64;
    let (pm_hi, pm_lo) = wide_mul_u128(s1_hi, s1_lo);
    let term2 = (pm_hi << 65) | (pm_lo >> 63);
    let term3 = u128::from(mul_hi_u64(s1_1, s1_1));
    let sq1_low128 = term1.wrapping_add(term2).wrapping_add(term3);
    let r2_q320 = u128_from_limbs(m0, m1).wrapping_sub(sq1_low128);
    let (c2_hi, c2_lo) = mul_u128_by_u64_wide(r2_q320, y64);
    let corr2 = (c2_hi << 65) | (c2_lo >> 63);
    let (c2_0, c2_1) = split_u128(corr2);
    let (l1, ca1) = s1_0.overflowing_add(c2_1);
    let (l2, ca2) = s1_1.overflowing_add(u64::from(ca1));
    let (l3, ca3) = s1_2.overflowing_add(u64::from(ca2));
    let (l4, ca4) = s1_3.overflowing_add(u64::from(ca3));
    if ca4 {
        let top_cur =
            *(U256::MAX >> usize::try_from(256u32.wrapping_sub(k)).unwrap_or(0)).as_limbs();
        return verify_isqrt_u512_final::<CEIL>(n, top_cur);
    }
    let (cur, frac16) = shift_limbs5_stage_c([c2_0, l1, l2, l3, l4], 320u32.wrapping_sub(k));
    if (32..=0xffe0).contains(&frac16) {
        return finalize_isqrt_u512_cur::<CEIL>(cur);
    }
    verify_isqrt_u512_final::<CEIL>(n, cur)
}

/// Exact integer `floor(sqrt(n))` over [`U512`].
///
/// Uses a branchless zero-division inverse square root pipeline (`Q2.62` quartic Taylor ->
/// parallel Karp–Markstein `Q0.128` + `Q2.126` Newton -> coupled `Q0.320` Newton) with certified
/// guard bands, falling back to exact `U256::widening_mul` verification only on inputs within
/// `2^-11` of an integer root.
#[must_use]
#[inline]
pub fn isqrt_u512(n: U512) -> U512 {
    isqrt_u512_impl::<false>(n)
}

/// Exact integer `ceil(sqrt(n))` over [`U512`].
#[must_use]
#[inline]
pub fn isqrt_u512_ceil(n: U512) -> U512 {
    isqrt_u512_impl::<true>(n)
}

/// Exact integer `floor(cbrt(n))` over [`U512`].
///
/// Uses a zero-division three-tier inverse cube root pipeline (`Q2.62` quartic Householder for
/// `<= 128` bits, `Q2.126` Newton for `129..=256` bits, and coupled `Q1.191` Newton for
/// `257..=512` bits) with certified fractional guard bands, falling back to exact integer cube
/// verification only on inputs within `2^-10..2^-12` of an integer cube root.
#[must_use]
pub fn icbrt_u512(n: U512) -> U512 {
    let nl = *n.as_limbs();
    if (nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
        return U512::from(icbrt_u256_cert(U256::from_limbs([
            nl[0], nl[1], nl[2], nl[3],
        ])));
    }
    let bits = if nl[7] != 0 {
        512u32.wrapping_sub(nl[7].leading_zeros())
    } else if nl[6] != 0 {
        448u32.wrapping_sub(nl[6].leading_zeros())
    } else if nl[5] != 0 {
        384u32.wrapping_sub(nl[5].leading_zeros())
    } else {
        320u32.wrapping_sub(nl[4].leading_zeros())
    };
    let k = bits.div_ceil(3);
    let three_k = k * 3;
    let [m0, m1, m2] = u512_top_bits_192(nl, three_k);
    let m_128 = u128_from_limbs(m1, m2);
    let y128 = inv_cbrt_q2_126(m_128);
    let (y2_hi, _) = wide_mul_u128(y128, y128);
    let (r0_hi, r0_lo) = wide_mul_u128(m_128, y2_hi);
    let y2_div3 = div_u128_by_3_exact(y2_hi);
    // Bias `r0` (Q1.127) downward by 2^-101 so `m_192 > r0^3` strictly everywhere, enabling a
    // single branchless unsigned coupled Newton update `r1 = r0 + (m - r0^3) * (m^(-2/3) / 3)`.
    let r0 = ((r0_hi << 3) | (r0_lo >> 125)).wrapping_sub(1u128 << 26);
    let (r0_lo64, r0_hi64) = split_u128(r0);
    let (sq_hi, sq_lo) = wide_mul_u128(r0, r0);
    let (c_hi, c_lo) = wide_mul_u128(sq_hi, r0);
    let (_, sq_lo_hi) = split_u128(sq_lo);
    let c_tail_hi = mul_hi_u64(sq_lo_hi, r0_hi64);
    let (_, c_lo_hi) = split_u128(c_lo);
    let (c0, ov0) = c_lo_hi.overflowing_add(c_tail_hi);
    let (c1, _) = split_u128(c_hi.wrapping_add(u128::from(ov0)));
    let ms0 = (m0 >> 3) | (m1 << 61);
    let ms1 = (m1 >> 3) | (m2 << 61);
    let diff = u128_from_limbs(ms0, ms1).wrapping_sub(u128_from_limbs(c0, c1));
    let (k_hi, k_lo) = wide_mul_u128(diff, y2_div3);
    let corr_q191 = (k_hi << 6) | (k_lo >> 122);
    let (corr_lo, corr_hi) = split_u128(corr_q191);
    let (r1_1, c1a) = r0_lo64.overflowing_add(corr_hi);
    let r1_2 = r0_hi64.wrapping_add(u64::from(c1a));
    let r1_0 = corr_lo;
    let rsh = 191 - k;
    let fsh = rsh - 16;
    let frac_word = {
        let s = fsh & 63;
        if fsh < 64 {
            if s == 0 {
                r1_0
            } else {
                (r1_0 >> s) | (r1_1 << (64 - s))
            }
        } else if s == 0 {
            r1_1
        } else {
            (r1_1 >> s) | (r1_2 << (64 - s))
        }
    };
    let frac16 = frac_word & 0xffff;
    let cur = {
        let s = rsh & 63;
        if rsh < 64 {
            if s == 0 {
                [r1_0, r1_1, r1_2]
            } else {
                let inv = 64 - s;
                [
                    (r1_0 >> s) | (r1_1 << inv),
                    (r1_1 >> s) | (r1_2 << inv),
                    r1_2 >> s,
                ]
            }
        } else if s == 0 {
            [r1_1, r1_2, 0]
        } else {
            let inv = 64 - s;
            [(r1_1 >> s) | (r1_2 << inv), r1_2 >> s, 0]
        }
    };
    // Worst-case Q1.191 error <= 15 ULPs (< 2^-16.1 root units); top 16 fractional bits in
    // [32, 0xffe0] (2^-11 guard band, >34x safety margin) certifies floor(cbrt(n)) == cur.
    if (32..=0xffe0).contains(&frac16) {
        return U512::from_limbs([cur[0], cur[1], cur[2], 0, 0, 0, 0, 0]);
    }
    verify_icbrt_u512_boundary(n, cur)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{I256, U256, U512};
    use hpm_kernel::{KernelMathError, Rounding};
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert_eq, proptest};
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;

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

    fn run_parallel_range(total: usize, batch: usize, work: impl Fn(usize) + Sync) {
        const MAX_WORKERS: usize = 8;
        let batch = batch.max(1);
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_WORKERS)
            .min(total.div_ceil(batch));
        if workers <= 1 {
            for idx in 0..total {
                work(idx);
            }
            return;
        }
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            let run_worker = || {
                loop {
                    let start = next.fetch_add(batch, std::sync::atomic::Ordering::Relaxed);
                    if start >= total {
                        break;
                    }
                    let end = start.saturating_add(batch).min(total);
                    for idx in start..end {
                        work(idx);
                    }
                }
            };
            for _ in 1..workers {
                let _ = std::thread::Builder::new().spawn_scoped(scope, run_worker);
            }
            run_worker();
        });
    }

    fn run_proptest_parallel<S, F>(cases: u32, strategy: S, check: F)
    where
        S: Strategy,
        S::Value: Sync + core::fmt::Debug,
        F: Fn(&S::Value) -> Result<(), String> + Sync,
    {
        let mut runner = TestRunner::new(ProptestConfig {
            cases,
            failure_persistence: None,
            ..ProptestConfig::default()
        });
        let count = usize::try_from(cases).unwrap_or(0);
        let mut trees = Vec::with_capacity(count);
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let tree = strategy
                .new_tree(&mut runner)
                .expect("proptest strategy generation");
            values.push(tree.current());
            trees.push(tree);
        }
        let first_fail = std::sync::atomic::AtomicUsize::new(usize::MAX);
        run_parallel_range(values.len(), 8, |idx| {
            if let Some(val) = values.get(idx)
                && check(val).is_err()
            {
                first_fail.fetch_min(idx, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let fail_idx = first_fail.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(tree) = trees.get_mut(fail_idx) {
            let mut best = tree.current();
            let mut err = check(&best).unwrap_err();
            let max_shrink = runner.config().max_shrink_iters();
            let mut iters = 0u32;
            if tree.simplify() {
                while iters < max_shrink {
                    iters = iters.saturating_add(1);
                    let cand = tree.current();
                    match check(&cand) {
                        Err(e) => {
                            best = cand;
                            err = e;
                            if !tree.simplify() {
                                break;
                            }
                        }
                        Ok(()) => {
                            if !tree.complicate() {
                                break;
                            }
                        }
                    }
                }
            }
            assert_eq!(
                Ok(()),
                Err::<(), String>(err),
                "proptest failed on minimal input {best:?}"
            );
        }
    }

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
        run_parallel_range(10_000 + 511, 128, |idx| {
            if idx < 10_000 {
                let v = u64::try_from(idx).unwrap();
                assert_exact_isqrt_u256(U256::from(v));
                assert_exact_isqrt_u512(U512::from(v));
                assert_exact_icbrt_u512(U512::from(v));
            } else {
                let b = (idx - 10_000) + 1;
                if b < 256 {
                    let p = U256::ONE << b;
                    assert_exact_isqrt_u256(p - U256::ONE);
                    assert_exact_isqrt_u256(p);
                    assert_exact_isqrt_u256(p + U256::ONE);
                }
                let p512 = U512::ONE << b;
                assert_exact_isqrt_u512(p512 - U512::ONE);
                assert_exact_isqrt_u512(p512);
                assert_exact_isqrt_u512(p512 + U512::ONE);
                assert_exact_icbrt_u512(p512 - U512::ONE);
                assert_exact_icbrt_u512(p512);
                assert_exact_icbrt_u512(p512 + U512::ONE);
            }
        });
        assert_exact_isqrt_u256(U256::MAX - U256::ONE);
        assert_exact_isqrt_u256(U256::MAX);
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
        let seeds: Vec<[u64; 8]> = (0usize..2_048)
            .map(|_| {
                [
                    next_u64(),
                    next_u64(),
                    next_u64(),
                    next_u64(),
                    next_u64(),
                    next_u64(),
                    next_u64(),
                    next_u64(),
                ]
            })
            .collect();
        run_parallel_range(seeds.len(), 32, |i| {
            let [l0, l1, l2, l3, l4, l5, l6, l7] = seeds.get(i).copied().unwrap();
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

            let x512 = U512::from_limbs([l0, l1, l2, l3, l4, l5, l6, l7]) >> (i % 512);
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
        });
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
    }

    #[test]
    fn proptest_ln_wad_zero_wei_parity_u128_and_u256() {
        let strat = (
            0u64..u64::MAX,
            0u64..u64::MAX,
            0u64..u64::MAX,
            0u64..u64::MAX,
            0u8..4u8,
        );
        run_proptest_parallel(256, strat, |&(l0, l1, l2, l3, mode)| {
            let x = match mode {
                0 => U256::from(l0.max(1)),
                1 => U256::from_limbs([l0, l1 & 0x03ff_ffff_ffff, 0, 0]).max(U256::ONE),
                2 => U256::from_limbs([l0, l1, 0, 0]).max(U256::ONE),
                _ => U256::from_limbs([l0, l1, l2, l3]).max(U256::ONE),
            };
            let got_e24 = res_key(ln_wad_to_e24(x).map(i128_to_i256));
            let want_e24 = res_key(ref_ln_wad_to_e24(x));
            if got_e24 != want_e24 {
                return Err(format!(
                    "ln_wad_to_e24 0-wei mismatch for x={x}: got={got_e24:?} want={want_e24:?}"
                ));
            }
            let got = res_key(ln_wad(x));
            let want = res_key(ref_ln_wad(x));
            if got != want {
                return Err(format!(
                    "ln_wad 0-wei mismatch for x={x}: got={got:?} want={want:?}"
                ));
            }
            Ok(())
        });
    }

    #[test]
    fn proptest_exp_wad_zero_wei_parity() {
        let strat = -135_000_000_000_000_000_000i128..=135_000_000_000_000_000_000i128;
        run_proptest_parallel(256, strat, |&raw| {
            let x = i128_to_i256(raw);
            for rounding in [Rounding::Down, Rounding::Up] {
                let got = res_key(exp_wad(x, rounding));
                let want = res_key(ref_exp_wad(x, rounding));
                if got != want {
                    return Err(format!(
                        "exp_wad 0-wei mismatch for x={raw}, rounding={rounding:?}: got={got:?} want={want:?}"
                    ));
                }
            }
            Ok(())
        });
    }

    #[test]
    fn proptest_pow_wad_zero_wei_parity() {
        let strat = (0u128..=(500u128 * WAD_U128), 0u128..=(50u128 * WAD_U128));
        run_proptest_parallel(256, strat, |&(base_raw, exp_raw)| {
            let base = U256::from(base_raw);
            let exp = U256::from(exp_raw);
            let got_up = res_key(pow_wad_up(base, exp));
            let want_up = res_key(ref_pow_wad_up(base, exp));
            if got_up != want_up {
                return Err(format!(
                    "pow_wad_up 0-wei mismatch for base={base}, exp={exp}: got={got_up:?} want={want_up:?}"
                ));
            }
            let got_down = res_key(pow_wad_down(base, exp));
            let want_down = res_key(ref_pow_wad_down(base, exp));
            if got_down != want_down {
                return Err(format!(
                    "pow_wad_down 0-wei mismatch for base={base}, exp={exp}: got={got_down:?} want={want_down:?}"
                ));
            }
            Ok(())
        });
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
        // Boundary grid (14 x 18 = 252) + dense DeFi grid (24 x 24 = 576) in one parallel sweep.
        let boundary_pairs = bases.len() * exps.len();
        run_parallel_range(boundary_pairs + 24 * 24, 16, |idx| {
            let (base, exp) = if idx < boundary_pairs {
                (
                    bases.get(idx / exps.len()).copied().unwrap(),
                    exps.get(idx % exps.len()).copied().unwrap(),
                )
            } else {
                let dense_idx = idx - boundary_pairs;
                let bi = u64::try_from((dense_idx / 24) + 1).unwrap();
                let ei = u64::try_from((dense_idx % 24) + 1).unwrap();
                (
                    U256::from(bi * 100_000_000_000_000_000u64 + 13_579u64),
                    U256::from(ei * 210_000_000_000_000_000u64 + 7_777u64),
                )
            };
            assert_eq!(
                res_key(pow_wad_up(base, exp)),
                res_key(ref_pow_wad_up(base, exp)),
                "pow_wad_up mismatch for base={base}, exp={exp}"
            );
            assert_eq!(
                res_key(pow_wad_down(base, exp)),
                res_key(ref_pow_wad_down(base, exp)),
                "pow_wad_down mismatch for base={base}, exp={exp}"
            );
        });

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

    #[test]
    fn mul_wad_div_wad_mul_ray_mul_div_u128_tiers_zero_wei_parity() {
        use super::{
            div_wad_down, div_wad_up, mul_div_u256_fallback, mul_div_up, mul_ray_down, mul_ray_up,
            ray_u256,
        };
        let ray = ray_u256();
        let vals = [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            U256::from(999_999_999_999_999_999u64),
            WAD,
            U256::from(1_000_000_000_000_000_001u64),
            U256::from(u64::MAX - 1),
            U256::from(u64::MAX),
            U256::from(u128::from(u64::MAX) + 1),
            U256::from(100_000_000_000_000_000_000_000_000u128),
            ray - U256::ONE,
            ray,
            ray + U256::ONE,
            U256::from(1u128 << 100),
            U256::from(1u128 << 120),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            U256::ONE << 192usize,
            U256::MAX / WAD,
            U256::MAX,
        ];
        let chk = |got, want, label: &str| {
            assert_eq!(res_key(got), res_key(want), "{label}");
        };
        for &a in &vals {
            for &b in &vals {
                let fb = |x, y, d, r| mul_div_u256_fallback(x, y, d, r).map_err(super::math_err);
                chk(
                    mul_wad_down(a, b),
                    fb(a, b, WAD, Rounding::Down),
                    "mul_wad_down",
                );
                chk(mul_wad_up(a, b), fb(a, b, WAD, Rounding::Up), "mul_wad_up");
                chk(
                    div_wad_down(a, b),
                    fb(a, WAD, b, Rounding::Down),
                    "div_wad_down",
                );
                chk(div_wad_up(a, b), fb(a, WAD, b, Rounding::Up), "div_wad_up");
                chk(
                    mul_ray_down(a, b),
                    fb(a, b, ray, Rounding::Down),
                    "mul_ray_down",
                );
                chk(mul_ray_up(a, b), fb(a, b, ray, Rounding::Up), "mul_ray_up");
            }
        }
        // Specific 2^128 Rounding::Up crossing & u2 == d1 branch in div_3by2_single_div.
        let d_hi = (1u128 << 127) | 0x075b_cd15_u128;
        let a_near = d_hi - 1;
        for d in [
            U256::from(d_hi),
            U256::from(u128::MAX),
            U256::from(1u128 << 64),
        ] {
            for (a, b) in [
                (U256::from(u128::MAX), U256::from(a_near)),
                (U256::from(a_near), U256::from(u128::MAX)),
                (d - U256::ONE, U256::from(u128::MAX)),
            ] {
                let fb = |r| mul_div_u256_fallback(a, b, d, r).map_err(super::math_err);
                chk(
                    mul_div_down(a, b, d),
                    fb(Rounding::Down),
                    "mul_div_down edge",
                );
                chk(mul_div_up(a, b, d), fb(Rounding::Up), "mul_div_up edge");
            }
        }
    }

    #[test]
    fn lut_buckets_root_boundaries_and_mul_div_u192_zero_wei_parity() {
        use super::{
            EXP_LUT_HALF_STEP, EXP_LUT_OFFSET, EXP_LUT_STEP_SHIFT, LN_LUT_HALF_STEP,
            LN_LUT_STEP_SHIFT, MAX_BASE_HALF_WAD_U128, MAX_BASE_QUARTER_WAD_U128,
        };
        // Exhaustive check of ALL 150 LN_LUT and 149 EXP_LUT_Q127 bucket endpoints!
        let exp_offs = [-EXP_LUT_HALF_STEP, 0, EXP_LUT_HALF_STEP];
        run_parallel_range(150 + 149 * 3, 4, |idx| {
            if idx < 150 {
                let i = u128::try_from(idx).unwrap();
                let m_lo = INV_SQRT2_E24_U128 + (i << LN_LUT_STEP_SHIFT);
                let m_mid = (m_lo + LN_LUT_HALF_STEP).min(SQRT2_E24_U128);
                let m_hi = (m_lo + (1u128 << LN_LUT_STEP_SHIFT) - 1).min(SQRT2_E24_U128);
                for m in [m_lo, m_mid, m_hi] {
                    let x = U256::from(m / u128::from(E24_TO_WAD_DIV));
                    assert_eq!(res_key(ln_wad(x)), res_key(ref_ln_wad(x)), "ln bucket {i}");
                }
            } else {
                let exp_idx = idx - 150;
                let i = i128::try_from(exp_idx / 3).unwrap();
                let r = ((i - EXP_LUT_OFFSET) << EXP_LUT_STEP_SHIFT)
                    + exp_offs.get(exp_idx % 3).copied().unwrap();
                if r.abs() <= HALF_LN2_E24_I128 {
                    for k_mul in [-10i128, -1, 0, 5, 6, 10, 14, 20] {
                        let x_wad = i128_to_i256(
                            (r + k_mul * LN2_E24_U128.cast_signed()) / i128::from(E24_TO_WAD_DIV),
                        );
                        for rounding in [Rounding::Down, Rounding::Up] {
                            assert_eq!(
                                res_key(exp_wad(x_wad, rounding)),
                                res_key(ref_exp_wad(x_wad, rounding)),
                                "exp_wad LUT bucket {i} k={k_mul} mismatch"
                            );
                        }
                    }
                }
            }
        });
        // HALF_WAD & QUARTER_WAD exact threshold transitions (`MAX_BASE_* +/- 1`, exact 4th powers, `r == u64::MAX`).
        let root_edge_bases = [
            U256::ONE,
            U256::from(16u64),
            U256::from(10_000u64),
            U256::from(MAX_BASE_HALF_WAD_U128 - 1),
            U256::from(MAX_BASE_HALF_WAD_U128),
            U256::from(MAX_BASE_HALF_WAD_U128 + 1),
            U256::from(MAX_BASE_QUARTER_WAD_U128 - 1),
            U256::from(MAX_BASE_QUARTER_WAD_U128),
            U256::from(MAX_BASE_QUARTER_WAD_U128 + 1),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            U256::MAX,
        ];
        for base in root_edge_bases {
            for exp in [HALF_WAD, QUARTER_WAD] {
                assert_eq!(
                    res_key(pow_wad_up(base, exp)),
                    res_key(ref_pow_wad_up(base, exp)),
                    "pow_wad_up root boundary mismatch base={base}, exp={exp}"
                );
                assert_eq!(
                    res_key(pow_wad_down(base, exp)),
                    res_key(ref_pow_wad_down(base, exp)),
                    "pow_wad_down root boundary mismatch base={base}, exp={exp}"
                );
            }
        }
        // 192-bit 3-limb mul_div_u512 path including exact multiples, max 192-bit inputs, and Rounding::Up.
        let max192 = (U512::ONE << 192usize) - U512::ONE;
        let min_three_limb = U512::ONE << 128usize;
        let large_three_limb = (U512::ONE << 170usize) + U512::from(0xdead_beef_cafe_babe_u64);
        for a in [max192, min_three_limb, large_three_limb, U512::from(1u64)] {
            for b in [
                max192,
                min_three_limb,
                large_three_limb,
                U512::from(u128::MAX),
            ] {
                for d in [
                    min_three_limb,
                    min_three_limb + U512::ONE,
                    large_three_limb,
                    max192,
                ] {
                    let prod = a * b;
                    let (rq, rr) = prod.div_rem(d);
                    let up = if rr.is_zero() { rq } else { rq + U512::ONE };
                    assert_eq!(
                        mul_div_u512(a, b, d, Rounding::Down).unwrap(),
                        rq,
                        "mul_div_u512 192b Down mismatch"
                    );
                    assert_eq!(
                        mul_div_u512(a, b, d, Rounding::Up).unwrap(),
                        up,
                        "mul_div_u512 192b Up mismatch"
                    );
                }
            }
        }
    }

    #[test]
    fn codex_p1_5080301727_exp_wad_lut_miss_and_wide_cold_fallback_parity() {
        use super::{
            HALF_LN2_E24_U128, exp_e24_to_wad_i128_certified, mul_div_e24_div_n_cold,
            mul_div_e24_u64_div_n_cold, split_u128,
        };

        // 1. Exact Codex P1 reproducer (finding 5080301727): misses the exp LUT guard (rem == 16
        //    on exact series / rem == 19 on LUT fast path) AND triggers mul_q128_certified fallback
        //    at n = 2 with term * x = (7.6497e22)^2 > 2^152.
        let p1_x_i128 = 76_497_000_000_000_000_i128;
        let p1_x = i128_to_i256(p1_x_i128);
        assert!(
            exp_e24_to_wad_i128_certified(
                p1_x_i128 * i128::from(E24_TO_WAD_DIV),
                0,
                Rounding::Down,
            )
            .is_none(),
            "P1 input must exercise the cold exact-series fallback"
        );
        assert_eq!(
            exp_wad(p1_x, Rounding::Down).unwrap(),
            U256::from(1_079_498_951_835_452_241u128),
            "exp_wad(76_497_000_000_000_000, Down) must match exact reference series"
        );
        assert_eq!(
            exp_wad(p1_x, Rounding::Up).unwrap(),
            U256::from(1_079_498_951_835_452_242u128),
            "exp_wad(76_497_000_000_000_000, Up) must match exact reference series"
        );
        for x_i128 in [p1_x_i128, -p1_x_i128] {
            let x = i128_to_i256(x_i128);
            for rounding in [Rounding::Down, Rounding::Up] {
                assert_eq!(
                    res_key(exp_wad(x, rounding)),
                    res_key(ref_exp_wad(x, rounding)),
                    "exp_wad P1 parity mismatch for x={x_i128}, rounding={rounding:?}"
                );
            }
        }

        // 2. Direct unit verification of cold helpers above 2^152 product bound.
        let e24 = U256::from(SCALE_E24_U128);
        let wide_operands = [
            76_497_000_000_000_000_000_000_u128,
            1u128 << 76,
            (1u128 << 76) + 123_456_789,
            100_000_000_000_000_000_000_000_u128,
            250_000_000_000_000_000_000_000_u128,
            HALF_LN2_E24_U128,
            SCALE_E24_U128 - 1,
        ];
        for &term in &wide_operands {
            for &x in &wide_operands {
                for div_n in [1u64, 2, 3, 4, 5, 6, 7, 11, 17] {
                    let got = U256::from(mul_div_e24_div_n_cold(term, x, div_n));
                    let want = (U256::from(term) * U256::from(x)) / (e24 * U256::from(div_n));
                    assert_eq!(
                        got, want,
                        "mul_div_e24_div_n_cold mismatch for term={term}, x={x}, div_n={div_n}"
                    );
                }
            }
        }
        for &t in &[1u64, 1_000_000_000_000, 2_414_000_000_000_000_000, u64::MAX] {
            for &x in &wide_operands {
                let (x_lo, x_hi) = split_u128(x);
                for div_n in [1u64, 7, 8, 9, 13, 17] {
                    let got = U256::from(mul_div_e24_u64_div_n_cold(t, x_lo, x_hi, div_n));
                    let want = (U256::from(t) * U256::from(x)) / (e24 * U256::from(div_n));
                    assert_eq!(
                        got, want,
                        "mul_div_e24_u64_div_n_cold mismatch for t={t}, x={x}, div_n={div_n}"
                    );
                }
            }
        }

        // 3. Sweep clean decimal multiples across [0.075 WAD .. 0.3465 WAD] where r^2 >= 2^152 AND
        //    r^2 / (2 * 10^24) is exact so mul_q128_certified misses whenever the LUT guard misses.
        let exp_lut_misses = std::sync::atomic::AtomicU32::new(0);
        run_parallel_range(346_500 - 75_000 + 1, 2_048, |offset| {
            let step_val = 75_000_i128 + i128::try_from(offset).unwrap();
            let x_wad_i128 = step_val * 1_000_000_000_000_i128;
            let x_e24 = x_wad_i128 * i128::from(E24_TO_WAD_DIV);
            if exp_e24_to_wad_i128_certified(x_e24, 0, Rounding::Down).is_none() {
                exp_lut_misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                for signed_x in [x_wad_i128, -x_wad_i128] {
                    let x = i128_to_i256(signed_x);
                    for rounding in [Rounding::Down, Rounding::Up] {
                        assert_eq!(
                            res_key(exp_wad(x, rounding)),
                            res_key(ref_exp_wad(x, rounding)),
                            "exp_wad LUT-miss parity mismatch at x={signed_x}, rounding={rounding:?}"
                        );
                    }
                }
            }
        });
        let exp_lut_misses = exp_lut_misses.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            exp_lut_misses >= 10,
            "expected >= 10 exp_wad LUT-guard misses across clean decimals, observed {exp_lut_misses}"
        );
    }

    #[test]
    fn lut_interval_error_bounds_exhaustive_zero_wei_proof() {
        use super::{
            EXP_LUT_ERR_GUARD, EXP_LUT_HALF_STEP, EXP_LUT_OFFSET, EXP_LUT_STEP_SHIFT, LN_LUT,
            LN_LUT_STEP_SHIFT, fast_exp_r_e24, fast_ln_m_e24,
        };

        let e24 = U256::from(SCALE_E24_U128);

        // Verify EXP_LUT_Q127 (149 buckets) + LN_LUT (150 buckets) Estrin Taylor error bounds
        // (33 points per bucket) against exact U256 series in one parallel sweep.
        run_parallel_range(149 + LN_LUT.len(), 4, |work_idx| {
            if work_idx < 149 {
                let i = i128::try_from(work_idx).unwrap();
                let ri = (i - EXP_LUT_OFFSET) << EXP_LUT_STEP_SHIFT;
                for step in 0i128..=32i128 {
                    let offset = -EXP_LUT_HALF_STEP + ((EXP_LUT_HALF_STEP * 2) * step) / 32;
                    let r = ri + offset;
                    if r.abs() > HALF_LN2_E24_I128 {
                        continue;
                    }
                    let r_abs = U256::from(r.unsigned_abs());
                    let mut ref_sum = e24;
                    let mut term = e24;
                    for n in 1u64..=24u64 {
                        term = (term * r_abs) / (e24 * U256::from(n));
                        if term.is_zero() {
                            break;
                        }
                        if r < 0 && (n & 1) == 1 {
                            ref_sum -= term;
                        } else {
                            ref_sum += term;
                        }
                    }
                    let ref_u128 = u128::try_from(ref_sum).unwrap();
                    let fast_u128 = fast_exp_r_e24(r);
                    let err = fast_u128.abs_diff(ref_u128);
                    assert!(
                        err <= EXP_LUT_ERR_GUARD,
                        "fast_exp_r_e24 exceeded EXP_LUT_ERR_GUARD ({EXP_LUT_ERR_GUARD}) at bucket={i}, step={step}: err={err}"
                    );
                }
            } else {
                let idx = work_idx - 149;
                let (_, _, bnd) = LN_LUT.get(idx).copied().unwrap();
                let m_lo = INV_SQRT2_E24_U128 + (u128::try_from(idx).unwrap() << LN_LUT_STEP_SHIFT);
                let m_hi = (m_lo + (1u128 << LN_LUT_STEP_SHIFT) - 1).min(SQRT2_E24_U128);
                for step in 0u128..=32u128 {
                    let m = m_lo + ((m_hi - m_lo) * step) / 32;
                    let m_u = U256::from(m);
                    let z_neg = m < SCALE_E24_U128;
                    let num = m_u.abs_diff(e24);
                    let den = m_u + e24;
                    let z = (num * e24) / den;
                    let z2 = (z * z) / e24;
                    let mut term = z;
                    let mut sum = U256::ZERO;
                    for j in 0u64..12u64 {
                        sum += term / U256::from(2 * j + 1);
                        term = (term * z2) / e24;
                        if term.is_zero() {
                            break;
                        }
                    }
                    let ref_mag = i128::try_from(sum * U256::from(2u64)).unwrap();
                    let ref_ln = if z_neg { -ref_mag } else { ref_mag };
                    let (fast_ln, fast_bnd) = fast_ln_m_e24(m);
                    assert_eq!(fast_bnd, bnd);
                    let err = fast_ln.abs_diff(ref_ln);
                    assert!(
                        err <= u128::from(bnd),
                        "fast_ln_m_e24 exceeded LN_LUT[{idx}].2 ({bnd}) at step={step}: err={err}"
                    );
                }
            }
        });
    }

    #[test]
    fn lut_guard_miss_sweeps_for_ln_and_pow_zero_wei_parity() {
        use super::{exp_e24_to_wad_i128_certified, fast_ln_m_e24, reduce_ln_mantissa_e24_inner};

        const LN_SWEEP_START: u64 = 710_000_000_000_000_000;
        const LN_SWEEP_END: u64 = 1_410_000_000_000_000_000;
        const LN_SWEEP_STEP: u64 = 37_000_000_000_003;
        const LN_CHUNK: usize = 512;
        let ln_sweep_count =
            usize::try_from((LN_SWEEP_END - LN_SWEEP_START) / LN_SWEEP_STEP + 1).unwrap();
        let ln_chunks = ln_sweep_count.div_ceil(LN_CHUNK);
        let target_bases = [
            U256::from(1_079_498_951_835_452_241u128), // exp(0.076497)
            U256::from(1_079_498_951_835_452_242u128),
            U256::from(707_106_781_186_547_525u128), // bucket 0 (worst-case bnd_m = 6117)
            U256::from(1_414_213_562_373_095_048u128), // bucket 149 (worst-case bnd_m = 6117)
            U256::from(1_250_000_000_000_000_000u128),
            U256::from(750_000_000_000_000_000u128),
        ];
        let ln_lut_misses = std::sync::atomic::AtomicU32::new(0);
        let pow_lut_misses = std::sync::atomic::AtomicU32::new(0);
        run_parallel_range(ln_chunks + target_bases.len(), 1, |work_idx| {
            if work_idx < ln_chunks {
                let start = work_idx * LN_CHUNK;
                let end = (start + LN_CHUNK).min(ln_sweep_count);
                for idx in start..end {
                    let x_raw = LN_SWEEP_START + u64::try_from(idx).unwrap() * LN_SWEEP_STEP;
                    let x = U256::from(x_raw);
                    let (m, _) = reduce_ln_mantissa_e24_inner(x).unwrap();
                    let (ln_fast, bnd) = fast_ln_m_e24(m);
                    let rem = ln_fast.unsigned_abs() % u128::from(E24_TO_WAD_DIV);
                    let b = u128::from(bnd);
                    if rem <= b || rem >= u128::from(E24_TO_WAD_DIV) - b {
                        ln_lut_misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        assert_eq!(
                            res_key(ln_wad(x)),
                            res_key(ref_ln_wad(x)),
                            "ln_wad LUT-miss parity mismatch at x={x_raw}"
                        );
                    }
                }
            } else {
                let base = target_bases.get(work_idx - ln_chunks).copied().unwrap();
                let ln_ref = ref_ln_wad_to_e24(base).unwrap();
                let (m, _) = reduce_ln_mantissa_e24_inner(base).unwrap();
                let (_, bnd_m) = fast_ln_m_e24(m);
                let exp_p1 =
                    (U256::from(76_497_000_000_000_000u128) * U256::from(E24_TO_WAD_DIV) * WAD)
                        / ln_ref.unsigned_abs();
                let check_miss = |exp: U256| -> bool {
                    let prod_up = mul_i256_by_u256_div_wad(ln_ref, exp, Rounding::Up).unwrap();
                    let exp_u128 = u128::try_from(exp).unwrap();
                    let e_prod = u128::from(bnd_m) * ((exp_u128 >> 60) + (exp_u128 >> 62) + 2) + 2;
                    i128::try_from(prod_up).is_ok_and(|p| {
                        exp_e24_to_wad_i128_certified(p, e_prod, Rounding::Up).is_none()
                    })
                };
                for delta in 0u64..8u64 {
                    let exp = exp_p1 + U256::from(delta);
                    if check_miss(exp) {
                        pow_lut_misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    assert_eq!(
                        res_key(pow_wad_up(base, exp)),
                        res_key(ref_pow_wad_up(base, exp))
                    );
                    assert_eq!(
                        res_key(pow_wad_down(base, exp)),
                        res_key(ref_pow_wad_down(base, exp))
                    );
                }
                for k in 1u64..=120u64 {
                    let exp =
                        U256::from(k) * U256::from(167_000_000_000_000_000u64) + U256::from(997u64);
                    if check_miss(exp) {
                        pow_lut_misses.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        assert_eq!(
                            res_key(pow_wad_up(base, exp)),
                            res_key(ref_pow_wad_up(base, exp))
                        );
                        assert_eq!(
                            res_key(pow_wad_down(base, exp)),
                            res_key(ref_pow_wad_down(base, exp))
                        );
                    }
                }
            }
        });
        assert!(
            ln_lut_misses.load(std::sync::atomic::Ordering::Relaxed) >= 5,
            "expected >= 5 ln_wad LUT-guard misses"
        );
        assert!(
            pow_lut_misses.load(std::sync::atomic::Ordering::Relaxed) >= 10,
            "expected >= 10 pow_wad LUT-guard misses"
        );
    }

    #[test]
    fn icbrt_u512_lut_intervals_invariants() {
        use super::{
            CBRT_INV_LUT449, div_u128_by_3_exact, inv_cbrt_q2_126, mul_hi_u64, split_u128,
            u128_from_limbs, wide_mul_u128,
        };

        // 1. Verify every single one of the 449 LUT entries is the exact ceiling bound.
        let rhs_lut = U512::from(512u64) << 90usize;
        for (offset, &entry) in CBRT_INV_LUT449.iter().enumerate() {
            let i = u64::try_from(offset + 64).unwrap();
            let v = U512::from(entry);
            let v_prev = U512::from(entry - 1);
            assert!(
                v * v * v * U512::from(i) >= rhs_lut,
                "LUT[{offset}] below ceil bound"
            );
            assert!(
                v_prev * v_prev * v_prev * U512::from(i) < rhs_lut,
                "LUT[{offset}] not tight ceil bound"
            );
        }

        // 2. Verify all 448 LUT intervals preserve strict `m * y0^3 > 1` (zero clamp) and
        //    non-negative Tier-3 residual `ms >= c` (zero underflow).
        let sub_points: [u64; 5] = [0, 1, 0x8000, 0xfffe, 0xffff];
        for (idx, pair) in CBRT_INV_LUT449.windows(2).enumerate() {
            let [lo_entry, hi_entry] = match pair {
                [a, b] => [*a, *b],
                _ => continue,
            };
            let i = u64::try_from(idx + 64).unwrap();
            let y_lo = u64::from(lo_entry);
            let y_hi = u64::from(hi_entry);
            for &sub in &sub_points {
                for &low_mask in &[0u64, 0x7f_ffff_ffffu64] {
                    let m_64 = (i << 55) | (sub << 39) | low_mask;
                    let y0 = ((y_lo << 16).wrapping_sub(y_lo.wrapping_sub(y_hi).wrapping_mul(sub))
                        << 16)
                        .wrapping_add(1u64 << 34);
                    let my3 = mul_hi_u64(mul_hi_u64(m_64, y0), mul_hi_u64(y0, y0));
                    assert!(
                        my3 > (1u64 << 58),
                        "m * y0^3 fell below 1 at idx={idx}, sub={sub:#x}"
                    );

                    let m_128 = u128_from_limbs(u64::MAX, m_64);
                    let y128 = inv_cbrt_q2_126(m_128);
                    let (y_sq_hi, _) = wide_mul_u128(y128, y128);
                    let (r0_hi, r0_lo) = wide_mul_u128(m_128, y_sq_hi);
                    let r0 = ((r0_hi << 3) | (r0_lo >> 125)).wrapping_sub(1u128 << 26);
                    let (_, r0_hi64) = split_u128(r0);
                    let (sq_hi, sq_lo) = wide_mul_u128(r0, r0);
                    let (c_hi, c_lo) = wide_mul_u128(sq_hi, r0);
                    let c_tail_hi = mul_hi_u64(split_u128(sq_lo).1, r0_hi64);
                    let (c0, ov0) = split_u128(c_lo).1.overflowing_add(c_tail_hi);
                    let (c1, _) = split_u128(c_hi.wrapping_add(u128::from(ov0)));
                    let ms1 = (u64::MAX >> 3) | (m_64 << 61);
                    assert!(
                        u128_from_limbs(u64::MAX, ms1) >= u128_from_limbs(c0, c1),
                        "Tier-3 residual underflow at idx={idx}, sub={sub:#x}"
                    );
                    let _ = div_u128_by_3_exact(y_sq_hi);
                }
            }
        }
    }

    #[test]
    fn icbrt_u512_certified_boundary_verifiers() {
        use super::{
            verify_icbrt_u128_boundary, verify_icbrt_u256_boundary, verify_icbrt_u512_boundary,
        };

        let tier1_roots: [u128; 5] = [4, 255, 65_536, 1_000_000_000, 6_981_463_658_331];
        for r in tier1_roots {
            let cube = r * r * r;
            assert_exact_icbrt_u512(U512::from(cube - 1));
            assert_exact_icbrt_u512(U512::from(cube));
            assert_exact_icbrt_u512(U512::from(cube + 1));
            assert_eq!(verify_icbrt_u128_boundary(cube - 1, r), r - 1);
            assert_eq!(verify_icbrt_u128_boundary(cube, r - 1), r);
        }

        let tier2_roots: [u128; 4] = [
            1u128 << 43,
            (1u128 << 64) + 12345,
            (1u128 << 84) + 999_999,
            (1u128 << 85) + 0x1234_5678_9abc_def0,
        ];
        for r in tier2_roots {
            let r256 = U256::from(r);
            let cube = r256 * r256 * r256;
            assert_exact_icbrt_u512(u256_to_u512(cube - U256::ONE));
            assert_exact_icbrt_u512(u256_to_u512(cube));
            assert_exact_icbrt_u512(u256_to_u512(cube + U256::ONE));
            assert_eq!(verify_icbrt_u256_boundary(cube - U256::ONE, r), r - 1);
            assert_eq!(verify_icbrt_u256_boundary(cube, r - 1), r);
        }

        let tier3_roots: [U512; 4] = [
            U512::ONE << 86usize,
            (U512::ONE << 128usize) + U512::from(777u64),
            (U512::ONE << 160usize) + (U512::from(0xdead_beef_u64) << 64usize),
            (U512::ONE << 170usize) + (U512::ONE << 169usize),
        ];
        for r in tier3_roots {
            let cube = r * r * r;
            assert_exact_icbrt_u512(cube - U512::ONE);
            assert_exact_icbrt_u512(cube);
            assert_exact_icbrt_u512(cube + U512::ONE);
            let rl = *r.as_limbs();
            assert_eq!(
                verify_icbrt_u512_boundary(cube - U512::ONE, [rl[0], rl[1], rl[2]]),
                r - U512::ONE
            );
            let rm1 = *(r - U512::ONE).as_limbs();
            assert_eq!(
                verify_icbrt_u512_boundary(cube, [rm1[0], rm1[1], rm1[2]]),
                r
            );
        }
    }

    #[test]
    fn isqrt_u512_lut_intervals_and_stage_invariants() {
        use super::{
            SQRT_INV_LUT385, inv_sqrt_q2_62_quartic, karp_sqrt_q0_128, refine_inv_sqrt_q2_126,
            square_u128_wide, u128_from_limbs,
        };

        // Exhaustively verify `SQRT_INV_LUT385` ceiling invariant and monotonicity across all
        // 385 grid points, plus `inv_sqrt_q2_62_quartic`, `karp_sqrt_q0_128`, and
        // `refine_inv_sqrt_q2_126` worst-case accuracy across every interval.
        const RHS: u128 = 1u128 << 69;
        for (i, &val) in SQRT_INV_LUT385.iter().enumerate() {
            let idx = u128::try_from(i + 128).unwrap();
            let v = u128::from(val);
            assert!(v * v * idx >= RHS, "SQRT_INV_LUT385[{i}] too small");
            if let Some(prev) = i
                .checked_sub(1)
                .and_then(|p| SQRT_INV_LUT385.get(p).copied())
            {
                assert!(val <= prev, "SQRT_INV_LUT385 not monotonic at {i}");
                let vm1 = v - 1;
                assert!(vm1 * vm1 * idx < RHS, "SQRT_INV_LUT385[{i}] not tight");
            }
        }

        let one_q256 = U512::ONE << 256usize;
        let max_y128_err = U512::ONE << 140usize; // < 2^-116 relative error in Q4.252 -> >116 bits
        for idx in 0u64..384u64 {
            for sub in [0u64, 0x7fffu64, 0xffffu64] {
                let m_64 = ((idx + 128) << 55) | (sub << 39) | (sub & 0x7f);
                let m_128 = u128_from_limbs(if sub == 0xffff { u64::MAX } else { sub }, m_64);
                let y64 = inv_sqrt_q2_62_quartic(m_64);
                let r0 = karp_sqrt_q0_128(m_128, y64);
                let r0_biased = r0.saturating_sub(1u128 << 15);
                let (sq_hi, sq_lo) = square_u128_wide(r0_biased);
                // `r0_biased^2 < m_128 * 2^128` strictly across every LUT interval.
                assert!(
                    sq_hi < m_128 || (sq_hi == m_128 && sq_lo == 0),
                    "biased karp_sqrt overshot at idx={idx} sub={sub:#x}"
                );
                // `m - r0_biased^2 = 2 * sqrt(m) * (sqrt(m) - r0_biased) <= 2 * 2^-112 = 2^-111`,
                // proving `>= 112` exact bits in `r0_biased` across every LUT interval.
                assert!(
                    m_128 - sq_hi <= (1u128 << 17),
                    "karp_sqrt accuracy below 112 bits at idx={idx} sub={sub:#x}"
                );
                // Unbiased `karp_sqrt_q0_128` stays within `2^-114` of `sqrt(m)` (`<= 2^-113` on
                // `m - r0^2`), giving `>= 18` fractional bits on 3-limb `isqrt_u256` (`k <= 96`).
                let (unb_hi, _) = square_u128_wide(r0);
                assert!(
                    m_128.abs_diff(unb_hi) <= (1u128 << 15),
                    "unbiased karp_sqrt accuracy below 114 bits at idx={idx} sub={sub:#x}"
                );
                // `y128^2 * m_128` within `2^-116` of `2^(126*2 + 128) = 2^380` (check in Q256).
                let y128 = refine_inv_sqrt_q2_126(m_128, y64);
                let y2: U512 = U256::from(y128).widening_mul(U256::from(y128)); // Q4.252
                let prod = (y2 >> 124usize) * U512::from(m_128); // Q4.256
                let err = prod.abs_diff(one_q256);
                assert!(
                    err <= max_y128_err,
                    "refine_inv_sqrt_q2_126 accuracy regression at idx={idx} sub={sub:#x}"
                );
            }
        }
    }

    #[test]
    fn isqrt_u256_and_u512_tier_and_carry_boundaries() {
        use super::{isqrt_u256, isqrt_u512, isqrt_u512_ceil};

        // Carry-out (`(1 << 2k) - 1`), exact square (`r^2`), `r^2 - 1`, `r^2 + 1` across every
        // limb tier boundary: 64, 96, 128, 160, 192, 204, 205, 255, 256.
        let check_u512 = |n: U512| {
            let f = isqrt_u512(n);
            let c = isqrt_u512_ceil(n);
            let fl = *f.as_limbs();
            assert_eq!(fl[4] | fl[5] | fl[6] | fl[7], 0);
            let f256 = U256::from_limbs([fl[0], fl[1], fl[2], fl[3]]);
            let sq: U512 = f256.widening_mul(f256);
            assert!(sq <= n, "isqrt_u512({n:#x})^2 > n");
            let rem = n - sq;
            assert!(
                rem <= (f << 1usize),
                "isqrt_u512({n:#x}) too small: rem={rem:#x}"
            );
            let exp_c = if rem.is_zero() { f } else { f + U512::ONE };
            assert_eq!(c, exp_c, "isqrt_u512_ceil mismatch for {n:#x}");
        };

        for bits in [
            64usize, 65, 127, 128, 129, 172, 191, 192, 193, 255, 256, 257, 319, 320, 321, 383, 384,
            385, 407, 408, 409, 448, 511, 512,
        ] {
            let hi = if bits == 512 {
                U512::MAX
            } else {
                (U512::ONE << bits) - U512::ONE
            };
            check_u512(hi);
            check_u512(hi - U512::ONE);
            if bits < 512 {
                let p = U512::ONE << bits;
                check_u512(p);
                check_u512(p + U512::ONE);
            }
            if bits <= 256 {
                let hi256 = if bits == 256 {
                    U256::MAX
                } else {
                    (U256::ONE << bits) - U256::ONE
                };
                let r = isqrt_u256(hi256);
                let sq = r * r;
                assert!(sq <= hi256 && (hi256 - sq) <= (r << 1usize));
            }
        }
        // Specific exact squares across 3-limb, 4-limb, 5-limb, 6-limb, 7-limb, 8-limb regimes.
        for k in [65usize, 96, 97, 128, 129, 160, 161, 192, 204, 205, 255] {
            let r = (U256::ONE << (k - 1)) | U256::from(0xdead_beef_cafe_babe_u64);
            let sq: U512 = r.widening_mul(r);
            check_u512(sq - U512::ONE);
            check_u512(sq);
            check_u512(sq + U512::ONE);
        }
    }

    #[test]
    fn mul_shr_u512_wide_and_mul_div_u64_high_quotient_parity() {
        use super::{mul_div_u512, mul_shr_u512};
        use alloy_primitives::Uint;

        let samples: [U512; 6] = [
            U512::from_limbs([1, 2, 3, 4, 5, 0, 0, 0]),
            U512::from_limbs([u64::MAX, 0, u64::MAX, 1, 0x1234_5678, 0x9abc_def0, 0, 0]),
            U512::from_limbs(
                [u64::MAX; 6]
                    .into_iter()
                    .chain([0, 0])
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
            ),
            U512::from_limbs([1, 0, 0, 0, 0, 0, 1, 0]),
            U512::from_limbs([u64::MAX, 0x5555_5555_5555_5555, 0, 1, 2, 3, 4, 5]),
            U512::MAX,
        ];
        for &a in &samples {
            for &b in &samples {
                let prod1024: Uint<1024, 16> = a.widening_mul(b);
                for shift in [
                    0u32, 1, 63, 64, 127, 256, 320, 511, 512, 768, 1023, 1024, 1200,
                ] {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        let got = mul_shr_u512(a, b, shift, rounding);
                        let expected: Result<U512, _> = if shift >= 1024 {
                            Ok(if matches!(rounding, Rounding::Up) && !prod1024.is_zero() {
                                U512::ONE
                            } else {
                                U512::ZERO
                            })
                        } else {
                            let sh = usize::try_from(shift).unwrap();
                            let shifted = prod1024 >> sh;
                            let sl = *shifted.as_limbs();
                            if (sl[8] | sl[9] | sl[10] | sl[11] | sl[12] | sl[13] | sl[14] | sl[15])
                                != 0
                            {
                                Err(KernelMathError::Overflow)
                            } else {
                                let q = U512::from_limbs([
                                    sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
                                ]);
                                if matches!(rounding, Rounding::Up)
                                    && prod1024.trailing_zeros() < sh
                                {
                                    q.checked_add(U512::ONE).ok_or(KernelMathError::Overflow)
                                } else {
                                    Ok(q)
                                }
                            }
                        };
                        assert_eq!(
                            got.map_err(|_| ()),
                            expected.map_err(|_| ()),
                            "mul_shr_u512 mismatch shift={shift} rounding={rounding:?}"
                        );
                    }
                }
            }
        }

        // `mul_div_u512` u64-denominator fast path with >256-bit quotients.
        let a = U512::from(U256::MAX - U256::from(17u64));
        let b = U512::from(U256::MAX - U256::from(29u64));
        for d in [1u64, 2, 3, 1_000_000_000_000_000_000, u64::MAX] {
            let prod = a * b;
            let d512 = U512::from(d);
            let (q, r) = prod.div_rem(d512);
            assert_eq!(mul_div_u512(a, b, d512, Rounding::Down).unwrap(), q);
            assert_eq!(
                mul_div_u512(a, b, d512, Rounding::Up).unwrap(),
                if r.is_zero() { q } else { q + U512::ONE }
            );
        }
    }
}

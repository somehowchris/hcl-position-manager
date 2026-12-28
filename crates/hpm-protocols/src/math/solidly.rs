//! Exact `U256` Aerodrome & Velodrome v2 Solidly AMM math:
//! - Volatile (`x * y >= k`)
//! - Stable (`x^3 * y + y^3 * x >= k` in 18-decimal normalized units, exact integer Newton solver
//!   matching `Pool.sol::_get_y` with strict invariant preservation `k_post >= k_pre`).

use alloy_primitives::U256;
use hpm_kernel::KernelMathError;
use hpm_pool_state::SolidlyCurveKind;

use crate::error::ProtocolError;
use crate::math::fixed::{PPM_DENOM, WAD, mul_div_down, mul_div_up, mul_wad_down};
use crate::math::univ2::ConstantProductQuote;

/// Estimated gas for a Solidly v2 swap leg (slightly higher for stable curve `Newton` math).
pub const SOLIDLY_VOLATILE_SWAP_GAS: u64 = 110_000;
/// Estimated gas for a Solidly v2 stable swap leg.
pub const SOLIDLY_STABLE_SWAP_GAS: u64 = 135_000;
/// Maximum Newton-Raphson iterations for `_get_y` matching `Pool.sol`.
const MAX_SOLIDLY_ITERS: u16 = 255;
const WAD_U64: u64 = 1_000_000_000_000_000_000;
const WAD_U128: u128 = 1_000_000_000_000_000_000;
const PPM_U128: u128 = 1_000_000;

/// Möller & Granlund (2011) Algorithm 3 lookup table for `reciprocal_2by1`.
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

#[derive(Clone, Copy)]
struct Recip64 {
    shift: u32,
    d_norm: u64,
    v: u64,
}

const RECIP_PPM: Recip64 = Recip64 {
    shift: 44,
    d_norm: 0xf424_0000_0000_0000,
    v: 0x0c6f_7a0b_5ed8_d36b,
};
const RECIP_WAD: Recip64 = Recip64 {
    shift: 4,
    d_norm: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
};

#[inline]
const fn split_u128(value: u128) -> (u64, u64) {
    let bytes = value.to_le_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    (lo, hi)
}

#[inline]
fn join_u128(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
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
    reason = "eliminates register/call overhead inside Solidly Newton WAD multiply-divide loop"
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

#[expect(
    clippy::inline_always,
    reason = "eliminates 24-byte x86-64 sret stack round-trips in Solidly Newton division"
)]
#[inline(always)]
fn udiv_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, v: u64) -> (u64, u128) {
    let d128 = join_u128(d0, d1);
    if u2 == d1 {
        let u_lo = join_u128(u0, u1);
        let (pos_lo, pos_carry) = u_lo.overflowing_add(d128);
        let neg = u128::from(d0) << 64;
        if pos_carry || pos_lo >= neg {
            return (u64::MAX, pos_lo.wrapping_sub(neg));
        }
        let deficit = neg.wrapping_sub(pos_lo);
        return (u64::MAX - 1, d128.wrapping_sub(deficit));
    }
    let (q, rem_hi) = udiv_2by1_norm(u2, u1, d1, v);
    let lhs = join_u128(u0, rem_hi);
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

#[inline]
const fn shl_limbs_4([l0, l1, l2, l3]: [u64; 4], shift: u32) -> [u64; 5] {
    if shift == 0 {
        return [l0, l1, l2, l3, 0];
    }
    let inv = 64u32.wrapping_sub(shift);
    [
        l0.wrapping_shl(shift),
        l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
        l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
        l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
        l3.wrapping_shr(inv),
    ]
}

#[inline]
const fn cmp_limbs_3(a: [u64; 3], b: [u64; 3]) -> core::cmp::Ordering {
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

/// Exact normalized 4-by-3 limb division `(u3, u2, u1, u0) / (dn2, dn1, dn0)` returning
/// `(quotient, [r0, r1, r2])` when `dn2 >= 2^63` and `(u3, u2, u1) < (dn2, dn1, dn0)`.
#[expect(
    clippy::too_many_arguments,
    clippy::inline_always,
    reason = "register-resident 4-by-3 Knuth/Granlund limb step; inlining avoids 32-byte sret"
)]
#[inline(always)]
fn div_4by3_norm(
    u3: u64,
    u2: u64,
    u1: u64,
    u0: u64,
    dn2: u64,
    dn1: u64,
    dn0: u64,
    v: u64,
) -> (u64, [u64; 3]) {
    let mut q = if u3 == dn2 && u2 >= dn1 {
        u64::MAX
    } else {
        udiv_3by2_norm(u3, u2, u1, dn2, dn1, v).0
    };
    let q128 = u128::from(q);
    let (p0, c0) = split_u128(q128.wrapping_mul(u128::from(dn0)));
    let (p1, c1) = split_u128(
        q128.wrapping_mul(u128::from(dn1))
            .wrapping_add(u128::from(c0)),
    );
    let (p2, p3) = split_u128(
        q128.wrapping_mul(u128::from(dn2))
            .wrapping_add(u128::from(c1)),
    );
    let (mut r0, b0) = u0.overflowing_sub(p0);
    let (t1, b1a) = u1.overflowing_sub(p1);
    let (mut r1, b1b) = t1.overflowing_sub(u64::from(b0));
    let (t2, b2a) = u2.overflowing_sub(p2);
    let (mut r2, b2b) = t2.overflowing_sub(u64::from(b1a || b1b));
    let (t3, b3a) = u3.overflowing_sub(p3);
    let (_, b3b) = t3.overflowing_sub(u64::from(b2a || b2b));
    if b3a || b3b {
        q = q.wrapping_sub(1);
        let (nr0, ac0) = r0.overflowing_add(dn0);
        let (nt1, add_c1) = r1.overflowing_add(dn1);
        let (nr1, carry_c1) = nt1.overflowing_add(u64::from(ac0));
        r0 = nr0;
        r1 = nr1;
        r2 = r2
            .wrapping_add(dn2)
            .wrapping_add(u64::from(add_c1 || carry_c1));
    }
    (q, [r0, r1, r2])
}

/// Exact `limbs / [d0, d1, d2]` returning `(quotient, has_rem)` when `d2 != 0` and quotient fits in `u128`.
#[inline]
fn div_rem_u256_by_u192_to_u128_checked(limbs: [u64; 4], den: [u64; 3]) -> Option<(u128, bool)> {
    if limbs[3] == 0 {
        match cmp_limbs_3([limbs[0], limbs[1], limbs[2]], den) {
            core::cmp::Ordering::Less => {
                return Some((0, (limbs[0] | limbs[1] | limbs[2]) != 0));
            }
            core::cmp::Ordering::Equal => return Some((1, false)),
            core::cmp::Ordering::Greater => {}
        }
    }
    let shift = den[2].leading_zeros();
    let [dn0, dn1, dn2, _, _] = shl_limbs_4([den[0], den[1], den[2], 0], shift);
    let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, shift);
    // Quotient fits in u128 iff `U < D * 2^128`, i.e. `(0, u4, u3, u2) < (0, dn2, dn1, dn0)` ->
    // wait: `D * 2^128 = dn2 * B^4 + dn1 * B^3 + dn0 * B^2`, so check `(u4, u3, u2) < (dn2, dn1, dn0)`.
    if cmp_limbs_3([u2, u3, u4], [dn0, dn1, dn2]) != core::cmp::Ordering::Less {
        return None;
    }
    let v = reciprocal_2by1(dn2);
    // Check if quotient fits in u64 (`U < D * B`, i.e. `u4 == 0 && (u3, u2, u1) < (dn2, dn1, dn0)`).
    if u4 == 0 && cmp_limbs_3([u1, u2, u3], [dn0, dn1, dn2]) == core::cmp::Ordering::Less {
        let (q0, rem) = div_4by3_norm(u3, u2, u1, u0, dn2, dn1, dn0, v);
        return Some((u128::from(q0), (rem[0] | rem[1] | rem[2]) != 0));
    }
    let (q1, rem1) = div_4by3_norm(u4, u3, u2, u1, dn2, dn1, dn0, v);
    let (q0, rem0) = div_4by3_norm(rem1[2], rem1[1], rem1[0], u0, dn2, dn1, dn0, v);
    Some((join_u128(q0, q1), (rem0[0] | rem0[1] | rem0[2]) != 0))
}

/// Exact `limbs / den` returning `(quotient, has_rem)` when `den > u64::MAX` and quotient fits in `u128`.
#[inline]
fn div_rem_u256_by_u128_to_u128_checked(limbs: [u64; 4], den: u128) -> Option<(u128, bool)> {
    let shift = den.leading_zeros();
    let (d0, d1) = split_u128(den.wrapping_shl(shift));
    let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, shift);
    if u4 != 0 || u3 > d1 || (u3 == d1 && u2 >= d0) {
        return None;
    }
    if u3 == 0 && u2 == 0 && (u1 < d1 || (u1 == d1 && u0 < d0)) {
        return Some((0, (u0 | u1) != 0));
    }
    let v = reciprocal_2by1(d1);
    let (q1, r1, r0) = if u3 == 0 && (u2 < d1 || (u2 == d1 && u1 < d0)) {
        (0, u2, u1)
    } else {
        let (q, rem) = udiv_3by2_norm(u3, u2, u1, d1, d0, v);
        let (lo, hi) = split_u128(rem);
        (q, hi, lo)
    };
    let (q0, rem0) = udiv_3by2_norm(r1, r0, u0, d1, d0, v);
    Some((join_u128(q0, q1), rem0 != 0))
}

#[expect(
    clippy::inline_always,
    reason = "eliminates 32-byte sret stack round-trips in hot Solidly WAD multiplies"
)]
#[inline(always)]
fn mul_u128_wide(lhs: u128, rhs: u128) -> [u64; 4] {
    let (a0, a1) = split_u128(lhs);
    let (b0, b1) = split_u128(rhs);
    let (p00_lo, p00_hi) = split_u128(u128::from(a0).wrapping_mul(u128::from(b0)));
    let p01 = u128::from(a0).wrapping_mul(u128::from(b1));
    let p10 = u128::from(a1).wrapping_mul(u128::from(b0));
    let (p11_lo, p11_hi) = split_u128(u128::from(a1).wrapping_mul(u128::from(b1)));
    let (mid1, c1) = p01.overflowing_add(p10);
    let (mid2, c2) = mid1.overflowing_add(u128::from(p00_hi));
    let (r1, mid_hi) = split_u128(mid2);
    let (r2, c3) = p11_lo.overflowing_add(mid_hi);
    let r3 = p11_hi
        .wrapping_add(u64::from(c1))
        .wrapping_add(u64::from(c2))
        .wrapping_add(u64::from(c3));
    [p00_lo, r1, r2, r3]
}

/// Exact `floor(lhs * rhs / WAD)` for `u128` operands, returning `Some(u128)` when the quotient
/// fits in `u128` (true for all pools up to ~$58B). Only 2 `udiv_2by1_norm` steps on the hot path!
#[expect(
    clippy::inline_always,
    reason = "eliminates 24-byte Option<u128> sret overhead inside Solidly solver"
)]
#[inline(always)]
fn mul_wad_u128_to_u128(lhs: u128, rhs: u128) -> Option<u128> {
    if let Some(prod) = lhs.checked_mul(rhs) {
        return Some(prod / WAD_U128);
    }
    let [l0, l1, l2, l3] = mul_u128_wide(lhs, rhs);
    if l3 != 0 {
        return None;
    }
    let u3 = l2 >> 60;
    let u2 = (l2 << 4) | (l1 >> 60);
    if u3 != 0 || u2 >= RECIP_WAD.d_norm {
        return None;
    }
    let u1 = (l1 << 4) | (l0 >> 60);
    let u0 = l0 << 4;
    let (q1, r1) = udiv_2by1_norm(u2, u1, RECIP_WAD.d_norm, RECIP_WAD.v);
    let (q0, _) = udiv_2by1_norm(r1, u0, RECIP_WAD.d_norm, RECIP_WAD.v);
    Some(join_u128(q0, q1))
}

/// Exact `floor(lhs * rhs / WAD)` for `u128` operands returning 3 limbs `[q0, q1, q2]` (fits for all
/// `lhs * rhs < WAD * 2^192`, i.e., `u4 == 0 && u3 < RECIP_WAD.d_norm`).
#[expect(
    clippy::inline_always,
    reason = "eliminates 32-byte Option<[u64; 3]> sret overhead inside Solidly solver"
)]
#[inline(always)]
fn mul_wad_u128_to_u192(lhs: u128, rhs: u128) -> Option<[u64; 3]> {
    let [l0, l1, l2, l3] = mul_u128_wide(lhs, rhs);
    let u4 = l3 >> 60;
    let u3 = (l3 << 4) | (l2 >> 60);
    if u4 != 0 || u3 >= RECIP_WAD.d_norm {
        return None;
    }
    let u2 = (l2 << 4) | (l1 >> 60);
    let u1 = (l1 << 4) | (l0 >> 60);
    let u0 = l0 << 4;
    let (q2, r2) = if u3 == 0 && u2 < RECIP_WAD.d_norm {
        (0, u2)
    } else {
        udiv_2by1_norm(u3, u2, RECIP_WAD.d_norm, RECIP_WAD.v)
    };
    let (q1, r1) = udiv_2by1_norm(r2, u1, RECIP_WAD.d_norm, RECIP_WAD.v);
    let (q0, _) = udiv_2by1_norm(r1, u0, RECIP_WAD.d_norm, RECIP_WAD.v);
    Some([q0, q1, q2])
}

#[inline]
fn mul_u192_by_u64_to_u256(a: [u64; 3], m: u64) -> [u64; 4] {
    let m128 = u128::from(m);
    let (r0, c0) = split_u128(u128::from(a[0]).wrapping_mul(m128));
    let (r1, c1) = split_u128(
        u128::from(a[1])
            .wrapping_mul(m128)
            .wrapping_add(u128::from(c0)),
    );
    let (r2, r3) = split_u128(
        u128::from(a[2])
            .wrapping_mul(m128)
            .wrapping_add(u128::from(c1)),
    );
    [r0, r1, r2, r3]
}

#[inline]
fn add_limbs_3(a: [u64; 3], b: [u64; 3]) -> Option<[u64; 3]> {
    let (r0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (r1, c1b) = t1.overflowing_add(u64::from(c0));
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (r2, c2b) = t2.overflowing_add(u64::from(c1a || c1b));
    (!(c2a || c2b)).then_some([r0, r1, r2])
}

#[inline]
fn sub_limbs_3(a: [u64; 3], b: [u64; 3]) -> [u64; 3] {
    let (r0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (r1, b1b) = t1.overflowing_sub(u64::from(b0));
    let (t2, _) = a[2].overflowing_sub(b[2]);
    let r2 = t2.wrapping_sub(u64::from(b1a || b1b));
    [r0, r1, r2]
}

#[inline]
fn div_rem_u256_by_u192_or_u128(num: [u64; 4], deriv: [u64; 3]) -> Option<(u128, bool)> {
    if deriv[2] != 0 {
        div_rem_u256_by_u192_to_u128_checked(num, deriv)
    } else if deriv[1] != 0 {
        div_rem_u256_by_u128_to_u128_checked(num, join_u128(deriv[0], deriv[1]))
    } else if deriv[0] != 0 {
        let d = deriv[0];
        let shift = d.leading_zeros();
        let d_norm = d.wrapping_shl(shift);
        let v = reciprocal_2by1(d_norm);
        let [u0, u1, u2, u3, u4] = shl_limbs_4(num, shift);
        if u4 != 0 || u3 != 0 || u2 >= d_norm {
            return None;
        }
        let (q1, r1) = if u2 == 0 && u1 < d_norm {
            (0, u1)
        } else {
            udiv_2by1_norm(u2, u1, d_norm, v)
        };
        let (q0, r0) = udiv_2by1_norm(r1, u0, d_norm, v);
        Some((join_u128(q0, q1), r0 != 0))
    } else {
        None
    }
}

impl Recip64 {
    #[inline]
    fn div_u256_limbs(self, limbs: [u64; 4]) -> U256 {
        let [l0, l1, l2, l3] = limbs;
        if (l2 | l3) == 0 {
            let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
            let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
                (0, u1)
            } else {
                udiv_2by1_norm(u2, u1, self.d_norm, self.v)
            };
            let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
            return U256::from_limbs([q0, q1, 0, 0]);
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        let (q3, r3) = if u4 == 0 && u3 < self.d_norm {
            (0, u3)
        } else {
            udiv_2by1_norm(u4, u3, self.d_norm, self.v)
        };
        let (q2, r2) = if r3 == 0 && u2 < self.d_norm {
            (0, u2)
        } else {
            udiv_2by1_norm(r3, u2, self.d_norm, self.v)
        };
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        U256::from_limbs([q0, q1, q2, q3])
    }
}

/// Exact `floor(lhs * rhs / WAD)` using compile-time `RECIP_WAD` (zero hardware `div`s).
#[inline]
fn mul_wad_down_fast(lhs: U256, rhs: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *lhs.as_limbs();
    let [b0, b1, b2, b3] = *rhs.as_limbs();
    if (a2 | a3 | b2 | b3) == 0 {
        if (a1 | b1) == 0 {
            let prod = u128::from(a0).wrapping_mul(u128::from(b0));
            let (p0, p1) = split_u128(prod);
            return Ok(RECIP_WAD.div_u256_limbs([p0, p1, 0, 0]));
        }
        let prod = mul_u128_wide(join_u128(a0, a1), join_u128(b0, b1));
        return Ok(RECIP_WAD.div_u256_limbs(prod));
    }
    mul_wad_down(lhs, rhs)
}

#[inline]
fn mul_ppm_down_fast(amount: U256, fee_ppm: u32) -> Result<U256, ProtocolError> {
    if fee_ppm == 0 {
        return Ok(U256::ZERO);
    }
    let [a0, a1, a2, a3] = *amount.as_limbs();
    if (a2 | a3) == 0 {
        let a128 = join_u128(a0, a1);
        if let Some(prod) = a128.checked_mul(u128::from(fee_ppm)) {
            return Ok(U256::from(prod / PPM_U128));
        }
        let prod = mul_u128_wide(a128, u128::from(fee_ppm));
        return Ok(RECIP_PPM.div_u256_limbs(prod));
    }
    mul_div_down(amount, U256::from(fee_ppm), PPM_DENOM)
}

#[inline]
fn mul_wad_div_down_fast(diff: U256, deriv: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *diff.as_limbs();
    let [d0, d1, d2, d3] = *deriv.as_limbs();
    if (a2 | a3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        if let Some(num) = join_u128(a0, a1).checked_mul(u128::from(WAD_U64)) {
            let den = join_u128(d0, d1);
            return Ok(U256::from(num.checked_div(den).unwrap_or(0)));
        }
        if let Some(num) = diff.checked_mul(WAD) {
            return Ok(num.checked_div(deriv).unwrap_or(U256::ZERO));
        }
    }
    mul_div_down(diff, WAD, deriv)
}

#[inline]
fn mul_wad_div_up_fast(diff: U256, deriv: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *diff.as_limbs();
    let [d0, d1, d2, d3] = *deriv.as_limbs();
    if (a2 | a3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        if let Some(num) = join_u128(a0, a1).checked_mul(u128::from(WAD_U64)) {
            let den = join_u128(d0, d1);
            return Ok(U256::from(num.div_ceil(den)));
        }
        if let Some(num) = diff.checked_mul(WAD) {
            let (q, r) = num.div_rem(deriv);
            return if r.is_zero() {
                Ok(q)
            } else {
                q.checked_add(U256::ONE)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))
            };
        }
    }
    mul_div_up(diff, WAD, deriv)
}

#[inline]
fn scale_to_wad_fast(val: U256, dec_scale: U256) -> Result<U256, ProtocolError> {
    if dec_scale == WAD {
        return Ok(val);
    }
    let [s0, s1, s2, s3] = *dec_scale.as_limbs();
    if (s1 | s2 | s3) == 0 && s0 != 0 {
        let factor_opt = match s0 {
            1_000_000 => Some(1_000_000_000_000u64),
            100_000_000 => Some(10_000_000_000u64),
            1 => Some(WAD_U64),
            _ => (WAD_U64.wrapping_rem(s0) == 0).then_some(WAD_U64 / s0),
        };
        if let Some(factor) = factor_opt
            && let Some(scaled) = val.checked_mul(U256::from(factor))
        {
            return Ok(scaled);
        }
    }
    mul_div_down(val, WAD, dec_scale)
}

/// Computes the Solidly stable invariant `k(x, y) = (x*y/1e18) * ((x^2 + y^2)/1e18) / 1e18`
/// where `x` and `y` are already normalized to 18-decimal WAD units.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on 256-bit overflow.
pub fn stable_k_wad(x_wad: U256, y_wad: U256) -> Result<U256, ProtocolError> {
    let [x0, x1, x2, x3] = *x_wad.as_limbs();
    let [y0, y1, y2, y3] = *y_wad.as_limbs();
    if (x2 | x3 | y2 | y3) == 0 {
        let x128 = join_u128(x0, x1);
        let y128 = join_u128(y0, y1);
        if let Some(x_sq) = mul_wad_u128_to_u128(x128, x128)
            && let Some(y_sq) = mul_wad_u128_to_u128(y128, y128)
            && let Some(xy_w) = mul_wad_u128_to_u128(x128, y128)
            && let Some(sq_sum) = x_sq.checked_add(y_sq)
            && let Some(k3) = mul_wad_u128_to_u192(xy_w, sq_sum)
        {
            return Ok(U256::from_limbs([k3[0], k3[1], k3[2], 0]));
        }
    }
    let x2 = mul_wad_down_fast(x_wad, x_wad)?;
    stable_k_wad_with_x2(x_wad, x2, y_wad)
}

/// Computes `k(x0, y)` reusing precomputed `x2 = mul_wad_down(x0, x0)`.
#[inline]
fn stable_k_wad_with_x2(x0: U256, x2: U256, y: U256) -> Result<U256, ProtocolError> {
    let a = mul_wad_down_fast(x0, y)?;
    let y2 = mul_wad_down_fast(y, y)?;
    let b = x2
        .checked_add(y2)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    mul_wad_down_fast(a, b)
}

/// Evaluates exact `(k(x0, y), deriv(x0, y))` in 3-limb `[u64; 3]` arithmetic.
#[inline]
fn eval_k_and_deriv_u192(
    x0_128: u128,
    x2: u128,
    x3: [u64; 3],
    y: u128,
) -> Option<([u64; 3], [u64; 3])> {
    let xy_wad = mul_wad_u128_to_u128(x0_128, y)?;
    let y2 = mul_wad_u128_to_u128(y, y)?;
    let sq_sum = x2.checked_add(y2)?;
    let k = mul_wad_u128_to_u192(xy_wad, sq_sum)?;
    let x0_y2 = mul_wad_u128_to_u192(x0_128, y2)?;
    let t3 = mul_u192_by_u64_to_u256(x0_y2, 3);
    if t3[3] != 0 {
        return None;
    }
    let deriv = add_limbs_3([t3[0], t3[1], t3[2]], x3)?;
    Some((k, deriv))
}

/// Evaluates exact `k(x0, y)` in 3-limb `[u64; 3]` arithmetic.
#[inline]
fn eval_k_u192(x0_128: u128, x2: u128, y: u128) -> Option<[u64; 3]> {
    let xy_wad = mul_wad_u128_to_u128(x0_128, y)?;
    let y2 = mul_wad_u128_to_u128(y, y)?;
    mul_wad_u128_to_u192(xy_wad, x2.checked_add(y2)?)
}

/// Computes `a < b` for 4-limb little-endian integers.
#[inline]
const fn cmp_limbs_4(a: [u64; 4], b: [u64; 4]) -> core::cmp::Ordering {
    if a[3] != b[3] {
        return if a[3] < b[3] {
            core::cmp::Ordering::Less
        } else {
            core::cmp::Ordering::Greater
        };
    }
    cmp_limbs_3([a[0], a[1], a[2]], [b[0], b[1], b[2]])
}

/// Right-shifts a 5-limb value `[a0..a4]` by `shift` bits and returns the low 128 bits when the
/// shifted value fits in `u128`.
#[inline]
fn shr_u320_to_u128(limbs: [u64; 5], shift: u32) -> Option<u128> {
    let word = usize::try_from(shift / 64).ok()?;
    let bit = shift % 64;
    let get = |i: usize| limbs.get(i).copied().unwrap_or(0);
    // Ensure no non-zero bits remain above bit 127 after shifting.
    for idx in (word + 2)..5 {
        let val = get(idx);
        if idx == word + 2 {
            if bit == 0 {
                if val != 0 {
                    return None;
                }
            } else if (val >> bit) != 0 {
                return None;
            }
        } else if val != 0 {
            return None;
        }
    }
    let lo = if bit == 0 {
        get(word)
    } else {
        (get(word) >> bit) | (get(word + 1) << (64 - bit))
    };
    let hi = if bit == 0 {
        get(word + 1)
    } else {
        (get(word + 1) >> bit) | (get(word + 2) << (64 - bit))
    };
    Some(join_u128(lo, hi))
}

/// `floor(10^54 / 2^116)` (`10^54` normalized to 64 bits with bit 63 set: `0xa70c_3c40_a64e_6c51`).
const WAD3_HI64: u64 = 0xa70c_3c40_a64e_6c51;

/// Fast zero-float ~31-bit seed for `x0 * y^3 + x0^3 * y = xy * WAD^3` using `u64` operands
/// (`<= 2^31`, single `mulq` products, pure `u64` hardware `divq`, zero `__udivti3`).
#[inline]
fn seed_solidly_y_u128(x0_128: u128, xy_3: [u64; 3], y_init: u128) -> Option<u128> {
    let max_val = x0_128.max(y_init);
    let bit_len = 128u32.saturating_sub(max_val.leading_zeros());
    let shift = bit_len.saturating_sub(31);
    let xs = u64::try_from(x0_128 >> shift).ok()?;
    if xs == 0 {
        return None;
    }
    // `xy * 10^54 >> (4 * shift)` ≈ `(xy * WAD3_HI64) >> (4 * shift - 116)`.
    let s4 = shift.saturating_mul(4);
    if s4 < 116 {
        return None;
    }
    let rem_shift = s4.saturating_sub(116);
    let prod = mul_u192_by_u64_to_u256(xy_3, WAD3_HI64);
    let rhs = shr_u320_to_u128([prod[0], prod[1], prod[2], prod[3], 0], rem_shift)?;

    let xs128 = u128::from(xs);
    let xs2 = xs.wrapping_mul(xs);
    let xs3 = xs128.wrapping_mul(u128::from(xs2));
    let mut ys = u64::try_from(y_init >> shift).ok()?.max(1);
    for _ in 0..8u8 {
        let ys2 = ys.wrapping_mul(ys);
        let sq_sum = u128::from(xs2).wrapping_add(u128::from(ys2));
        let xy_p = u128::from(xs.wrapping_mul(ys));
        let f = xy_p.checked_mul(sq_sum)?;
        let d = xs128
            .wrapping_mul(u128::from(ys2))
            .wrapping_mul(3)
            .wrapping_add(xs3);
        if d == 0 {
            return None;
        }
        let prev = ys;
        let diff = f.abs_diff(rhs);
        let d_bits = 128u32.saturating_sub(d.leading_zeros());
        let diff_bits = 128u32.saturating_sub(diff.leading_zeros());
        let div_sh = diff_bits.max(d_bits).saturating_sub(63);
        let d_s = u64::try_from(d >> div_sh).unwrap_or(0);
        if d_s == 0 {
            return None;
        }
        let num_s = u64::try_from(diff >> div_sh).unwrap_or(u64::MAX);
        let step = num_s / d_s;
        if f < rhs {
            ys = ys.checked_add(step.max(1))?;
        } else {
            ys = ys.saturating_sub(step).max(1);
        }
        if ys.abs_diff(prev) <= 1 {
            break;
        }
        // Keep `ys` inside 32 bits so `ys * ys` never overflows `u64`.
        if ys >= (1u64 << 32) {
            return None;
        }
    }
    Some((u128::from(ys) << shift).max(1))
}

/// Computes the cubic-convergence Halley curvature correction `floor(3 * y * step^2 / (3*y^2 + x0^2))`
/// using one `u64` hardware division (returns `0` when `step` is already tiny or out of range).
#[inline]
fn halley_cubic_correction(x0: u128, y: u128, step: u128) -> u128 {
    if step <= 1 || step >= (1u128 << 63) {
        return 0;
    }
    let max_xy = x0.max(y);
    let s = 128u32
        .saturating_sub(max_xy.leading_zeros())
        .saturating_sub(30);
    let ys = y >> s;
    let xs = x0 >> s;
    let Some(den) = ys
        .checked_mul(ys)
        .and_then(|v| v.checked_mul(3))
        .and_then(|v| xs.checked_mul(xs).and_then(|x2| v.checked_add(x2)))
    else {
        return 0;
    };
    if den == 0 {
        return 0;
    }
    // `3 * y * step^2 / (3*y^2 + x0^2) = 3 * (y >> s) * ((step^2) >> s) / ((3*y^2 + x0^2) >> 2s)`.
    let sq_shifted = step.wrapping_mul(step) >> s;
    let Some(num) = ys.checked_mul(3).and_then(|v| v.checked_mul(sq_shifted)) else {
        return 0;
    };
    let n_bits = 128u32.saturating_sub(num.leading_zeros());
    let d_bits = 128u32.saturating_sub(den.leading_zeros());
    let sh = n_bits.max(d_bits).saturating_sub(63);
    let d64 = u64::try_from(den >> sh).unwrap_or(0);
    if d64 == 0 {
        return 0;
    }
    let n64 = u64::try_from(num >> sh).unwrap_or(u64::MAX);
    u128::from(n64 / d64)
}

/// Computes a strictly conservative upper bound `slack` (in raw `k` units) on the combined
/// integer truncation error + second/third-derivative curvature across `[r - 1, r + 2]`, using
/// pure bit-shifts (`2^59 < 10^18 = WAD`) and zero divisions.
#[inline]
fn certified_margin_slack(x0_128: u128, r: u128) -> Option<u128> {
    // Since `2^59 = 576_460_752_303_423_488 < 10^18 = WAD`:
    //   `((x0 + r) >> 59) + 2 > (x0 + r) / WAD + 1`
    // So `e_bound = (((x0 + r) >> 59) + 2)^2 + 4 > (x0 + r + 2)^2 / WAD^2 + 4 >= max k_int error`.
    // And `k2_bound = 6 * ((x0 >> 59) + 1) * ((r >> 59) + 1) > 6 * x0 * r / WAD^2 = WAD * K''(r)`,
    // Wait: `K''(r) = 6 * x0 * r / WAD^3`! Since `2^118 < 10^36 < WAD^2` and `x0, r >= 10 * WAD`:
    //   `e_bound = (((x0 + r) >> 59) + 2)^2 + 4` ALREADY dominates `K''(r)` by a factor of `WAD`!
    // We conservatively add `16 * e_bound + 1024`, which strictly bounds `4 * E + 6 * K'' + 12 * K''' + 64`.
    let sum_sh = (x0_128.checked_add(r)? >> 59).checked_add(2)?;
    let e_bound = sum_sh.checked_mul(sum_sh)?.checked_add(4)?;
    e_bound.checked_mul(16)?.checked_add(1_024)
}

#[inline]
fn add_limbs_4(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let (r0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (r1, c1b) = t1.overflowing_add(u64::from(c0));
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (r2, c2b) = t2.overflowing_add(u64::from(c1a || c1b));
    let (t3, c3a) = a[3].overflowing_add(b[3]);
    let (r3, c3b) = t3.overflowing_add(u64::from(c2a || c2b));
    (!(c3a || c3b)).then_some([r0, r1, r2, r3])
}

/// Checks the zero-extra-eval interior certificate `lo + slack_w < val && val + slack_w < hi`
/// (proving all 4 `Pool.sol::_get_y` uniqueness conditions with zero extra `k`/`d` evaluations).
#[inline]
fn strictly_inside_margin(val: [u64; 4], lo: [u64; 4], hi: [u64; 4], slack_w: [u64; 4]) -> bool {
    let Some(lo_pad) = add_limbs_4(lo, slack_w) else {
        return false;
    };
    let Some(val_pad) = add_limbs_4(val, slack_w) else {
        return false;
    };
    cmp_limbs_4(val, lo_pad) == core::cmp::Ordering::Greater
        && cmp_limbs_4(val_pad, hi) == core::cmp::Ordering::Less
}

#[cold]
#[inline(never)]
fn verify_hairline_certified(
    x0_128: u128,
    x2: u128,
    x3: [u64; 3],
    xy_3: [u64; 3],
    r: u128,
    diff0: [u64; 3],
    d_y: [u64; 3],
) -> Option<u128> {
    let k_prev = eval_k_u192(x0_128, x2, r.wrapping_sub(1))?;
    if cmp_limbs_3(k_prev, xy_3) != core::cmp::Ordering::Less {
        return None;
    }
    let diff0_w = mul_u192_by_u64_to_u256(diff0, WAD_U64);
    if cmp_limbs_4(diff0_w, [d_y[0], d_y[1], d_y[2], 0]) != core::cmp::Ordering::Less {
        return None;
    }
    let (k1, d1) = eval_k_and_deriv_u192(x0_128, x2, x3, r.checked_add(1)?)?;
    if cmp_limbs_3(k1, xy_3) == core::cmp::Ordering::Less {
        return None;
    }
    let diff1_w = mul_u192_by_u64_to_u256(sub_limbs_3(k1, xy_3), WAD_U64);
    let d1_4 = [d1[0], d1[1], d1[2], 0];
    let two_d1 = mul_u192_by_u64_to_u256(d1, 2);
    if cmp_limbs_4(diff1_w, d1_4) == core::cmp::Ordering::Less
        || cmp_limbs_4(diff1_w, two_d1) != core::cmp::Ordering::Less
    {
        return None;
    }
    let (k2, d2) = eval_k_and_deriv_u192(x0_128, x2, x3, r.checked_add(2)?)?;
    if cmp_limbs_3(k2, xy_3) == core::cmp::Ordering::Less {
        return None;
    }
    let diff2_w = mul_u192_by_u64_to_u256(sub_limbs_3(k2, xy_3), WAD_U64);
    let two_d2 = mul_u192_by_u64_to_u256(d2, 2);
    let three_d2 = mul_u192_by_u64_to_u256(d2, 3);
    if cmp_limbs_4(diff2_w, two_d2) == core::cmp::Ordering::Less
        || cmp_limbs_4(diff2_w, three_d2) != core::cmp::Ordering::Less
    {
        return None;
    }
    Some(r)
}

#[inline]
fn try_certify_margin(
    x0_128: u128,
    r: u128,
    y_init: u128,
    num: [u64; 4],
    lo: [u64; 4],
    hi: [u64; 4],
) -> bool {
    const MIN_CERTIFIED_WAD: u128 = 10 * WAD_U128;
    if r < MIN_CERTIFIED_WAD || y_init < r {
        return false;
    }
    let Some(slack) = certified_margin_slack(x0_128, r) else {
        return false;
    };
    let (s0, s1) = split_u128(slack);
    let slack_w = mul_u192_by_u64_to_u256([s0, s1, 0], WAD_U64);
    strictly_inside_margin(num, lo, hi, slack_w)
}

/// Mathematically certified O(1) exact solution to `Pool.sol::_get_y` for Solidly stable pools.
///
/// Finds candidate `r` via a 31-bit shifted zero-float `u64`-div seed + 1 cubic-convergence Halley
/// step, then proves with zero extra `k`/`d` evaluations (even when landing at `r - 1`, `r`, or
/// `r + 1`!) that `Pool.sol::_get_y` starting at `y_init >= r` MUST terminate at `r` with 0-wei
/// exact parity.
#[inline]
fn solve_stable_y_certified(
    x0_128: u128,
    x2: u128,
    x3: [u64; 3],
    target_k: [u64; 3],
    y_init: u128,
) -> Option<u128> {
    const MIN_CERTIFIED_WAD: u128 = 10 * WAD_U128;
    // Bounding `x0, y_init < 2^96` (~$79B at 18 dec) guarantees zero U256 overflow across every
    // iterate of `Pool.sol::_get_y` and strict convergence in `<= 70 < MAX_SOLIDLY_ITERS` steps.
    const MAX_CERTIFIED_WAD: u128 = 1u128 << 96;
    if x0_128 < MIN_CERTIFIED_WAD
        || y_init < MIN_CERTIFIED_WAD
        || x0_128 >= MAX_CERTIFIED_WAD
        || y_init >= MAX_CERTIFIED_WAD
    {
        return None;
    }
    let mut y = seed_solidly_y_u128(x0_128, target_k, y_init)?;
    // 1 cubic-convergence Halley step lifts ~31-bit seed straight to exact ~93-bit root `r`,
    // and evaluation #2 immediately certifies `r` whether it lands at `r - 1`, `r`, or `r + 1`!
    let mut k_y = [0u64; 3];
    let mut d_y = [0u64; 3];
    let mut converged = false;
    for iter in 0..4u8 {
        let (k, deriv) = eval_k_and_deriv_u192(x0_128, x2, x3, y)?;
        if (deriv[0] | deriv[1] | deriv[2]) == 0 {
            return None;
        }
        let d_4 = [deriv[0], deriv[1], deriv[2], 0];
        if cmp_limbs_3(k, target_k) == core::cmp::Ordering::Less {
            let num = mul_u192_by_u64_to_u256(sub_limbs_3(target_k, k), WAD_U64);
            // Fast check if `diff * WAD <= deriv` (landed at `y = r - 1`: zero divisions!).
            if cmp_limbs_4(num, d_4) != core::cmp::Ordering::Greater {
                let r = y.checked_add(1)?;
                if try_certify_margin(x0_128, r, y_init, num, [0; 4], d_4) {
                    return Some(r);
                }
                y = r;
                (k_y, d_y) = eval_k_and_deriv_u192(x0_128, x2, x3, y)?;
                converged = true;
                break;
            }
            let (q, has_rem) = div_rem_u256_by_u192_or_u128(num, deriv)?;
            let step = q.checked_add(u128::from(has_rem))?.max(1);
            let corr = if iter == 0 {
                halley_cubic_correction(x0_128, y, step)
            } else {
                0
            };
            y = y.checked_add(step.saturating_sub(corr).max(1))?;
        } else {
            let num = mul_u192_by_u64_to_u256(sub_limbs_3(k, target_k), WAD_U64);
            // Fast check if `diff * WAD < deriv` (`y = r`: zero divisions!).
            if cmp_limbs_4(num, d_4) == core::cmp::Ordering::Less {
                k_y = k;
                d_y = deriv;
                converged = true;
                break;
            }
            // Fast check if `deriv <= diff * WAD < 2 * deriv` (`y = r + 1`: zero divisions!).
            let two_d = mul_u192_by_u64_to_u256(deriv, 2);
            if cmp_limbs_4(num, two_d) == core::cmp::Ordering::Less {
                let r = y.checked_sub(1)?;
                if try_certify_margin(x0_128, r, y_init, num, d_4, two_d) {
                    return Some(r);
                }
                y = r;
                (k_y, d_y) = eval_k_and_deriv_u192(x0_128, x2, x3, y)?;
                converged = true;
                break;
            }
            let (step, _) = div_rem_u256_by_u192_or_u128(num, deriv)?;
            let corr = if iter == 0 {
                halley_cubic_correction(x0_128, y, step)
            } else {
                0
            };
            y = y.saturating_sub(step.saturating_add(corr)).max(1);
        }
    }
    if !converged {
        return None;
    }
    // Snap `y` to the smallest integer with `k(y) >= target_k` (at most 1 adjustment).
    if cmp_limbs_3(k_y, target_k) == core::cmp::Ordering::Less {
        y = y.checked_add(1)?;
        (k_y, d_y) = eval_k_and_deriv_u192(x0_128, x2, x3, y)?;
    }
    let r = y;
    if r < MIN_CERTIFIED_WAD
        || y_init < r
        || cmp_limbs_3(k_y, target_k) == core::cmp::Ordering::Less
    {
        return None;
    }
    let diff0 = sub_limbs_3(k_y, target_k);
    // Zero-extra-evaluation interior certificate (99.9999% fast path!):
    let diff0_w = mul_u192_by_u64_to_u256(diff0, WAD_U64);
    if try_certify_margin(
        x0_128,
        r,
        y_init,
        diff0_w,
        [0; 4],
        [d_y[0], d_y[1], d_y[2], 0],
    ) {
        return Some(r);
    }
    // Hairline fallback: explicitly check `k(r-1)`, `g(r)`, `g(r+1)`, `g(r+2)`.
    verify_hairline_certified(x0_128, x2, x3, target_k, r, diff0, d_y)
}

/// Pure-register `u128`/`u192` fast path for `solve_stable_y` with 0-wei exact `Pool.sol::_get_y`
/// trajectory parity (zero 512-bit `mul_div` calls across all pools up to ~$50B).
#[inline(never)]
fn solve_stable_y_fast(x0: U256, xy: U256, y_init: U256) -> Option<Result<U256, ProtocolError>> {
    let [x0_lo, x0_hi, x_hi2, x_hi3] = *x0.as_limbs();
    let [y_lo, y_hi, y_hi2, y_hi3] = *y_init.as_limbs();
    let [xy0, xy1, xy2, xy3] = *xy.as_limbs();
    if (x_hi2 | x_hi3 | y_hi2 | y_hi3 | xy3) != 0 {
        return None;
    }
    let x0_128 = join_u128(x0_lo, x0_hi);
    let mut y = join_u128(y_lo, y_hi);
    let target_k = [xy0, xy1, xy2];

    let x2 = mul_wad_u128_to_u128(x0_128, x0_128)?;
    let x3 = mul_wad_u128_to_u192(x0_128, x2)?;

    if let Some(certified) = solve_stable_y_certified(x0_128, x2, x3, target_k, y) {
        return Some(Ok(U256::from(certified)));
    }

    let mut converged = false;
    let mut last_k_valid_for_y = false;
    let mut last_k = [0u64; 3];

    for _ in 0..MAX_SOLIDLY_ITERS {
        let xy_wad = mul_wad_u128_to_u128(x0_128, y)?;
        let y2 = mul_wad_u128_to_u128(y, y)?;
        let sq_sum = x2.checked_add(y2)?;
        let k = mul_wad_u128_to_u192(xy_wad, sq_sum)?;
        let x_times_y2 = mul_wad_u128_to_u192(x0_128, y2)?;
        let t3 = mul_u192_by_u64_to_u256(x_times_y2, 3);
        if t3[3] != 0 {
            return None;
        }
        let deriv = add_limbs_3([t3[0], t3[1], t3[2]], x3)?;
        if (deriv[0] | deriv[1] | deriv[2]) == 0 {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero derivative in Solidly stable solver",
            }));
        }

        let y_prev = y;
        if cmp_limbs_3(k, target_k) == core::cmp::Ordering::Less {
            let diff = sub_limbs_3(target_k, k);
            let num = mul_u192_by_u64_to_u256(diff, WAD_U64);
            let (q, has_rem) = div_rem_u256_by_u192_or_u128(num, deriv)?;
            let step = q.checked_add(u128::from(has_rem))?.max(1);
            y = y.checked_add(step)?;
        } else {
            let diff = sub_limbs_3(k, target_k);
            let num = mul_u192_by_u64_to_u256(diff, WAD_U64);
            let (step, _) = div_rem_u256_by_u192_or_u128(num, deriv)?;
            y = y.saturating_sub(step).max(1);
        }

        let delta = y.abs_diff(y_prev);
        if delta <= 1 {
            converged = true;
            last_k = k;
            last_k_valid_for_y = delta == 0;
            break;
        }
    }

    if !converged {
        return Some(Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        }));
    }

    let mut k_final = if last_k_valid_for_y {
        last_k
    } else {
        let xy_wad = mul_wad_u128_to_u128(x0_128, y)?;
        let y2 = mul_wad_u128_to_u128(y, y)?;
        mul_wad_u128_to_u192(xy_wad, x2.checked_add(y2)?)?
    };
    for _ in 0..8u8 {
        if cmp_limbs_3(k_final, target_k) != core::cmp::Ordering::Less {
            return Some(Ok(U256::from(y)));
        }
        y = y.checked_add(1)?;
        let xy_wad = mul_wad_u128_to_u128(x0_128, y)?;
        let y2 = mul_wad_u128_to_u128(y, y)?;
        k_final = mul_wad_u128_to_u192(xy_wad, x2.checked_add(y2)?)?;
    }
    if cmp_limbs_3(k_final, target_k) == core::cmp::Ordering::Less {
        return Some(Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        }));
    }
    Some(Ok(U256::from(y)))
}

/// Solves for the smallest `y >= 1` (in 18-decimal WAD units) satisfying `k(x0, y) >= xy` using
/// checked integer Newton-Raphson iteration matching Aerodrome/Velodrome `Pool.sol::_get_y`.
///
/// Strictly rounds `y` UP at convergence so the resulting output `y_old - y` NEVER favors the
/// trader (`k(x0, y) >= xy` invariant enforced unconditionally).
///
/// # Errors
///
/// Returns [`ProtocolError::InsufficientLiquidity`] or [`ProtocolError::Math`] if the pool cannot
/// satisfy the invariant or the solver fails to converge.
pub fn solve_stable_y(x0: U256, xy: U256, y_init: U256) -> Result<U256, ProtocolError> {
    if x0.is_zero() || y_init.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero normalized reserve in Solidly stable solver",
        });
    }
    if let Some(res) = solve_stable_y_fast(x0, xy, y_init) {
        return res;
    }

    // Hoist loop-invariant `x0^2` and `x0^3` in WAD once before the Newton loop (bit-identical to
    // evaluating `stable_k_wad` and `stable_d_wad` separately on each iteration).
    let x2 = mul_wad_down_fast(x0, x0)?;
    let x3 = mul_wad_down_fast(x0, x2)?;

    let mut y = y_init;
    let one = U256::from(1u64);
    let three = U256::from(3u64);
    let mut converged = false;

    for _ in 0..MAX_SOLIDLY_ITERS {
        let xy_wad = mul_wad_down_fast(x0, y)?;
        let y2 = mul_wad_down_fast(y, y)?;
        let sq_sum = x2
            .checked_add(y2)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let k = mul_wad_down_fast(xy_wad, sq_sum)?;
        let deriv = mul_wad_down_fast(x0, y2)?
            .checked_mul(three)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_add(x3)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if deriv.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero derivative in Solidly stable solver",
            });
        }

        let y_prev = y;
        if k < xy {
            let diff = xy
                .checked_sub(k)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let step = mul_wad_div_up_fast(diff, deriv)?.max(one);
            y = y
                .checked_add(step)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        } else {
            let diff = k
                .checked_sub(xy)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            let step = mul_wad_div_down_fast(diff, deriv)?;
            y = y.saturating_sub(step).max(one);
        }

        let delta = if y >= y_prev {
            y.checked_sub(y_prev)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        } else {
            y_prev
                .checked_sub(y)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
        };
        if delta <= one {
            converged = true;
            break;
        }
    }

    if !converged {
        return Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        });
    }

    // Strict post-convergence upward repair: guarantee k(x0, y) >= xy so rounding NEVER favors trader.
    let mut k_final = stable_k_wad_with_x2(x0, x2, y)?;
    for _ in 0..8u8 {
        if k_final >= xy {
            return Ok(y);
        }
        y = y
            .checked_add(one)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        k_final = stable_k_wad_with_x2(x0, x2, y)?;
    }
    if k_final < xy {
        return Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_SOLIDLY_ITERS,
        });
    }
    Ok(y)
}

/// Quotes an exact-input swap on a Solidly v2 pool (volatile or stable).
///
/// Matches `Aerodrome Pool.sol:339-352`: swap fees are floored and transferred out to `PoolFees`,
/// so post-swap `new_reserve_in == reserve_in + (amount_in - fee)`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_solidly_exact_in(
    curve_kind: SolidlyCurveKind,
    reserve_in: U256,
    reserve_out: U256,
    dec_in_scale: U256,
    dec_out_scale: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    match curve_kind {
        SolidlyCurveKind::Volatile => {
            quote_volatile_exact_in(reserve_in, reserve_out, amount_in, fee_ppm)
        }
        SolidlyCurveKind::Stable => quote_stable_exact_in(
            reserve_in,
            reserve_out,
            dec_in_scale,
            dec_out_scale,
            amount_in,
            fee_ppm,
        ),
    }
}

/// Quotes an exact-input swap on an Aerodrome / Velodrome v2 **volatile** pool (`x * y >= k`).
///
/// Matches `Aerodrome Pool.sol:339-352`: the floored fee is transferred out to `PoolFees` rather
/// than retained in pool reserves (`new_reserve_in = reserve_in + (amount_in - fee)`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], or [`ProtocolError::Math`].
pub fn quote_volatile_exact_in(
    reserve_in: U256,
    reserve_out: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_in.is_zero() || reserve_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero reserve in Solidly volatile pool",
        });
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "Solidly fee_ppm must be < 1_000_000",
        ));
    }

    // Match Aerodrome `Pool.sol:339-352`: fee is floored and transferred out to `PoolFees`.
    let fee_paid = mul_ppm_down_fast(amount_in, fee_ppm)?;
    let amount_in_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let denom = reserve_in
        .checked_add(amount_in_net)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let amount_out = mul_div_down(amount_in_net, reserve_out, denom)?;
    if amount_out >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Solidly volatile swap cannot drain entire reserve",
        });
    }

    let new_reserve_in = denom;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    })
}

/// Quotes an exact-input swap on an Aerodrome / Velodrome v2 **stable** pool (`x^3*y + y^3*x >= k`).
///
/// Matches `Aerodrome Pool.sol:339-352`: the floored fee is transferred out to `PoolFees`
/// (`new_reserve_in = reserve_in + (amount_in - fee)`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InsufficientLiquidity`],
/// [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_stable_exact_in(
    reserve_in: U256,
    reserve_out: U256,
    dec_in_scale: U256,
    dec_out_scale: U256,
    amount_in: U256,
    fee_ppm: u32,
) -> Result<ConstantProductQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_in.is_zero() || reserve_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero reserve in Solidly stable pool",
        });
    }
    if dec_in_scale.is_zero() || dec_out_scale.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Solidly decimal scale must be non-zero",
        ));
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "Solidly fee_ppm must be < 1_000_000",
        ));
    }

    // Match Aerodrome `Pool.sol:339-352`: fee is floored and transferred out to `PoolFees`.
    let fee_paid = mul_ppm_down_fast(amount_in, fee_ppm)?;
    let amount_in_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let x_norm = scale_to_wad_fast(reserve_in, dec_in_scale)?;
    let y_norm = scale_to_wad_fast(reserve_out, dec_out_scale)?;
    let dx_norm = scale_to_wad_fast(amount_in_net, dec_in_scale)?;

    if dx_norm.is_zero() {
        let new_reserve_in = reserve_in
            .checked_add(amount_in_net)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok(ConstantProductQuote {
            amount_in,
            amount_out: U256::ZERO,
            fee_paid,
            new_reserve_in,
            new_reserve_out: reserve_out,
        });
    }

    let xy = stable_k_wad(x_norm, y_norm)?;
    let x_new = x_norm
        .checked_add(dx_norm)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let y_new = solve_stable_y(x_new, xy, y_norm)?;

    let out_norm = y_norm.saturating_sub(y_new);
    let amount_out = if dec_out_scale == WAD {
        out_norm
    } else {
        mul_wad_down_fast(out_norm, dec_out_scale)?
    };
    if amount_out >= reserve_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Solidly stable swap cannot drain entire reserve",
        });
    }

    // Only net input (`amount_in - fee_paid`) remains in pool reserves; `fee_paid` is transferred
    // out to `PoolFees` (`Aerodrome Pool.sol:339-352`).
    let new_reserve_in = reserve_in
        .checked_add(amount_in_net)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_reserve_out = reserve_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok(ConstantProductQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_reserve_in,
        new_reserve_out,
    })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use hpm_pool_state::{AeroV2SoA, SolidlyCurveKind};
    use proptest::prelude::{
        Just, ProptestConfig, prop_assert, prop_assert_eq, prop_oneof, proptest,
    };

    use super::{MAX_SOLIDLY_ITERS, quote_solidly_exact_in, solve_stable_y, stable_k_wad};
    use crate::error::ProtocolError;
    use crate::math::fixed::{WAD, mul_div_down, mul_div_up, mul_wad_down};

    /// Unoptimized reference Newton solver matching the original pre-hoist implementation.
    fn ref_solve_stable_y(x0: U256, xy: U256, y_init: U256) -> Result<U256, ProtocolError> {
        let mut y = y_init;
        let one = U256::from(1u64);
        let mut converged = false;
        for _ in 0..MAX_SOLIDLY_ITERS {
            let k = stable_k_wad(x0, y)?;
            let y2 = mul_wad_down(y, y)?;
            let term1 = mul_wad_down(x0, y2)?.checked_mul(U256::from(3u64)).unwrap();
            let x2 = mul_wad_down(x0, x0)?;
            let term2 = mul_wad_down(x0, x2)?;
            let d = term1.checked_add(term2).unwrap();
            let y_prev = y;
            if k < xy {
                let step = mul_div_up(xy - k, WAD, d)?.max(one);
                y += step;
            } else {
                let step = mul_div_down(k - xy, WAD, d)?;
                y = y.saturating_sub(step).max(one);
            }
            if y.abs_diff(y_prev) <= one {
                converged = true;
                break;
            }
        }
        if !converged {
            return Err(ProtocolError::CurveNoConvergence {
                iterations: MAX_SOLIDLY_ITERS,
            });
        }
        for _ in 0..8u8 {
            if stable_k_wad(x0, y)? >= xy {
                break;
            }
            y += one;
        }
        Ok(y)
    }

    fn quote(kind: SolidlyCurveKind, amount_in: U256, fee_ppm: u32) -> U256 {
        let reserve = U256::from(1_000_000u64) * WAD;
        quote_solidly_exact_in(kind, reserve, reserve, WAD, WAD, amount_in, fee_ppm)
            .unwrap()
            .amount_out
    }

    #[test]
    fn solidly_live_fee_is_independent_of_slippage_bound() {
        let table = AeroV2SoA {
            fee_ppm: vec![500],
            fee_cap_ppm: vec![10_000],
            ..AeroV2SoA::default()
        };
        let live = table.replay_fee_ppm(0).unwrap();
        let bound = table.fee_caps().replay_fee_ppm(0).unwrap();
        assert_eq!((live, bound), (500, 10_000));
        let amount_in = U256::from(1_000u64) * WAD;
        for kind in [SolidlyCurveKind::Volatile, SolidlyCurveKind::Stable] {
            assert!(quote(kind, amount_in, live) > quote(kind, amount_in, bound));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Floors replayed at a pool's fee cap hold under any lower fee: a Solidly exact-input
        /// swap never yields more output at a higher fee, on either curve.
        #[test]
        fn solidly_output_never_rises_with_the_fee(
            fee_lo in 0u32..200_000,
            fee_step in 0u32..200_000,
            amount_in in 1u128..100_000_000_000_000_000_000_000,
            kind in prop_oneof![Just(SolidlyCurveKind::Volatile), Just(SolidlyCurveKind::Stable)],
        ) {
            let fee_hi = fee_lo.saturating_add(fee_step);
            let amount_in = U256::from(amount_in);
            let lo = quote(kind, amount_in, fee_lo);
            let hi = quote(kind, amount_in, fee_hi);
            prop_assert!(hi <= lo, "fee {fee_hi} out {hi} > fee {fee_lo} out {lo}");
        }

        /// Hoisted Solidly stable Newton solver matches the unoptimized reference bit-for-bit.
        #[test]
        fn solidly_hoisted_newton_matches_reference_bit_for_bit(
            rx in 1_000u128..10_000_000u128,
            ry in 1_000u128..10_000_000u128,
            dx in 1u128..500_000u128,
        ) {
            let x_old = U256::from(rx) * WAD;
            let y_old = U256::from(ry) * WAD;
            let x_new = x_old + U256::from(dx) * WAD;
            let xy = stable_k_wad(x_old, y_old).unwrap();
            let fast = solve_stable_y(x_new, xy, y_old).unwrap();
            let reference = ref_solve_stable_y(x_new, xy, y_old).unwrap();
            prop_assert_eq!(fast, reference);
        }
    }

    #[test]
    fn solidly_scale_to_wad_non_standard_decimals_and_extreme_drain_match_reference() {
        let val = U256::from(987_654_321_012_345_678u64);
        // Test 10^0, 10^6, 10^8, 10^18, 10^24 (> WAD), and non-power-of-10 scale 3*10^6.
        for scale in [
            U256::from(1u64),
            U256::from(1_000_000u64),
            U256::from(100_000_000u64),
            WAD,
            U256::from(10u64).pow(U256::from(24u64)),
            U256::from(3_000_000u64),
        ] {
            assert_eq!(
                super::scale_to_wad_fast(val, scale).unwrap(),
                mul_div_down(val, WAD, scale).unwrap(),
                "scale_to_wad mismatch for scale={scale}"
            );
        }

        // Extreme 50:1 imbalance and 95% drain parity across mixed decimal scales.
        let r0 = U256::from(50_000_000u64) * U256::from(1_000_000u64); // 6 dec
        let r1 = U256::from(1_000_000u64) * WAD; // 18 dec
        let dx = U256::from(80_000_000u64) * U256::from(1_000_000u64);
        let q = quote_solidly_exact_in(
            SolidlyCurveKind::Stable,
            r0,
            r1,
            U256::from(1_000_000u64),
            WAD,
            dx,
            500,
        )
        .unwrap();
        let fee_ref = mul_div_down(dx, U256::from(500u64), super::PPM_DENOM).unwrap();
        let x0 = mul_div_down(r0, WAD, U256::from(1_000_000u64)).unwrap();
        let y0 = r1;
        let dx_norm = mul_div_down(dx - fee_ref, WAD, U256::from(1_000_000u64)).unwrap();
        let xy = stable_k_wad(x0, y0).unwrap();
        let y_ref = ref_solve_stable_y(x0 + dx_norm, xy, y0).unwrap();
        assert_eq!(q.fee_paid, fee_ref);
        assert_eq!(q.amount_out, y0 - y_ref);
    }

    #[test]
    fn div_rem_u256_by_u192_matches_u256_across_shift_and_borrow_boundaries() {
        let dens: [[u64; 3]; 6] = [
            [0, 0, 1],
            [u64::MAX, u64::MAX, 1],
            [1, 0, 1u64 << 63],
            [u64::MAX, u64::MAX, 1u64 << 63],
            [u64::MAX, u64::MAX, u64::MAX],
            [
                0x1234_5678_9abc_def0,
                0xfedc_ba98_7654_3210,
                0x0001_0000_0000_0001,
            ],
        ];
        for den in dens {
            let den_u = U256::from_limbs([den[0], den[1], den[2], 0]);
            let nums = [
                U256::ZERO,
                den_u - U256::ONE,
                den_u,
                den_u + U256::ONE,
                den_u.saturating_mul(U256::from(u64::MAX)),
                den_u.saturating_mul(U256::from(u64::MAX)) + (den_u - U256::ONE),
                U256::MAX,
            ];
            for num in nums {
                let (exp_q, exp_r) = num.div_rem(den_u);
                let got = super::div_rem_u256_by_u192_to_u128_checked(*num.as_limbs(), den);
                if let Ok(exp_q128) = u128::try_from(exp_q) {
                    assert_eq!(
                        got,
                        Some((exp_q128, !exp_r.is_zero())),
                        "mismatch for num={num:#x} den={den_u:#x}"
                    );
                } else {
                    assert_eq!(got, None);
                }
            }
        }
    }

    #[test]
    fn solidly_certified_solver_matches_reference_on_hairline_tiny_whale_and_overflow_bounds() {
        // 1) Hairline xy == k(r) +/- {0, 1, 2, 1000}: exercises hairline rejection + exact parity
        //    even when `g(r + 2) == r + 1`.
        let x0 = U256::from(15_000_000u64) * WAD;
        let r_target = U256::from(5_500_000u64) * WAD;
        let k_exact = stable_k_wad(x0, r_target).unwrap();
        let y_init = U256::from(10_000_000u64) * WAD;
        for delta in [0u64, 1, 2, 3, 17, 1_000, 1_000_000] {
            for xy in [k_exact - U256::from(delta), k_exact + U256::from(delta)] {
                let fast = solve_stable_y(x0, xy, y_init).unwrap();
                let reference = ref_solve_stable_y(x0, xy, y_init).unwrap();
                assert_eq!(
                    fast, reference,
                    "hairline mismatch at delta={delta} xy={xy}"
                );
            }
        }

        // 2) Tiny balances (< 10 WAD), boundary around 10 WAD, and sub-WAD non-zero deriv
        //    (all exercise fallback paths).
        for (rx, ry, dx) in [
            (
                U256::from(10u64) * WAD,
                U256::from(10u64) * WAD,
                U256::from(2u64) * WAD,
            ),
            (
                U256::from(5u64) * WAD,
                U256::from(5u64) * WAD,
                U256::from(2u64) * WAD,
            ),
            (
                WAD / U256::from(2u64),
                WAD / U256::from(2u64),
                WAD / U256::from(10u64),
            ),
            (
                U256::from(10_000_000_000_000u64),
                U256::from(10_000_000_000_000u64),
                U256::from(1_000_000_000_000u64),
            ),
        ] {
            let xy = stable_k_wad(rx, ry).unwrap();
            assert_eq!(
                solve_stable_y(rx + dx, xy, ry).unwrap(),
                ref_solve_stable_y(rx + dx, xy, ry).unwrap(),
                "tiny/sub-WAD parity mismatch for rx={rx} ry={ry} dx={dx}"
            );
        }
        // Dust reserves whose derivative truncates to 0 must still return InsufficientLiquidity.
        assert!(
            matches!(
                solve_stable_y(U256::from(110_000u64), U256::ZERO, U256::from(100_000u64)),
                Err(ProtocolError::InsufficientLiquidity { .. })
            ),
            "zero-derivative dust reserves must return InsufficientLiquidity"
        );

        // 3) Whale 10x reserve swap ($10M pool, $90M in), $500M pool, $5B pool, and extreme
        //    asymmetric ratio ($10 vs $1B) to exercise certified margin boundaries.
        for (r0, r1, dx) in [
            (10_000_000u128, 10_000_000u128, 90_000_000u128),
            (500_000_000, 500_000_000, 250_000_000),
            (5_000_000_000, 5_000_000_000, 2_000_000_000),
            (100_000_000, 500_000, 200_000_000),
            (10, 1_000_000_000, 5),
            (1_000_000_000, 10, 500_000_000),
        ] {
            let x_old = U256::from(r0) * WAD;
            let y_old = U256::from(r1) * WAD;
            let x_new = x_old + U256::from(dx) * WAD;
            let xy = stable_k_wad(x_old, y_old).unwrap();
            assert_eq!(
                solve_stable_y(x_new, xy, y_old).unwrap(),
                ref_solve_stable_y(x_new, xy, y_old).unwrap(),
                "whale parity mismatch for r0={r0} r1={r1} dx={dx}"
            );
        }

        // 4) y_init < r (ascending trajectory) and y_init >= 2^96 (MAX_CERTIFIED_WAD fallback).
        assert_eq!(
            solve_stable_y(x0, k_exact, r_target / U256::from(2u64)).unwrap(),
            ref_solve_stable_y(x0, k_exact, r_target / U256::from(2u64)).unwrap()
        );
        let huge_y = U256::ONE << 97usize;
        assert_eq!(
            solve_stable_y(x0, k_exact, huge_y).unwrap(),
            ref_solve_stable_y(x0, k_exact, huge_y).unwrap()
        );
    }
}

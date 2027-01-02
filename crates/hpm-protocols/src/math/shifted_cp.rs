//! Exact `U256`/`U512` shifted and virtual-reserve constant-product AMM kernel.
//!
//! Models `(real_r0 + virtual_r0) * (real_r1 + virtual_r1) = k` with strict real-reserve output
//! cap (`amount_out < real_r_out`) and directional asymmetric fees (`fee_ppm_01`, `fee_ppm_10`).
//!
//! Includes native order and dual-curve pricing for Carbon `DeFi` and Fluid DEX T1.
//! Shifted CP pricing serves `KyberSwap` DMM, `SmarDex`, Bancor v3, and Balancer v3 `ReClamm`.

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::{CarbonOrder, FluidDualCurve, ShiftedFlavor, U256Bytes};

use crate::error::ProtocolError;
use crate::math::clmm::SwapDirection;
use crate::math::fixed::{
    PPM_DENOM, WAD, WAD_U512, mul_div_down, mul_div_u512, mul_div_up, u256_to_u512, u512_to_u256,
};

const POW10_U64: [u64; 20] = [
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
];

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const PPM_U64: u64 = 1_000_000;
const FLUID_RETAINED_DENOM_U64: u64 = 100_000_000;

/// Midpoint 8-bit reciprocal square-root LUT: `round((1 / sqrt((i + 64.5) / 256)) * 2^14)` for
/// `i in 0..192`. Feeds a 3-step division-free Q2.62 Newton-Raphson `rsqrt` (`<= 2^-59` rel err).
const RSQRT_U16_LUT: [u16; 192] = [
    32641, 32391, 32146, 31907, 31673, 31445, 31221, 31002, 30787, 30577, 30371, 30169, 29972,
    29778, 29587, 29401, 29217, 29038, 28861, 28688, 28518, 28350, 28186, 28024, 27866, 27709,
    27556, 27405, 27256, 27110, 26966, 26825, 26686, 26548, 26413, 26280, 26149, 26020, 25893,
    25767, 25644, 25522, 25402, 25283, 25167, 25051, 24938, 24826, 24715, 24606, 24498, 24392,
    24287, 24184, 24081, 23980, 23881, 23782, 23685, 23589, 23494, 23400, 23307, 23216, 23125,
    23036, 22947, 22860, 22774, 22688, 22604, 22520, 22437, 22356, 22275, 22195, 22116, 22037,
    21960, 21883, 21808, 21732, 21658, 21585, 21512, 21440, 21368, 21298, 21228, 21159, 21090,
    21022, 20955, 20888, 20822, 20757, 20692, 20628, 20564, 20501, 20439, 20377, 20316, 20255,
    20195, 20135, 20076, 20017, 19959, 19902, 19845, 19788, 19732, 19676, 19621, 19566, 19512,
    19458, 19405, 19352, 19299, 19247, 19196, 19144, 19093, 19043, 18993, 18943, 18894, 18845,
    18797, 18749, 18701, 18653, 18606, 18560, 18513, 18467, 18422, 18376, 18331, 18287, 18242,
    18198, 18155, 18111, 18068, 18025, 17983, 17941, 17899, 17857, 17816, 17775, 17734, 17694,
    17654, 17614, 17574, 17535, 17496, 17457, 17418, 17380, 17342, 17304, 17267, 17229, 17192,
    17155, 17119, 17082, 17046, 17010, 16974, 16939, 16904, 16869, 16834, 16799, 16765, 16731,
    16697, 16663, 16629, 16596, 16563, 16530, 16497, 16465, 16432, 16400,
];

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

#[inline]
fn join_u128(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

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

#[expect(
    clippy::inline_always,
    reason = "single-instruction reciprocal approximation in hot division path"
)]
#[inline(always)]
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
    reason = "eliminates out-of-line call overhead in 2-limb and 3-limb division steps"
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
    reason = "eliminates 24-byte x86-64 sret stack round-trips in hot constant-product division"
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
const fn shl_limbs_4_any([l0, l1, l2, l3]: [u64; 4], shift: u32) -> [u64; 4] {
    let words = shift >> 6;
    let bits = shift & 63;
    let [w0, w1, w2, w3] = match words {
        0 => [l0, l1, l2, l3],
        1 => [0, l0, l1, l2],
        2 => [0, 0, l0, l1],
        _ => [0, 0, 0, l0],
    };
    if bits == 0 {
        return [w0, w1, w2, w3];
    }
    let inv = 64u32.wrapping_sub(bits);
    [
        w0.wrapping_shl(bits),
        w1.wrapping_shl(bits) | w0.wrapping_shr(inv),
        w2.wrapping_shl(bits) | w1.wrapping_shr(inv),
        w3.wrapping_shl(bits) | w2.wrapping_shr(inv),
    ]
}

#[expect(
    clippy::inline_always,
    reason = "eliminates 32-byte sret stack round-trips in hot constant-product math"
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

#[expect(
    clippy::inline_always,
    reason = "eliminates 24-byte sret stack round-trip in u128*u64 fee/scale products"
)]
#[inline(always)]
fn mul_u128_by_u64_to_u192(lhs: u128, rhs: u64) -> [u64; 3] {
    let (a0, a1) = split_u128(lhs);
    let (p0, c0) = split_u128(u128::from(a0).wrapping_mul(u128::from(rhs)));
    let (p1, p2) = split_u128(
        u128::from(a1)
            .wrapping_mul(u128::from(rhs))
            .wrapping_add(u128::from(c0)),
    );
    [p0, p1, p2]
}

#[expect(
    clippy::inline_always,
    reason = "eliminates 40-byte Option<[u64; 4]> sret stack round-trip in Fluid routing"
)]
#[inline(always)]
fn sub_limbs_4(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let (r0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (r1, b1b) = t1.overflowing_sub(u64::from(b0));
    let (t2, b2a) = a[2].overflowing_sub(b[2]);
    let (r2, b2b) = t2.overflowing_sub(u64::from(b1a || b1b));
    let (t3, b3a) = a[3].overflowing_sub(b[3]);
    let (r3, b3b) = t3.overflowing_sub(u64::from(b2a || b2b));
    (!(b3a || b3b)).then_some([r0, r1, r2, r3])
}

#[inline]
fn cmp_limbs_4(a: [u64; 4], b: [u64; 4]) -> core::cmp::Ordering {
    a[3].cmp(&b[3])
        .then_with(|| a[2].cmp(&b[2]))
        .then_with(|| a[1].cmp(&b[1]))
        .then_with(|| a[0].cmp(&b[0]))
}

#[derive(Clone, Copy, Debug)]
struct Recip64 {
    d_norm: u64,
    v: u64,
    shift: u32,
}

const RECIP_100: Recip64 = Recip64 {
    shift: 57,
    d_norm: 0xc800_0000_0000_0000,
    v: 0x47ae_147a_e147_ae14,
};
const RECIP_10_000: Recip64 = Recip64 {
    shift: 50,
    d_norm: 0x9c40_0000_0000_0000,
    v: 0xa36e_2eb1_c432_ca57,
};
const RECIP_PPM: Recip64 = Recip64 {
    shift: 44,
    d_norm: 0xf424_0000_0000_0000,
    v: 0x0c6f_7a0b_5ed8_d36b,
};
const RECIP_1E8: Recip64 = Recip64 {
    shift: 37,
    d_norm: 0xbebc_2000_0000_0000,
    v: 0x5798_ee23_08c3_9df9,
};
const RECIP_WAD: Recip64 = Recip64 {
    shift: 4,
    d_norm: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
};

impl Recip64 {
    #[inline]
    fn new(d: u64) -> Self {
        match d {
            100 => RECIP_100,
            10_000 => RECIP_10_000,
            PPM_U64 => RECIP_PPM,
            FLUID_RETAINED_DENOM_U64 => RECIP_1E8,
            WAD_U64 => RECIP_WAD,
            _ => {
                let shift = d.leading_zeros();
                let d_norm = d.wrapping_shl(shift);
                Self {
                    d_norm,
                    v: reciprocal_2by1(d_norm),
                    shift,
                }
            }
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "eliminates 24-byte (u128, bool) sret stack spill across fee/scale hot paths"
    )]
    #[inline(always)]
    fn div_rem_u128(self, n: u128) -> (u128, bool) {
        let (l0, l1) = split_u128(n);
        let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
        let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
            (0, u1)
        } else {
            udiv_2by1_norm(u2, u1, self.d_norm, self.v)
        };
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        (join_u128(q0, q1), r0 != 0)
    }

    #[expect(
        clippy::inline_always,
        reason = "returns 16-byte u128 in rax:rdx with zero sret overhead"
    )]
    #[inline(always)]
    fn div_u128(self, n: u128) -> u128 {
        let (l0, l1) = split_u128(n);
        let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
        let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
            (0, u1)
        } else {
            udiv_2by1_norm(u2, u1, self.d_norm, self.v)
        };
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        join_u128(q0, q1)
    }

    #[expect(
        clippy::inline_always,
        reason = "avoids 24-byte sret round-trip for (u128, bool) in Fluid and ReClamm fee scaling"
    )]
    #[inline(always)]
    fn div_rem_u192_to_u128(self, l0: u64, l1: u64, l2: u64) -> (u128, bool) {
        let [u0, u1, u2, u3, _] = shl_limbs_4([l0, l1, l2, 0], self.shift);
        let (_, r2) = if u3 == 0 && u2 < self.d_norm {
            (0, u2)
        } else {
            udiv_2by1_norm(u3, u2, self.d_norm, self.v)
        };
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        (join_u128(q0, q1), r0 != 0)
    }

    #[expect(
        clippy::inline_always,
        reason = "returns 16-byte u128 in rax:rdx without sret overhead"
    )]
    #[inline(always)]
    fn div_u192_to_u128(self, l0: u64, l1: u64, l2: u64) -> u128 {
        self.div_rem_u192_to_u128(l0, l1, l2).0
    }

    #[inline]
    fn div_u256(self, limbs: [u64; 4]) -> [u64; 4] {
        let [l0, l1, l2, l3] = limbs;
        if (l2 | l3) == 0 {
            let (q, _) = self.div_rem_u128(join_u128(l0, l1));
            let (q0, q1) = split_u128(q);
            return [q0, q1, 0, 0];
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        let (q3, r3) = if u4 == 0 && u3 < self.d_norm {
            (0, u3)
        } else {
            udiv_2by1_norm(u4, u3, self.d_norm, self.v)
        };
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.d_norm, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        [q0, q1, q2, q3]
    }
}

#[derive(Clone, Copy, Debug)]
struct Recip128 {
    d1: u64,
    d0: u64,
    v: u64,
    shift: u32,
}

impl Recip128 {
    #[expect(
        clippy::inline_always,
        reason = "eliminates 32-byte Recip128 sret stack copy in single-shot AMM swap division"
    )]
    #[inline(always)]
    fn new(raw: u128) -> Self {
        let shift = raw.leading_zeros();
        let norm = raw.wrapping_shl(shift);
        let (d0, d1) = split_u128(norm);
        Self {
            d1,
            d0,
            v: reciprocal_2by1(d1),
            shift,
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "avoids 24-byte Option<(u128, bool)> sret round-trip in hot AMM division"
    )]
    #[inline(always)]
    fn div_rem_u256_to_u128_checked(self, limbs: [u64; 4]) -> Option<(u128, bool)> {
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        if u4 != 0 || u3 > self.d1 || (u3 == self.d1 && u2 >= self.d0) {
            return None;
        }
        let (q1, r1, r0) = if u3 == 0 && (u2 < self.d1 || (u2 == self.d1 && u1 < self.d0)) {
            if u2 == 0 && (u1 < self.d1 || (u1 == self.d1 && u0 < self.d0)) {
                return Some((0, (u0 | u1) != 0));
            }
            (0, u2, u1)
        } else {
            let (q, rem) = udiv_3by2_norm(u3, u2, u1, self.d1, self.d0, self.v);
            let (lo, hi) = split_u128(rem);
            (q, hi, lo)
        };
        let (q0, rem0) = udiv_3by2_norm(r1, r0, u0, self.d1, self.d0, self.v);
        Some((join_u128(q0, q1), rem0 != 0))
    }
}

#[expect(
    clippy::inline_always,
    reason = "eliminates Option<(u128, bool)> sret overhead across mul_div fast paths"
)]
#[inline(always)]
fn div_rem_u256_by_u128_to_u128_checked(limbs: [u64; 4], den: u128) -> Option<(u128, bool)> {
    let (d0, d1) = split_u128(den);
    if d1 == 0 {
        if d0 == 0 || limbs[3] != 0 || limbs[2] >= d0 {
            return None;
        }
        if d0 == 1 {
            return Some((join_u128(limbs[0], limbs[1]), false));
        }
        if limbs[2] == 0 && limbs[1] == 0 {
            let q = limbs[0] / d0;
            return Some((u128::from(q), !limbs[0].is_multiple_of(d0)));
        }
        return Some(Recip64::new(d0).div_rem_u192_to_u128(limbs[0], limbs[1], limbs[2]));
    }
    if limbs[2] == 0 && limbs[3] == 0 {
        let num = join_u128(limbs[0], limbs[1]);
        if num < den {
            return Some((0, num != 0));
        }
    }
    Recip128::new(den).div_rem_u256_to_u128_checked(limbs)
}

/// Exact `floor(a * b / d)` when `a < 2^128` and `b <= d` using precomputed `Recip64`.
#[inline]
fn mul_div_by_const_u64_down(
    a: U256,
    b: u64,
    d: u64,
    recip: Recip64,
) -> Result<U256, ProtocolError> {
    if b == 0 || a.is_zero() {
        return Ok(U256::ZERO);
    }
    if b == d {
        return Ok(a);
    }
    let [a0, a1, a2, a3] = *a.as_limbs();
    if (a2 | a3) == 0 && b < d {
        let [p0, p1, p2] = mul_u128_by_u64_to_u192(join_u128(a0, a1), b);
        let q = if p2 == 0 {
            recip.div_rem_u128(join_u128(p0, p1)).0
        } else {
            recip.div_u192_to_u128(p0, p1, p2)
        };
        return Ok(U256::from(q));
    }
    mul_div_down(a, U256::from(b), U256::from(d))
}

/// Exact `ceil(a * b / d)` when `a < 2^128` and `b <= d` using precomputed `Recip64`.
#[inline]
fn mul_div_by_const_u64_up(a: U256, b: u64, d: u64, recip: Recip64) -> Result<U256, ProtocolError> {
    if b == 0 || a.is_zero() {
        return Ok(U256::ZERO);
    }
    if b == d {
        return Ok(a);
    }
    let [a0, a1, a2, a3] = *a.as_limbs();
    if (a2 | a3) == 0 && b < d {
        let [p0, p1, p2] = mul_u128_by_u64_to_u192(join_u128(a0, a1), b);
        let (q, rem) = if p2 == 0 {
            recip.div_rem_u128(join_u128(p0, p1))
        } else {
            recip.div_rem_u192_to_u128(p0, p1, p2)
        };
        return Ok(U256::from(q.wrapping_add(u128::from(rem))));
    }
    mul_div_up(a, U256::from(b), U256::from(d))
}

#[inline]
fn u256_bytes_to_u128(raw: U256Bytes) -> Option<u128> {
    let [hi, lo] = raw.0.as_chunks::<16>().0 else {
        return None;
    };
    (u128::from_be_bytes(*hi) == 0).then(|| u128::from_be_bytes(*lo))
}

#[inline]
fn u128_to_u256_bytes(value: u128) -> U256Bytes {
    let mut buf = [0u8; 32];
    if let Some(tail) = buf.get_mut(16..32) {
        tail.copy_from_slice(&value.to_be_bytes());
    }
    U256Bytes(buf)
}

#[inline]
fn u256_to_u128_fast(value: U256) -> Option<u128> {
    let [l0, l1, l2, l3] = *value.as_limbs();
    ((l2 | l3) == 0).then(|| join_u128(l0, l1))
}

/// Exact `floor(limbs / den)` returning `u128` directly in registers when the caller guarantees
/// `limbs / den < 2^128` and `den != 0`.
#[inline]
fn div_u256_by_u128_exact(limbs: [u64; 4], den: u128) -> u128 {
    let (d0, d1) = split_u128(den);
    if d1 == 0 {
        if d0 == 1 {
            return join_u128(limbs[0], limbs[1]);
        }
        if limbs[2] == 0 && limbs[1] == 0 {
            return u128::from(limbs[0] / d0);
        }
        return Recip64::new(d0).div_u192_to_u128(limbs[0], limbs[1], limbs[2]);
    }
    if (limbs[2] | limbs[3]) == 0 {
        let num = join_u128(limbs[0], limbs[1]);
        if num < den {
            return 0;
        }
        let r = Recip128::new(den);
        let [u0, u1, u2, _, _] = shl_limbs_4([limbs[0], limbs[1], 0, 0], r.shift);
        return u128::from(udiv_3by2_norm(u2, u1, u0, r.d1, r.d0, r.v).0);
    }
    let r = Recip128::new(den);
    let [u0, u1, u2, u3, _] = shl_limbs_4(limbs, r.shift);
    let (q1, r1, r0) = if u3 == 0 && (u2 < r.d1 || (u2 == r.d1 && u1 < r.d0)) {
        (0, u2, u1)
    } else {
        let (q, rem) = udiv_3by2_norm(u3, u2, u1, r.d1, r.d0, r.v);
        let (lo, hi) = split_u128(rem);
        (q, hi, lo)
    };
    let (q0, _) = udiv_3by2_norm(r1, r0, u0, r.d1, r.d0, r.v);
    join_u128(q0, q1)
}

#[expect(
    clippy::inline_always,
    reason = "inlines constant-denominator fee scaling into register-resident swap fast paths"
)]
#[inline(always)]
fn mul_div_u128_by_const_down(a: u128, b: u64, d: u64, recip: Recip64) -> u128 {
    if b == 0 || a == 0 {
        return 0;
    }
    if b == d {
        return a;
    }
    let [p0, p1, p2] = mul_u128_by_u64_to_u192(a, b);
    if p2 == 0 {
        recip.div_u128(join_u128(p0, p1))
    } else {
        recip.div_u192_to_u128(p0, p1, p2)
    }
}

#[expect(
    clippy::inline_always,
    reason = "inlines constant-denominator ceiling fee scaling into register-resident swap fast paths"
)]
#[inline(always)]
fn mul_div_u128_by_const_up(a: u128, b: u64, d: u64, recip: Recip64) -> u128 {
    if b == 0 || a == 0 {
        return 0;
    }
    if b == d {
        return a;
    }
    let [p0, p1, p2] = mul_u128_by_u64_to_u192(a, b);
    let (q, rem) = if p2 == 0 {
        recip.div_rem_u128(join_u128(p0, p1))
    } else {
        recip.div_rem_u192_to_u128(p0, p1, p2)
    };
    q.wrapping_add(u128::from(rem))
}

#[derive(Clone, Copy, Debug)]
enum FluidDecimalScale {
    Identity,
    /// `token_decimals > 12`: `adjust` divides by `factor`, `normalize` multiplies by `factor`.
    Above12 {
        factor: u64,
        recip: Recip64,
    },
    /// `token_decimals < 12`: `adjust` multiplies by `factor`, `normalize` divides by `factor`.
    Below12 {
        factor: u64,
        recip: Recip64,
    },
}

impl FluidDecimalScale {
    #[expect(
        clippy::inline_always,
        reason = "eliminates out-of-line enum construction for 2 decimal scales per Fluid quote"
    )]
    #[inline(always)]
    fn new(token_decimals: u8) -> Option<Self> {
        let diff = token_decimals.abs_diff(12);
        if diff == 0 {
            return Some(Self::Identity);
        }
        let &factor = POW10_U64.get(usize::from(diff))?;
        let recip = Recip64::new(factor);
        if token_decimals > 12 {
            Some(Self::Above12 { factor, recip })
        } else {
            Some(Self::Below12 { factor, recip })
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "inlines 1-branch decimal adjustment on Fluid input path"
    )]
    #[inline(always)]
    fn adjust(self, raw: u128) -> Option<u128> {
        if raw == 0 {
            return Some(0);
        }
        match self {
            Self::Identity => Some(raw),
            Self::Above12 { recip, .. } => Some(div_u128_with_recip(recip, raw)),
            Self::Below12 { factor, .. } => raw.checked_mul(u128::from(factor)),
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "eliminates 5 out-of-line decimal normalize calls per Fluid quote"
    )]
    #[inline(always)]
    fn normalize(self, adj: u128) -> Option<u128> {
        if adj == 0 {
            return Some(0);
        }
        match self {
            Self::Identity => Some(adj),
            Self::Above12 { factor, .. } => adj.checked_mul(u128::from(factor)),
            Self::Below12 { recip, .. } => Some(div_u128_with_recip(recip, adj)),
        }
    }
}

#[expect(
    clippy::inline_always,
    reason = "computes reserve_in * reserve_out * WAD into 4 limbs in registers for interleaved pair isqrt"
)]
#[inline(always)]
fn fluid_root_arg_u256(reserve_in: u128, reserve_out: u128) -> Option<[u64; 4]> {
    let prod = mul_u128_wide(reserve_in, reserve_out);
    let (p0, c0) = split_u128(u128::from(prod[0]).wrapping_mul(u128::from(WAD_U64)));
    let (p1, c1) = split_u128(
        u128::from(prod[1])
            .wrapping_mul(u128::from(WAD_U64))
            .wrapping_add(u128::from(c0)),
    );
    let (p2, c2) = split_u128(
        u128::from(prod[2])
            .wrapping_mul(u128::from(WAD_U64))
            .wrapping_add(u128::from(c1)),
    );
    let (p3, ov) = split_u128(
        u128::from(prod[3])
            .wrapping_mul(u128::from(WAD_U64))
            .wrapping_add(u128::from(c2)),
    );
    (ov == 0).then_some([p0, p1, p2, p3])
}

#[inline]
fn div_u128_with_recip(r: Recip64, n: u128) -> u128 {
    r.div_u128(n)
}

#[expect(
    clippy::inline_always,
    reason = "keeps zero-division Fluid cap check in registers inside dual-curve quote"
)]
#[inline(always)]
fn fluid_max_input_u128(
    reserve_in: u128,
    reserve_out: u128,
    cap: u128,
    amount: u128,
    net_all: u128,
    fee_factor_u64: u64,
) -> Option<u128> {
    if cap == 0 {
        return Some(0);
    }
    if net_all == 0 || cap >= reserve_out {
        return Some(amount);
    }
    let den = reserve_in.checked_add(net_all)?;
    let cap_plus_one = cap.checked_add(1)?;
    // `floor(net_all * reserve_out / (reserve_in + net_all)) <= cap  <==>  net_all * reserve_out < (cap + 1) * den`.
    if cmp_limbs_4(
        mul_u128_wide(net_all, reserve_out),
        mul_u128_wide(cap_plus_one, den),
    ) == core::cmp::Ordering::Less
    {
        return Some(amount);
    }
    fluid_max_input_u128_capped(reserve_in, reserve_out, cap_plus_one, fee_factor_u64)
}

#[cold]
#[inline(never)]
fn fluid_max_input_u128_capped(
    reserve_in: u128,
    reserve_out: u128,
    cap_plus_one: u128,
    fee_factor_u64: u64,
) -> Option<u128> {
    let rem_out = reserve_out.checked_sub(cap_plus_one)?;
    if rem_out == 0 {
        return None;
    }
    let (q_net, r_net) =
        div_rem_u256_by_u128_to_u128_checked(mul_u128_wide(cap_plus_one, reserve_in), rem_out)?;
    let first_forbidden_net = q_net.checked_add(u128::from(r_net))?;
    let (q_in, r_in) = div_rem_u256_by_u128_to_u128_checked(
        mul_u128_wide(first_forbidden_net, u128::from(PPM_U64)),
        u128::from(fee_factor_u64),
    )?;
    let first_forbidden_in = q_in.checked_add(u128::from(r_in))?;
    first_forbidden_in.checked_sub(1)
}

/// Interleaved pair of `reciprocal_2by1` computations so superscalar multipliers execute both
/// independent Möller-Granlund Newton chains in parallel (used for dual-curve Fluid swaps).
#[inline]
fn reciprocal_2by1_pair(lhs_d: u64, rhs_d: u64) -> (u64, u64) {
    let lhs_lsb = lhs_d & 1;
    let rhs_lsb = rhs_d & 1;
    let lhs_idx = usize::from((lhs_d >> 55).to_le_bytes()[0]);
    let rhs_idx = usize::from((rhs_d >> 55).to_le_bytes()[0]);
    let lhs_d40 = (lhs_d >> 24).wrapping_add(1);
    let rhs_d40 = (rhs_d >> 24).wrapping_add(1);
    let lhs_d63 = (lhs_d >> 1).wrapping_add(lhs_lsb);
    let rhs_d63 = (rhs_d >> 1).wrapping_add(rhs_lsb);
    let lhs_v0 = u64::from(RECIP_2BY1_TABLE.get(lhs_idx).copied().unwrap_or(1024));
    let rhs_v0 = u64::from(RECIP_2BY1_TABLE.get(rhs_idx).copied().unwrap_or(1024));
    let lhs_v1 = (lhs_v0 << 11)
        .wrapping_sub(lhs_v0.wrapping_mul(lhs_v0).wrapping_mul(lhs_d40) >> 40)
        .wrapping_sub(1);
    let rhs_v1 = (rhs_v0 << 11)
        .wrapping_sub(rhs_v0.wrapping_mul(rhs_v0).wrapping_mul(rhs_d40) >> 40)
        .wrapping_sub(1);
    let lhs_e1 = (1u64 << 60).wrapping_sub(lhs_v1.wrapping_mul(lhs_d40));
    let rhs_e1 = (1u64 << 60).wrapping_sub(rhs_v1.wrapping_mul(rhs_d40));
    let (lhs_corr, _) = split_u128(u128::from(lhs_v1).wrapping_mul(u128::from(lhs_e1)) >> 47);
    let (rhs_corr, _) = split_u128(u128::from(rhs_v1).wrapping_mul(u128::from(rhs_e1)) >> 47);
    let lhs_v2 = (lhs_v1 << 13).wrapping_add(lhs_corr);
    let rhs_v2 = (rhs_v1 << 13).wrapping_add(rhs_corr);
    let lhs_err = lhs_v2
        .wrapping_mul(lhs_d63)
        .wrapping_neg()
        .wrapping_add((lhs_v2 >> 1).wrapping_mul(lhs_lsb));
    let rhs_err = rhs_v2
        .wrapping_mul(rhs_d63)
        .wrapping_neg()
        .wrapping_add((rhs_v2 >> 1).wrapping_mul(rhs_lsb));
    let (_, lhs_prod_hi) = split_u128(u128::from(lhs_v2).wrapping_mul(u128::from(lhs_err)));
    let (_, rhs_prod_hi) = split_u128(u128::from(rhs_v2).wrapping_mul(u128::from(rhs_err)));
    let mut lhs_v3 = (lhs_v2 << 31).wrapping_add(lhs_prod_hi >> 1);
    let mut rhs_v3 = (rhs_v2 << 31).wrapping_add(rhs_prod_hi >> 1);
    let (lhs_chk_lo, lhs_chk_hi) = split_u128(u128::from(lhs_v3).wrapping_mul(u128::from(lhs_d)));
    let (rhs_chk_lo, rhs_chk_hi) = split_u128(u128::from(rhs_v3).wrapping_mul(u128::from(rhs_d)));
    let (_, lhs_c0) = lhs_chk_lo.overflowing_add(lhs_d);
    let (lhs_s1, lhs_c1) = lhs_d.overflowing_add(lhs_chk_hi);
    let (_, lhs_c2) = lhs_s1.overflowing_add(u64::from(lhs_c0));
    if !(lhs_c1 || lhs_c2) {
        lhs_v3 = lhs_v3.wrapping_add(1);
    }
    let (_, rhs_c0) = rhs_chk_lo.overflowing_add(rhs_d);
    let (rhs_s1, rhs_c1) = rhs_d.overflowing_add(rhs_chk_hi);
    let (_, rhs_c2) = rhs_s1.overflowing_add(u64::from(rhs_c0));
    if !(rhs_c1 || rhs_c2) {
        rhs_v3 = rhs_v3.wrapping_add(1);
    }
    (lhs_v3, rhs_v3)
}

/// Computes `(floor(na / da), floor(nb / db))` for two independent bounded quotients `< 2^128`
/// with overlapped reciprocal setup when both divisors exceed `u64::MAX`.
#[inline]
fn div_u256_by_u128_exact_pair(
    lhs_num: [u64; 4],
    lhs_den: u128,
    rhs_num: [u64; 4],
    rhs_den: u128,
) -> (u128, u128) {
    let (lhs_d0, lhs_hi) = split_u128(lhs_den);
    let (rhs_d0, rhs_hi) = split_u128(rhs_den);
    if lhs_hi == 0 && rhs_hi == 0 && lhs_d0 > 1 && rhs_d0 > 1 {
        let (ls, rs) = (lhs_d0.leading_zeros(), rhs_d0.leading_zeros());
        let (ld, rd) = (lhs_d0.wrapping_shl(ls), rhs_d0.wrapping_shl(rs));
        let (lv, rv) = reciprocal_2by1_pair(ld, rd);
        let lr = Recip64 {
            d_norm: ld,
            v: lv,
            shift: ls,
        };
        let rr = Recip64 {
            d_norm: rd,
            v: rv,
            shift: rs,
        };
        return (
            lr.div_u192_to_u128(lhs_num[0], lhs_num[1], lhs_num[2]),
            rr.div_u192_to_u128(rhs_num[0], rhs_num[1], rhs_num[2]),
        );
    }
    if lhs_hi == 0 || rhs_hi == 0 {
        return (
            div_u256_by_u128_exact(lhs_num, lhs_den),
            div_u256_by_u128_exact(rhs_num, rhs_den),
        );
    }
    let lhs_shift = lhs_den.leading_zeros();
    let rhs_shift = rhs_den.leading_zeros();
    let (lhs_d0, lhs_d1) = split_u128(lhs_den.wrapping_shl(lhs_shift));
    let (rhs_d0, rhs_d1) = split_u128(rhs_den.wrapping_shl(rhs_shift));
    let (lhs_v, rhs_v) = reciprocal_2by1_pair(lhs_d1, rhs_d1);

    let lhs_q = if (lhs_num[2] | lhs_num[3]) == 0 {
        if join_u128(lhs_num[0], lhs_num[1]) < lhs_den {
            0
        } else {
            let [u0, u1, u2, _, _] = shl_limbs_4([lhs_num[0], lhs_num[1], 0, 0], lhs_shift);
            u128::from(udiv_3by2_norm(u2, u1, u0, lhs_d1, lhs_d0, lhs_v).0)
        }
    } else {
        let [u0, u1, u2, u3, _] = shl_limbs_4(lhs_num, lhs_shift);
        let (q1, r1, r0) = if u3 == 0 && (u2 < lhs_d1 || (u2 == lhs_d1 && u1 < lhs_d0)) {
            (0, u2, u1)
        } else {
            let (q, rem) = udiv_3by2_norm(u3, u2, u1, lhs_d1, lhs_d0, lhs_v);
            let (lo, hi) = split_u128(rem);
            (q, hi, lo)
        };
        let (q0, _) = udiv_3by2_norm(r1, r0, u0, lhs_d1, lhs_d0, lhs_v);
        join_u128(q0, q1)
    };

    let rhs_q = if (rhs_num[2] | rhs_num[3]) == 0 {
        if join_u128(rhs_num[0], rhs_num[1]) < rhs_den {
            0
        } else {
            let [u0, u1, u2, _, _] = shl_limbs_4([rhs_num[0], rhs_num[1], 0, 0], rhs_shift);
            u128::from(udiv_3by2_norm(u2, u1, u0, rhs_d1, rhs_d0, rhs_v).0)
        }
    } else {
        let [u0, u1, u2, u3, _] = shl_limbs_4(rhs_num, rhs_shift);
        let (q1, r1, r0) = if u3 == 0 && (u2 < rhs_d1 || (u2 == rhs_d1 && u1 < rhs_d0)) {
            (0, u2, u1)
        } else {
            let (q, rem) = udiv_3by2_norm(u3, u2, u1, rhs_d1, rhs_d0, rhs_v);
            let (lo, hi) = split_u128(rem);
            (q, hi, lo)
        };
        let (q0, _) = udiv_3by2_norm(r1, r0, u0, rhs_d1, rhs_d0, rhs_v);
        join_u128(q0, q1)
    };

    (lhs_q, rhs_q)
}

#[inline]
fn fluid_dual_outputs_u128(
    inp: &FluidU128Inputs,
    col_input: u128,
    debt_input: u128,
) -> Option<(u128, u128, u128, u128)> {
    let col_net = if col_input == 0 {
        0
    } else {
        mul_div_u128_by_const_down(col_input, inp.fee_factor_u64, PPM_U64, RECIP_PPM)
    };
    let debt_net = if debt_input == 0 {
        0
    } else {
        mul_div_u128_by_const_down(debt_input, inp.fee_factor_u64, PPM_U64, RECIP_PPM)
    };
    let (col_out, debt_out) = if col_net != 0 && debt_net != 0 {
        div_u256_by_u128_exact_pair(
            mul_u128_wide(col_net, inp.col_out_res),
            inp.col_in_res.checked_add(col_net)?,
            mul_u128_wide(debt_net, inp.debt_out_res),
            inp.debt_in_res.checked_add(debt_net)?,
        )
    } else {
        let co = if col_net == 0 {
            0
        } else {
            div_u256_by_u128_exact(
                mul_u128_wide(col_net, inp.col_out_res),
                inp.col_in_res.checked_add(col_net)?,
            )
        };
        let do_ = if debt_net == 0 {
            0
        } else {
            div_u256_by_u128_exact(
                mul_u128_wide(debt_net, inp.debt_out_res),
                inp.debt_in_res.checked_add(debt_net)?,
            )
        };
        (co, do_)
    };
    Some((
        col_out,
        col_input.wrapping_sub(col_net),
        debt_out,
        debt_input.wrapping_sub(debt_net),
    ))
}

#[inline]
fn fluid_check_onchain_limits(
    raw_in: u128,
    amount: u128,
    half_total: u128,
) -> Result<(), ProtocolError> {
    if raw_in < 100 || !(1_000_000..(1u128 << 96)).contains(&amount) {
        return Err(ProtocolError::InvalidParameters(
            "Fluid input is outside the core's raw or adjusted amount range",
        ));
    }
    if amount > half_total {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds half the enabled imaginary input reserves",
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct FluidU128Inputs {
    col_in_res: u128,
    col_out_res: u128,
    col_cap: u128,
    debt_in_res: u128,
    debt_out_res: u128,
    debt_cap: u128,
    in_scale: FluidDecimalScale,
    out_scale: FluidDecimalScale,
    fee_factor_u64: u64,
    col_enabled: bool,
    debt_enabled: bool,
}

impl FluidU128Inputs {
    #[inline]
    fn extract(
        curves: &FluidDualCurve,
        token_decimals: [u8; 2],
        fee_ppm: u32,
        direction: SwapDirection,
    ) -> Option<Self> {
        let (scale0, scale1) = (
            FluidDecimalScale::new(token_decimals[0])?,
            FluidDecimalScale::new(token_decimals[1])?,
        );
        let (in_scale, out_scale, c_in, c_out, c_cap, d_in, d_out, d_cap) = match direction {
            SwapDirection::ZeroForOne => (
                scale0,
                scale1,
                curves.col_r0,
                curves.col_r1,
                curves.col_max_out_1,
                curves.debt_r0,
                curves.debt_r1,
                curves.debt_max_out_1,
            ),
            SwapDirection::OneForZero => (
                scale1,
                scale0,
                curves.col_r1,
                curves.col_r0,
                curves.col_max_out_0,
                curves.debt_r1,
                curves.debt_r0,
                curves.debt_max_out_0,
            ),
        };
        Some(Self {
            col_in_res: u256_bytes_to_u128(c_in)?,
            col_out_res: u256_bytes_to_u128(c_out)?,
            col_cap: u256_bytes_to_u128(c_cap)?,
            debt_in_res: u256_bytes_to_u128(d_in)?,
            debt_out_res: u256_bytes_to_u128(d_out)?,
            debt_cap: u256_bytes_to_u128(d_cap)?,
            in_scale,
            out_scale,
            fee_factor_u64: u64::from(1_000_000u32.wrapping_sub(fee_ppm)),
            col_enabled: (curves.flags & FluidDualCurve::COLLATERAL_ENABLED) != 0,
            debt_enabled: (curves.flags & FluidDualCurve::DEBT_ENABLED) != 0,
        })
    }

    #[inline]
    const fn reserves_valid(&self) -> bool {
        !(self.col_enabled && (self.col_in_res == 0 || self.col_out_res == 0))
            && !(self.debt_enabled && (self.debt_in_res == 0 || self.debt_out_res == 0))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "pure-register u128 Fluid T1 dual-curve fast path eliminating U256/U512 and cross-crate U256Bytes calls"
)]
fn quote_fluid_t1_u128_fast(
    curves: &FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
    policy: FluidSplitPolicy,
) -> Option<Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError>> {
    let raw_in = u256_to_u128_fast(amount_in)?;
    if raw_in == 0 {
        return Some(Err(ProtocolError::ZeroInputAmount));
    }
    if fee_ppm >= 1_000_000 {
        return Some(Err(ProtocolError::InvalidParameters(
            "swap fee_ppm must be < 1_000_000",
        )));
    }
    if curves.revenue_cut_percent > 100 {
        return Some(Err(ProtocolError::InvalidParameters(
            "invalid Fluid revenue cut",
        )));
    }

    let inp = FluidU128Inputs::extract(curves, token_decimals, fee_ppm, direction)?;
    let retained_factor_u64 =
        u64::from(100_000_000 - fee_ppm * u32::from(curves.revenue_cut_percent));
    let amount = inp.in_scale.adjust(raw_in)?;
    if amount == 0 {
        return Some(Err(ProtocolError::ZeroInputAmount));
    }
    if !inp.reserves_valid() {
        return Some(Err(ProtocolError::InvalidParameters(
            "enabled Fluid curve lacks imaginary reserves",
        )));
    }

    if policy == FluidSplitPolicy::OnChain {
        let total = (if inp.col_enabled { inp.col_in_res } else { 0 })
            .checked_add(if inp.debt_enabled { inp.debt_in_res } else { 0 })?;
        if let Err(err) = fluid_check_onchain_limits(raw_in, amount, total >> 1) {
            return Some(Err(err));
        }
    }

    let net_all = mul_div_u128_by_const_down(amount, inp.fee_factor_u64, PPM_U64, RECIP_PPM);
    let upper = if inp.col_enabled {
        fluid_max_input_u128(
            inp.col_in_res,
            inp.col_out_res,
            inp.col_cap,
            amount,
            net_all,
            inp.fee_factor_u64,
        )?
    } else {
        0
    };
    let debt_max = if inp.debt_enabled {
        fluid_max_input_u128(
            inp.debt_in_res,
            inp.debt_out_res,
            inp.debt_cap,
            amount,
            net_all,
            inp.fee_factor_u64,
        )?
    } else {
        0
    };
    let lower = amount.checked_sub(debt_max)?;
    if upper < lower {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds combined directional capacity",
        }));
    }
    let col_input = if lower == upper && policy == FluidSplitPolicy::Constrained {
        lower
    } else {
        let ideal = match (inp.col_enabled, inp.debt_enabled) {
            (false, _) => 0,
            (true, false) => amount,
            (true, true) => {
                let (col_root, debt_root) = isqrt_u256_pair(
                    fluid_root_arg_u256(inp.col_in_res, inp.col_out_res)?,
                    fluid_root_arg_u256(inp.debt_in_res, inp.debt_out_res)?,
                );
                let den = col_root.checked_add(debt_root)?;
                if den == 0 {
                    return None;
                }
                let left = mul_u128_wide(inp.debt_in_res.checked_add(amount)?, col_root);
                let right = mul_u128_wide(inp.col_in_res, debt_root);
                sub_limbs_4(left, right)
                    .map_or(0, |diff| div_u256_by_u128_exact(diff, den).min(amount))
            }
        };
        if policy == FluidSplitPolicy::OnChain && !(lower..=upper).contains(&ideal) {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Fluid's on-chain split exceeds a directional cap",
            }));
        }
        ideal.max(lower).min(upper)
    };

    let debt_input = amount.wrapping_sub(col_input);
    let (col_out, col_fee, debt_out, debt_fee) =
        fluid_dual_outputs_u128(&inp, col_input, debt_input)?;
    let retained = |input| {
        if input == 0 {
            0
        } else {
            mul_div_u128_by_const_down(
                input,
                retained_factor_u64,
                FLUID_RETAINED_DENOM_U64,
                RECIP_1E8,
            )
        }
    };
    let next_col_in = inp.col_in_res.checked_add(retained(col_input))?;
    let next_col_out = inp.col_out_res.checked_sub(col_out)?;
    let next_col_cap = inp.col_cap.checked_sub(col_out)?;
    let next_debt_in = inp.debt_in_res.checked_add(retained(debt_input))?;
    let next_debt_out = inp.debt_out_res.checked_sub(debt_out)?;
    let next_debt_cap = inp.debt_cap.checked_sub(debt_out)?;

    let amount_out = inp
        .out_scale
        .normalize(col_out)?
        .checked_add(inp.out_scale.normalize(debt_out)?)?;
    let fee_paid = inp.in_scale.normalize(col_fee.checked_add(debt_fee)?)?;

    let mut next_curves = *curves;
    let (res0_adj, res1_adj, scale0, scale1) = match direction {
        SwapDirection::ZeroForOne => {
            next_curves.col_r0 = u128_to_u256_bytes(next_col_in);
            next_curves.col_r1 = u128_to_u256_bytes(next_col_out);
            next_curves.debt_r0 = u128_to_u256_bytes(next_debt_in);
            next_curves.debt_r1 = u128_to_u256_bytes(next_debt_out);
            next_curves.col_max_out_1 = u128_to_u256_bytes(next_col_cap);
            next_curves.debt_max_out_1 = u128_to_u256_bytes(next_debt_cap);
            (
                u256_bytes_to_u128(curves.col_max_out_0)?
                    .checked_add(u256_bytes_to_u128(curves.debt_max_out_0)?)?,
                next_col_cap.checked_add(next_debt_cap)?,
                inp.in_scale,
                inp.out_scale,
            )
        }
        SwapDirection::OneForZero => {
            next_curves.col_r0 = u128_to_u256_bytes(next_col_out);
            next_curves.col_r1 = u128_to_u256_bytes(next_col_in);
            next_curves.debt_r0 = u128_to_u256_bytes(next_debt_out);
            next_curves.debt_r1 = u128_to_u256_bytes(next_debt_in);
            next_curves.col_max_out_0 = u128_to_u256_bytes(next_col_cap);
            next_curves.debt_max_out_0 = u128_to_u256_bytes(next_debt_cap);
            (
                next_col_cap.checked_add(next_debt_cap)?,
                u256_bytes_to_u128(curves.col_max_out_1)?
                    .checked_add(u256_bytes_to_u128(curves.debt_max_out_1)?)?,
                inp.out_scale,
                inp.in_scale,
            )
        }
    };

    let new_real_r0 = scale0.normalize(res0_adj)?;
    let new_real_r1 = scale1.normalize(res1_adj)?;
    Some(Ok((
        ShiftedCpQuote {
            amount_in,
            amount_out: U256::from(amount_out),
            fee_paid: U256::from(fee_paid),
            new_real_r0: U256::from(new_real_r0),
            new_real_r1: U256::from(new_real_r1),
            estimated_gas: gas_for_shifted_flavor(ShiftedFlavor::FluidDex),
        },
        next_curves,
    )))
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PreparedShiftedPool {
    eff_out: u128,
    in_s: u128,
    max_allowed_out: u128,
    fee_factor: u128,
    fee_ppm: u32,
}

impl PreparedShiftedPool {
    #[expect(
        clippy::inline_always,
        reason = "zero-overhead reserve extraction shared across direct and prepared shifted CP paths"
    )]
    #[inline(always)]
    fn extract_with_reals(
        view: &ShiftedCpPoolView,
        fictitious: Option<[U256; 2]>,
        direction: SwapDirection,
    ) -> Option<(Self, u128, u128)> {
        let (real_in_u, real_out_u, virt_in_u, virt_out_u, fee_ppm, max_out_u) = match direction {
            SwapDirection::ZeroForOne => (
                view.real_r0,
                view.real_r1,
                view.virtual_r0,
                view.virtual_r1,
                view.fee_ppm_01,
                view.max_out_1,
            ),
            SwapDirection::OneForZero => (
                view.real_r1,
                view.real_r0,
                view.virtual_r1,
                view.virtual_r0,
                view.fee_ppm_10,
                view.max_out_0,
            ),
        };
        if fee_ppm >= 1_000_000
            || fictitious.is_some() != (view.flavor == ShiftedFlavor::SmardexFictitious)
        {
            return None;
        }
        let real_in = u256_to_u128_fast(real_in_u)?;
        let real_out = u256_to_u128_fast(real_out_u)?;
        if real_out == 0 {
            return None;
        }
        let max_out = u256_to_u128_fast(max_out_u)?;
        let (eff_in, eff_out) = if let Some([r0, r1]) = fictitious {
            let (a, b) = match direction {
                SwapDirection::ZeroForOne => (r0, r1),
                SwapDirection::OneForZero => (r1, r0),
            };
            (u256_to_u128_fast(a)?, u256_to_u128_fast(b)?)
        } else {
            (
                real_in.checked_add(u256_to_u128_fast(virt_in_u)?)?,
                real_out.checked_add(u256_to_u128_fast(virt_out_u)?)?,
            )
        };
        if eff_in == 0 || eff_out == 0 {
            return None;
        }
        let in_s = eff_in.checked_mul(u128::from(PPM_U64))?;
        let max_allowed_out = if max_out != 0 {
            max_out.min(real_out.wrapping_sub(1))
        } else {
            real_out.wrapping_sub(1)
        };
        Some((
            Self {
                eff_out,
                in_s,
                max_allowed_out,
                fee_factor: u128::from(1_000_000u32.wrapping_sub(fee_ppm)),
                fee_ppm,
            },
            real_in,
            real_out,
        ))
    }

    #[inline]
    pub(super) fn try_prepare(
        view: &ShiftedCpPoolView,
        fictitious: Option<[U256; 2]>,
        direction: SwapDirection,
    ) -> Option<Self> {
        Self::extract_with_reals(view, fictitious, direction).map(|(p, _, _)| p)
    }

    #[expect(
        clippy::inline_always,
        reason = "single-division shifted CP output kernel shared across direct and prepared paths"
    )]
    #[inline(always)]
    fn eval_u128(&self, amt: u128) -> Option<Result<(u128, u128), ProtocolError>> {
        if amt == 0 {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let dx_f = amt.checked_mul(self.fee_factor)?;
        let den = self.in_s.checked_add(dx_f)?;
        let amount_out = div_u256_by_u128_exact(mul_u128_wide(dx_f, self.eff_out), den);
        if amount_out > self.max_allowed_out {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "shifted constant-product output exceeds withdrawable liquidity",
            }));
        }
        let fee_paid = mul_div_u128_by_const_up(amt, u64::from(self.fee_ppm), PPM_U64, RECIP_PPM);
        Some(Ok((amount_out, fee_paid)))
    }

    #[inline]
    pub(super) fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        let amt = u256_to_u128_fast(amount_in)?;
        Some(
            self.eval_u128(amt)?
                .map(|(out, fee)| (U256::from(out), U256::from(fee))),
        )
    }
}

fn quote_shifted_cp_u128_fast(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
    fictitious: Option<[U256; 2]>,
) -> Option<Result<ShiftedCpQuote, ProtocolError>> {
    let amt = u256_to_u128_fast(amount_in)?;
    let (fast, real_in, real_out) =
        PreparedShiftedPool::extract_with_reals(view, fictitious, direction)?;
    let (amount_out, fee_paid) = match fast.eval_u128(amt)? {
        Ok(pair) => pair,
        Err(err) => return Some(Err(err)),
    };
    let new_real_in = real_in.checked_add(amt)?;
    let new_real_out = real_out.wrapping_sub(amount_out);
    let (new_real_r0, new_real_r1) = match direction {
        SwapDirection::ZeroForOne => (new_real_in, new_real_out),
        SwapDirection::OneForZero => (new_real_out, new_real_in),
    };
    Some(Ok(ShiftedCpQuote {
        amount_in,
        amount_out: U256::from(amount_out),
        fee_paid: U256::from(fee_paid),
        new_real_r0: U256::from(new_real_r0),
        new_real_r1: U256::from(new_real_r1),
        estimated_gas: gas_for_shifted_flavor(view.flavor),
    }))
}

#[inline]
fn quote_shifted_cp_wad_fee_u128_fast(
    real_in: U256,
    real_out: U256,
    virt_in: U256,
    virt_out: U256,
    amount_in: U256,
    swap_fee_wad: u64,
) -> Option<Result<(U256, U256, U256, U256), ProtocolError>> {
    let amt = u256_to_u128_fast(amount_in)?;
    if amt == 0 {
        return Some(Err(ProtocolError::ZeroInputAmount));
    }
    if swap_fee_wad >= WAD_U64 {
        return Some(Err(ProtocolError::InvalidParameters(
            "shifted constant-product swap_fee_wad must be < 1e18",
        )));
    }
    let ri = u256_to_u128_fast(real_in)?;
    let ro = u256_to_u128_fast(real_out)?;
    if ro == 0 {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero real output reserve in ReClamm pool",
        }));
    }
    let eff_in = ri.checked_add(u256_to_u128_fast(virt_in)?)?;
    let eff_out = ro.checked_add(u256_to_u128_fast(virt_out)?)?;
    if eff_in == 0 || eff_out == 0 {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero effective reserve in ReClamm pool",
        }));
    }
    let fee_paid = mul_div_u128_by_const_up(amt, swap_fee_wad, WAD_U64, RECIP_WAD);
    let dx_net = amt.checked_sub(fee_paid)?;
    if dx_net == 0 {
        let new_in = ri.checked_add(amt)?;
        return Some(Ok((
            U256::ZERO,
            U256::from(fee_paid),
            U256::from(new_in),
            real_out,
        )));
    }
    let den = eff_in.checked_add(dx_net)?;
    let amount_out = div_u256_by_u128_exact(mul_u128_wide(dx_net, eff_out), den);
    if amount_out >= ro {
        return Some(Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "ReClamm output exceeds real withdrawable reserve",
        }));
    }
    let new_in = ri.checked_add(amt)?;
    let new_out = ro.wrapping_sub(amount_out);
    Some(Ok((
        U256::from(amount_out),
        U256::from(fee_paid),
        U256::from(new_in),
        U256::from(new_out),
    )))
}

/// 3-iteration Q2.62 reciprocal square root `y ≈ (1 / sqrt(a64 / 2^64)) * 2^62` for
/// `a64 in [2^62, 2^64 - 1]`. Pure `u64` multiplies (`<= 2^-59` relative error, `y < 2^63`,
/// zero divisions, zero floats).
#[expect(
    clippy::inline_always,
    reason = "9-multiply pure-register rsqrt kernel inside 256-bit isqrt"
)]
#[inline(always)]
fn rsqrt_q62(a64: u64) -> u64 {
    let idx = usize::from((a64 >> 56).to_le_bytes()[0].wrapping_sub(64));
    let mut y = u64::from(RSQRT_U16_LUT.get(idx).copied().unwrap_or(16_400)) << 48;
    for _ in 0..3u8 {
        let y2 = split_u128((u128::from(y).wrapping_mul(u128::from(y))) >> 62).0;
        let ay2 = split_u128(u128::from(a64).wrapping_mul(u128::from(y2))).1;
        let diff = (3u64 << 62).wrapping_sub(ay2);
        y = split_u128((u128::from(y).wrapping_mul(u128::from(diff))) >> 63).0;
    }
    y
}

#[inline]
const fn leading_zeros_u256([l0, l1, l2, l3]: [u64; 4]) -> u32 {
    if l3 != 0 {
        l3.leading_zeros()
    } else if l2 != 0 {
        64u32.wrapping_add(l2.leading_zeros())
    } else if l1 != 0 {
        128u32.wrapping_add(l1.leading_zeros())
    } else if l0 != 0 {
        192u32.wrapping_add(l0.leading_zeros())
    } else {
        256
    }
}

#[cold]
#[inline(never)]
fn isqrt_u256_fixup_slow(mut x: u128, limbs: [u64; 4]) -> u128 {
    while cmp_limbs_4(mul_u128_wide(x, x), limbs) == core::cmp::Ordering::Greater {
        x = x.wrapping_sub(1);
    }
    while x < u128::MAX
        && cmp_limbs_4(mul_u128_wide(x.wrapping_add(1), x.wrapping_add(1)), limbs)
            != core::cmp::Ordering::Greater
    {
        x = x.wrapping_add(1);
    }
    x
}

/// Exact single-multiply `±1` integer boundary check for `x ≈ floor(sqrt(limbs))` using
/// `(x ± 1)^2 = x^2 ± 2*x + 1` (1 `mul_u128_wide` on the hot path, plus a cold exact loop for
/// unconditional 256-bit mathematical soundness).
#[expect(
    clippy::inline_always,
    reason = "single-multiply exact boundary check inside division-free 256-bit isqrt"
)]
#[inline(always)]
fn isqrt_u256_fixup(mut x: u128, limbs: [u64; 4]) -> u128 {
    let sq = mul_u128_wide(x, x);
    let Some(rem) = sub_limbs_4(limbs, sq) else {
        // `sq > limbs`: `(x - 1)^2 <= limbs  <==>  sq - limbs <= 2*x - 1`.
        let excess = sub_limbs_4(sq, limbs).unwrap_or([0; 4]);
        let xm1 = x.wrapping_sub(1);
        let (x0, x1) = split_u128(xm1);
        let two_x_minus_1 = [(x0 << 1) | 1, (x1 << 1) | (x0 >> 63), x1 >> 63, 0];
        if cmp_limbs_4(excess, two_x_minus_1) != core::cmp::Ordering::Greater {
            return xm1;
        }
        return isqrt_u256_fixup_slow(xm1, limbs);
    };
    if x < u128::MAX {
        // `(x + 1)^2 <= limbs  <==>  limbs - x^2 >= 2*x + 1`.
        let (x0, x1) = split_u128(x);
        let two_x_plus_1 = [(x0 << 1) | 1, (x1 << 1) | (x0 >> 63), x1 >> 63, 0];
        if let Some(rem_next) = sub_limbs_4(rem, two_x_plus_1) {
            x = x.wrapping_add(1);
            if x < u128::MAX {
                let (nx0, nx1) = split_u128(x);
                let next_step = [(nx0 << 1) | 1, (nx1 << 1) | (nx0 >> 63), nx1 >> 63, 0];
                if cmp_limbs_4(rem_next, next_step) != core::cmp::Ordering::Less {
                    return isqrt_u256_fixup_slow(x, limbs);
                }
            }
        }
    }
    x
}

/// Exact integer `floor(sqrt(n))` over `U256` returning `u128` with **ZERO divisions** (pure
/// integer Q2.62 Newton-Raphson `rsqrt` + 2 multiply-only residual steps + certified exact check).
#[inline]
fn isqrt_u256_to_u128(limbs: [u64; 4]) -> u128 {
    let lz = leading_zeros_u256(limbs);
    if lz == 256 {
        return 0;
    }
    let k = lz >> 1;
    let n_norm = shl_limbs_4_any(limbs, k.wrapping_mul(2));
    let a64 = n_norm[3];
    let y = rsqrt_q62(a64);

    let r0_hi =
        u64::try_from((u128::from(a64).wrapping_mul(u128::from(y))) >> 62).unwrap_or(u64::MAX);
    let sq0_hi = u128::from(r0_hi).wrapping_mul(u128::from(r0_hi));
    let n_hi = join_u128(n_norm[2], n_norm[3]);
    let r0 = u128::from(r0_hi) << 64;
    let r1 = if n_hi >= sq0_hi {
        let [p0, p1, p2] = mul_u128_by_u64_to_u192(n_hi.wrapping_sub(sq0_hi), y);
        let delta = join_u128((p0 >> 63) | (p1 << 1), (p1 >> 63) | (p2 << 1));
        r0.saturating_add(delta)
    } else {
        let [p0, p1, p2] = mul_u128_by_u64_to_u192(sq0_hi.wrapping_sub(n_hi), y);
        let delta = join_u128((p0 >> 63) | (p1 << 1), (p1 >> 63) | (p2 << 1));
        r0.saturating_sub(delta)
    };

    let sq1 = mul_u128_wide(r1, r1);
    let r2 = sub_limbs_4(n_norm, sq1).map_or_else(
        || {
            sub_limbs_4(sq1, n_norm).map_or(r1, |res2| {
                let [_, q1, q2] = mul_u128_by_u64_to_u192(join_u128(res2[1], res2[2]), y);
                r1.saturating_sub(u128::from((q1 >> 63) | (q2 << 1)))
            })
        },
        |res2| {
            let [_, q1, q2] = mul_u128_by_u64_to_u192(join_u128(res2[1], res2[2]), y);
            r1.saturating_add(u128::from((q1 >> 63) | (q2 << 1)))
        },
    );

    isqrt_u256_fixup(r2 >> k, limbs)
}

/// Computes `(floor(sqrt(lhs)), floor(sqrt(rhs)))` for two non-zero 256-bit integers with
/// interleaved pure-`mulq` Q2.62 `rsqrt` chains so modern out-of-order multipliers overlap both
/// roots in parallel.
#[inline]
fn isqrt_u256_pair(lhs: [u64; 4], rhs: [u64; 4]) -> (u128, u128) {
    let lhs_lz = leading_zeros_u256(lhs);
    let rhs_lz = leading_zeros_u256(rhs);
    if lhs_lz == 256 || rhs_lz == 256 {
        return (isqrt_u256_to_u128(lhs), isqrt_u256_to_u128(rhs));
    }
    let lhs_k = lhs_lz >> 1;
    let rhs_k = rhs_lz >> 1;
    let lhs_norm = shl_limbs_4_any(lhs, lhs_k.wrapping_mul(2));
    let rhs_norm = shl_limbs_4_any(rhs, rhs_k.wrapping_mul(2));
    let lhs_a64 = lhs_norm[3];
    let rhs_a64 = rhs_norm[3];

    let lhs_idx = usize::from((lhs_a64 >> 56).to_le_bytes()[0].wrapping_sub(64));
    let rhs_idx = usize::from((rhs_a64 >> 56).to_le_bytes()[0].wrapping_sub(64));
    let mut lhs_y = u64::from(RSQRT_U16_LUT.get(lhs_idx).copied().unwrap_or(16_400)) << 48;
    let mut rhs_y = u64::from(RSQRT_U16_LUT.get(rhs_idx).copied().unwrap_or(16_400)) << 48;
    // Interleave both 3-step Q2.62 Newton rsqrt chains (2x superscalar ILP on mulq pipe).
    for _ in 0..3u8 {
        let lhs_y2 = split_u128((u128::from(lhs_y).wrapping_mul(u128::from(lhs_y))) >> 62).0;
        let rhs_y2 = split_u128((u128::from(rhs_y).wrapping_mul(u128::from(rhs_y))) >> 62).0;
        let lhs_ay2 = split_u128(u128::from(lhs_a64).wrapping_mul(u128::from(lhs_y2))).1;
        let rhs_ay2 = split_u128(u128::from(rhs_a64).wrapping_mul(u128::from(rhs_y2))).1;
        let lhs_diff = (3u64 << 62).wrapping_sub(lhs_ay2);
        let rhs_diff = (3u64 << 62).wrapping_sub(rhs_ay2);
        lhs_y = split_u128((u128::from(lhs_y).wrapping_mul(u128::from(lhs_diff))) >> 63).0;
        rhs_y = split_u128((u128::from(rhs_y).wrapping_mul(u128::from(rhs_diff))) >> 63).0;
    }

    let lhs_r0_hi = u64::try_from((u128::from(lhs_a64).wrapping_mul(u128::from(lhs_y))) >> 62)
        .unwrap_or(u64::MAX);
    let rhs_r0_hi = u64::try_from((u128::from(rhs_a64).wrapping_mul(u128::from(rhs_y))) >> 62)
        .unwrap_or(u64::MAX);
    let lhs_sq0 = u128::from(lhs_r0_hi).wrapping_mul(u128::from(lhs_r0_hi));
    let rhs_sq0 = u128::from(rhs_r0_hi).wrapping_mul(u128::from(rhs_r0_hi));
    let lhs_hi = join_u128(lhs_norm[2], lhs_norm[3]);
    let rhs_hi = join_u128(rhs_norm[2], rhs_norm[3]);
    let lhs_r0 = u128::from(lhs_r0_hi) << 64;
    let rhs_r0 = u128::from(rhs_r0_hi) << 64;
    let [pa0, pa1, pa2] = mul_u128_by_u64_to_u192(lhs_hi.abs_diff(lhs_sq0), lhs_y);
    let [pb0, pb1, pb2] = mul_u128_by_u64_to_u192(rhs_hi.abs_diff(rhs_sq0), rhs_y);
    let lhs_d1 = join_u128((pa0 >> 63) | (pa1 << 1), (pa1 >> 63) | (pa2 << 1));
    let rhs_d1 = join_u128((pb0 >> 63) | (pb1 << 1), (pb1 >> 63) | (pb2 << 1));
    let lhs_r1 = if lhs_hi >= lhs_sq0 {
        lhs_r0.saturating_add(lhs_d1)
    } else {
        lhs_r0.saturating_sub(lhs_d1)
    };
    let rhs_r1 = if rhs_hi >= rhs_sq0 {
        rhs_r0.saturating_add(rhs_d1)
    } else {
        rhs_r0.saturating_sub(rhs_d1)
    };

    let lhs_sq1 = mul_u128_wide(lhs_r1, lhs_r1);
    let rhs_sq1 = mul_u128_wide(rhs_r1, rhs_r1);
    let (lhs_pos, lhs_res2) = sub_limbs_4(lhs_norm, lhs_sq1).map_or_else(
        || (false, sub_limbs_4(lhs_sq1, lhs_norm).unwrap_or([0; 4])),
        |r| (true, r),
    );
    let (rhs_pos, rhs_res2) = sub_limbs_4(rhs_norm, rhs_sq1).map_or_else(
        || (false, sub_limbs_4(rhs_sq1, rhs_norm).unwrap_or([0; 4])),
        |r| (true, r),
    );
    let [_, qa1, qa2] = mul_u128_by_u64_to_u192(join_u128(lhs_res2[1], lhs_res2[2]), lhs_y);
    let [_, qb1, qb2] = mul_u128_by_u64_to_u192(join_u128(rhs_res2[1], rhs_res2[2]), rhs_y);
    let lhs_d2 = u128::from((qa1 >> 63) | (qa2 << 1));
    let rhs_d2 = u128::from((qb1 >> 63) | (qb2 << 1));
    let lhs_r2 = if lhs_pos {
        lhs_r1.saturating_add(lhs_d2)
    } else {
        lhs_r1.saturating_sub(lhs_d2)
    };
    let rhs_r2 = if rhs_pos {
        rhs_r1.saturating_add(rhs_d2)
    } else {
        rhs_r1.saturating_sub(rhs_d2)
    };

    (
        isqrt_u256_fixup(lhs_r2 >> lhs_k, lhs),
        isqrt_u256_fixup(rhs_r2 >> rhs_k, rhs),
    )
}

/// Exact integer `floor(sqrt(n))` over `U256` using pure-register division-free `rsqrt`.
#[inline]
fn isqrt_u256_fast(n: U256) -> U256 {
    U256::from(isqrt_u256_to_u128(*n.as_limbs()))
}

/// Exact integer `floor(sqrt(n))` over `U512` using `isqrt_u256_fast` + at most 1 `U512` division.
#[inline]
fn isqrt_u512_fast(n: U512) -> U512 {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
    if (l4 | l5 | l6 | l7) == 0 {
        return u256_to_u512(isqrt_u256_fast(U256::from_limbs([l0, l1, l2, l3])));
    }
    let bits = n.bit_len();
    let shift = bits.saturating_sub(255) / 2;
    let hi = n >> (shift * 2);
    let hl = hi.as_limbs();
    let seed = isqrt_u256_fast(U256::from_limbs([hl[0], hl[1], hl[2], hl[3]]));
    let x0 = u256_to_u512(seed).wrapping_add(U512::ONE) << shift;
    let q = n.checked_div(x0).unwrap_or(U512::ZERO);
    let mut x1: U512 = x0.wrapping_add(q) >> 1usize;
    while x1.checked_mul(x1).is_none_or(|sq| sq > n) {
        x1 = x1.wrapping_sub(U512::ONE);
    }
    x1
}

#[inline]
fn div_u256_by_u64(n: U256, d: u64) -> U256 {
    if d <= 1 {
        return n;
    }
    let limbs = *n.as_limbs();
    if (limbs[1] | limbs[2] | limbs[3]) == 0 {
        return U256::from(limbs[0] / d);
    }
    U256::from_limbs(Recip64::new(d).div_u256(limbs))
}

#[inline]
fn mul_div_down_u256_fast(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    let [d0, d1, d2, d3] = *d.as_limbs();
    if (a2 | a3 | b2 | b3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        let a128 = join_u128(a0, a1);
        let b128 = join_u128(b0, b1);
        if a128 == 0 || b128 == 0 {
            return Ok(U256::ZERO);
        }
        let d128 = join_u128(d0, d1);
        let prod = mul_u128_wide(a128, b128);
        if let Some((q, _)) = div_rem_u256_by_u128_to_u128_checked(prod, d128) {
            return Ok(U256::from(q));
        }
        if d1 == 0 {
            return Ok(U256::from_limbs(Recip64::new(d0).div_u256(prod)));
        }
    }
    mul_div_down(a, b, d)
}

#[inline]
fn mul_div_up_u256_fast(a: U256, b: U256, d: U256) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let [b0, b1, b2, b3] = *b.as_limbs();
    let [d0, d1, d2, d3] = *d.as_limbs();
    if (a2 | a3 | b2 | b3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        let a128 = join_u128(a0, a1);
        let b128 = join_u128(b0, b1);
        if a128 == 0 || b128 == 0 {
            return Ok(U256::ZERO);
        }
        let d128 = join_u128(d0, d1);
        let prod = mul_u128_wide(a128, b128);
        if let Some((q, rem)) = div_rem_u256_by_u128_to_u128_checked(prod, d128)
            && let Some(out) = q.checked_add(u128::from(rem))
        {
            return Ok(U256::from(out));
        }
    }
    mul_div_up(a, b, d)
}

#[inline]
fn shifted_cp_amount_out(
    amount_in: U256,
    fee_ppm: u32,
    fee_factor: U512,
    fee_paid: U256,
    eff_in: U512,
    eff_out: U512,
) -> Result<U256, ProtocolError> {
    let fee_factor_u64 = 1_000_000u64.saturating_sub(u64::from(fee_ppm));
    let el_in = eff_in.as_limbs();
    let el_out = eff_out.as_limbs();
    if (el_in[4] | el_in[5] | el_in[6] | el_in[7] | el_out[4] | el_out[5] | el_out[6] | el_out[7])
        == 0
    {
        let eff_in_256 = U256::from_limbs([el_in[0], el_in[1], el_in[2], el_in[3]]);
        let eff_out_256 = U256::from_limbs([el_out[0], el_out[1], el_out[2], el_out[3]]);
        if let Some(dx_f) = amount_in.checked_mul(U256::from(fee_factor_u64))
            && let Some(in_s) = eff_in_256.checked_mul(PPM_DENOM)
            && let Some(den_256) = in_s.checked_add(dx_f)
        {
            return mul_div_down_u256_fast(dx_f, eff_out_256, den_256);
        }
    }
    let ppm_512 = u256_to_u512(PPM_DENOM);
    let dx_with_fee = u256_to_u512(amount_in)
        .checked_mul(fee_factor)
        .ok_or(OVERFLOW)?;
    let eff_in_scaled = eff_in.checked_mul(ppm_512).ok_or(OVERFLOW)?;
    let denom = eff_in_scaled.checked_add(dx_with_fee).ok_or(OVERFLOW)?;
    if let Ok(out_512) = mul_div_u512(dx_with_fee, eff_out, denom, Rounding::Down) {
        u512_to_u256(out_512)
    } else {
        // Fallback when `dx_with_fee * eff_out` exceeds 512 bits: conservatively deduct fee first.
        let dx_net = amount_in.checked_sub(fee_paid).ok_or(UNDERFLOW)?;
        let eff_in_u256 = u512_to_u256(eff_in)?;
        let eff_out_u256 = u512_to_u256(eff_out)?;
        let denom_u256 = eff_in_u256.checked_add(dx_net).ok_or(OVERFLOW)?;
        mul_div_down(dx_net, eff_out_u256, denom_u256)
    }
}

/// Estimated gas for a shifted/virtual constant-product swap leg.
pub const SHIFTED_CP_SWAP_GAS: u64 = 125_000;

/// Borrowed parameters for a shifted/virtual constant-product pool matching `ShiftedCpSoA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftedCpPoolView {
    /// Curve flavor for the shifted constant-product kernel.
    pub flavor: ShiftedFlavor,
    /// Real withdrawable token0 reserve (`x_real`).
    pub real_r0: U256,
    /// Real withdrawable token1 reserve (`y_real`).
    pub real_r1: U256,
    /// Virtual token0 reserve shift (`v_x`).
    pub virtual_r0: U256,
    /// Virtual token1 reserve shift (`v_y`).
    pub virtual_r1: U256,
    /// Directional swap fee for `0 -> 1` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_01: u32,
    /// Directional swap fee for `1 -> 0` in ppm (`1_000_000 = 100%`).
    pub fee_ppm_10: u32,
    /// Strategy identity retained for view compatibility. Native Carbon takes the ID directly.
    pub strategy_id: U256,
    /// Additional directional limit for token0 output, in token0 atomic units.
    pub max_out_0: U256,
    /// Additional directional limit for token1 output, in token1 atomic units.
    pub max_out_1: U256,
}

/// Exact output and updated real reserves of a shifted constant-product swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShiftedCpQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output in raw units after the venue's fee and rounding.
    pub amount_out: U256,
    /// Swap fee paid in source units for Fluid and shifted CP, or target units for Carbon.
    pub fee_paid: U256,
    /// Post-swap real token0 reserve, or available output capacity for Fluid.
    pub new_real_r0: U256,
    /// Post-swap real token1 reserve, or available output capacity for Fluid.
    pub new_real_r1: U256,
    /// Estimated execution gas for this flavor.
    pub estimated_gas: u64,
}

/// Quotes an exact-input shifted/virtual constant-product swap with ppm fees.
///
/// Guarantees:
/// - Output strictly rounded DOWN (`Rounding::Down`) and fee strictly rounded UP (`Rounding::Up`).
/// - Virtual invariant conservation:
///   `(new_real_r0 + virtual_r0) * (new_real_r1 + virtual_r1) >= (real_r0 + virtual_r0) * (real_r1 + virtual_r1)`.
/// - Output must be strictly below the real output reserve and at most the directional limit
///   when that limit is nonzero.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_shifted_cp_exact_in(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<ShiftedCpQuote, ProtocolError> {
    quote_shifted_cp(view, direction, amount_in, None)
}

/// Quotes a `SmarDex` constant-product step from native fictitious reserves in token order.
///
/// The real reserves bound withdrawals while the fictitious reserves set the price.
///
/// # Errors
///
/// Returns an error for invalid parameters, insufficient reserves, or arithmetic failure.
pub fn quote_smardex_exact_in(
    view: &ShiftedCpPoolView,
    fictitious: [U256; 2],
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, [U256; 2]), ProtocolError> {
    if view.flavor != ShiftedFlavor::SmardexFictitious {
        return Err(ProtocolError::InvalidParameters("expected SmarDex pool"));
    }
    let quote = quote_shifted_cp(view, direction, amount_in, Some(fictitious))?;
    let [r0, r1] = fictitious;
    let (add, sub) = match direction {
        SwapDirection::ZeroForOne => (r0, r1),
        SwapDirection::OneForZero => (r1, r0),
    };
    let next_in = add
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let next_out = sub
        .checked_sub(quote.amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let next = match direction {
        SwapDirection::ZeroForOne => [next_in, next_out],
        SwapDirection::OneForZero => [next_out, next_in],
    };
    Ok((quote, next))
}

fn quote_shifted_cp(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
    fictitious: Option<[U256; 2]>,
) -> Result<ShiftedCpQuote, ProtocolError> {
    if matches!(
        view.flavor,
        ShiftedFlavor::CarbonAsym | ShiftedFlavor::FluidDex
    ) {
        return Err(ProtocolError::InvalidParameters(
            "Carbon and Fluid require native order or curve state",
        ));
    }
    if let Some(res) = quote_shifted_cp_u128_fast(view, direction, amount_in, fictitious) {
        return res;
    }
    quote_shifted_cp_fallback(view, direction, amount_in, fictitious)
}

#[cold]
#[inline(never)]
fn quote_shifted_cp_fallback(
    view: &ShiftedCpPoolView,
    direction: SwapDirection,
    amount_in: U256,
    fictitious: Option<[U256; 2]>,
) -> Result<ShiftedCpQuote, ProtocolError> {
    let (real_in, real_out, virt_in, virt_out, fee_ppm, max_out) = match direction {
        SwapDirection::ZeroForOne => (
            view.real_r0,
            view.real_r1,
            view.virtual_r0,
            view.virtual_r1,
            view.fee_ppm_01,
            view.max_out_1,
        ),
        SwapDirection::OneForZero => (
            view.real_r1,
            view.real_r0,
            view.virtual_r1,
            view.virtual_r0,
            view.fee_ppm_10,
            view.max_out_0,
        ),
    };

    let fee_factor = u256_to_u512(checked_fee_factor(amount_in, fee_ppm)?);
    if real_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero real output reserve in shifted constant-product pool",
        });
    }

    let (eff_in, eff_out) = if let Some([r0, r1]) = fictitious {
        match direction {
            SwapDirection::ZeroForOne => (u256_to_u512(r0), u256_to_u512(r1)),
            SwapDirection::OneForZero => (u256_to_u512(r1), u256_to_u512(r0)),
        }
    } else {
        (
            u256_to_u512(real_in) + u256_to_u512(virt_in),
            u256_to_u512(real_out) + u256_to_u512(virt_out),
        )
    };
    if eff_in.is_zero() || eff_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero effective reserve in shifted constant-product pool",
        });
    }

    let fee_paid = mul_div_by_const_u64_up(amount_in, u64::from(fee_ppm), PPM_U64, RECIP_PPM)?;

    // Exact 512-bit shifted constant-product formula:
    // amount_out = floor((amount_in * (1_000_000 - fee_ppm) * eff_out) / (eff_in * 1_000_000 + amount_in * (1_000_000 - fee_ppm)))
    let amount_out =
        shifted_cp_amount_out(amount_in, fee_ppm, fee_factor, fee_paid, eff_in, eff_out)?;

    if amount_out >= real_out || (!max_out.is_zero() && amount_out > max_out) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "shifted constant-product output exceeds withdrawable liquidity",
        });
    }

    let new_real_in = real_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_real_out = real_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    let (new_real_r0, new_real_r1) = match direction {
        SwapDirection::ZeroForOne => (new_real_in, new_real_out),
        SwapDirection::OneForZero => (new_real_out, new_real_in),
    };

    Ok(ShiftedCpQuote {
        amount_in,
        amount_out,
        fee_paid,
        new_real_r0,
        new_real_r1,
        estimated_gas: gas_for_shifted_flavor(view.flavor),
    })
}

/// Expands a Carbon order's packed floating-point rate to its 48-bit fixed-point representation.
///
/// # Errors
///
/// Returns an error if the exponent exceeds the maximum accepted by Carbon.
pub fn decode_carbon_rate(encoded: u64) -> Result<u128, ProtocolError> {
    let exponent = encoded >> 48;
    if exponent > 48 {
        return Err(ProtocolError::InvalidParameters(
            "invalid Carbon rate exponent",
        ));
    }
    Ok(u128::from(encoded & ((1u64 << 48) - 1)) << exponent)
}

const OVERFLOW: ProtocolError = ProtocolError::Math(KernelMathError::Overflow);
const UNDERFLOW: ProtocolError = ProtocolError::Math(KernelMathError::Underflow);

/// Exact Möller-Granlund 2-by-1 reciprocals for odd factors `2*i + 1` (`1..=63`).
/// Removing trailing zeros maps any `factor = 2^k * odd` (`odd < 64`) directly into this table.
const CARBON_ODD_RECIP_TABLE: [u64; 32] = [
    0xffff_ffff_ffff_ffff,
    0x5555_5555_5555_5555,
    0x9999_9999_9999_9999,
    0x2492_4924_9249_2492,
    0xc71c_71c7_1c71_c71c,
    0x745d_1745_d174_5d17,
    0x3b13_b13b_13b1_3b13,
    0x1111_1111_1111_1111,
    0xe1e1_e1e1_e1e1_e1e1,
    0xaf28_6bca_1af2_86bc,
    0x8618_6186_1861_8618,
    0x642c_8590_b216_42c8,
    0x47ae_147a_e147_ae14,
    0x2f68_4bda_12f6_84bd,
    0x1a7b_9611_a7b9_611a,
    0x0842_1084_2108_4210,
    0xf07c_1f07_c1f0_7c1f,
    0xd41d_41d4_1d41_d41d,
    0xbacf_914c_1bac_f914,
    0xa41a_41a4_1a41_a41a,
    0x8f9c_18f9_c18f_9c18,
    0x7d05_f417_d05f_417d,
    0x6c16_c16c_16c1_6c16,
    0x5c98_82b9_3105_7262,
    0x4e5e_0a72_f053_9782,
    0x4141_4141_4141_4141,
    0x3521_cfb2_b78c_1352,
    0x29e4_129e_4129_e412,
    0x1f70_47dc_11f7_047d,
    0x15b1_e5f7_5270_d045,
    0x0c97_14fb_cda3_ac10,
    0x0410_4104_1041_0410,
];

#[expect(
    clippy::inline_always,
    reason = "register-resident 4-limb add on Carbon hot path"
)]
#[inline(always)]
fn carbon_add4_carry(lhs: [u64; 4], rhs: [u64; 4]) -> ([u64; 4], bool) {
    let (s0, c0) = lhs[0].overflowing_add(rhs[0]);
    let (t1, c1_lo) = lhs[1].overflowing_add(rhs[1]);
    let (s1, c1_hi) = t1.overflowing_add(u64::from(c0));
    let (t2, c2_lo) = lhs[2].overflowing_add(rhs[2]);
    let (s2, c2_hi) = t2.overflowing_add(u64::from(c1_lo || c1_hi));
    let (t3, c3_lo) = lhs[3].overflowing_add(rhs[3]);
    let (s3, c3_hi) = t3.overflowing_add(u64::from(c2_lo || c2_hi));
    ([s0, s1, s2, s3], c3_lo || c3_hi)
}

#[expect(
    clippy::inline_always,
    reason = "register-resident 4x1 multiply on Carbon hot path"
)]
#[inline(always)]
fn carbon_mul4_u64(a: [u64; 4], k: u64) -> [u64; 5] {
    carbon_mac4_u64([0, 0, 0, 0], a, k)
}

#[expect(
    clippy::inline_always,
    reason = "register-resident 4x1 multiply-accumulate on Carbon hot path"
)]
#[inline(always)]
fn carbon_mac4_u64(acc: [u64; 4], b: [u64; 4], k: u64) -> [u64; 5] {
    let kw = u128::from(k);
    let (r0, c0) = split_u128(
        u128::from(b[0])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(acc[0])),
    );
    let (r1, c1) = split_u128(
        u128::from(b[1])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(acc[1]))
            .wrapping_add(u128::from(c0)),
    );
    let (r2, c2) = split_u128(
        u128::from(b[2])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(acc[2]))
            .wrapping_add(u128::from(c1)),
    );
    let (r3, r4) = split_u128(
        u128::from(b[3])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(acc[3]))
            .wrapping_add(u128::from(c2)),
    );
    [r0, r1, r2, r3, r4]
}

#[expect(
    clippy::inline_always,
    reason = "register-resident 3x1 multiply on Carbon hot path"
)]
#[inline(always)]
fn carbon_mul3_u64(a: [u64; 3], k: u64) -> [u64; 4] {
    let kw = u128::from(k);
    let (p0, c0) = split_u128(u128::from(a[0]).wrapping_mul(kw));
    let (p1, c1) = split_u128(
        u128::from(a[1])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(c0)),
    );
    let (p2, p3) = split_u128(
        u128::from(a[2])
            .wrapping_mul(kw)
            .wrapping_add(u128::from(c1)),
    );
    [p0, p1, p2, p3]
}

#[expect(
    clippy::inline_always,
    reason = "skips zero high limb on <2^64 Carbon rate coefficients"
)]
#[inline(always)]
fn carbon_mul_u128_trimmed(lhs: u128, rhs: u128) -> [u64; 4] {
    let (b0, b1) = split_u128(rhs);
    if b1 == 0 {
        let [p0, p1, p2] = mul_u128_by_u64_to_u192(lhs, b0);
        [p0, p1, p2, 0]
    } else {
        mul_u128_wide(lhs, rhs)
    }
}

/// Computes exact `(z << 48)^2 = z^2 << 96` in 3 multiplies (`limb[0]` is always `0`).
#[expect(
    clippy::inline_always,
    reason = "keeps 6-limb scaled capacity square in registers"
)]
#[inline(always)]
fn carbon_sqr_u128_shl96(z: u128) -> [u64; 6] {
    let (z0, z1) = split_u128(z);
    let (p00_lo, p00_hi) = split_u128(u128::from(z0).wrapping_mul(u128::from(z0)));
    if z1 == 0 {
        return [
            0,
            p00_lo << 32,
            (p00_lo >> 32) | (p00_hi << 32),
            p00_hi >> 32,
            0,
            0,
        ];
    }
    let (p11_lo, p11_hi) = split_u128(u128::from(z1).wrapping_mul(u128::from(z1)));
    let (p01_lo, p01_hi) = split_u128(u128::from(z0).wrapping_mul(u128::from(z1)));
    let (s1, c1) = split_u128((u128::from(p01_lo) << 1).wrapping_add(u128::from(p00_hi)));
    let (s2, c2) = split_u128(
        (u128::from(p01_hi) << 1)
            .wrapping_add(u128::from(p11_lo))
            .wrapping_add(u128::from(c1)),
    );
    let s3 = p11_hi.wrapping_add(c2);
    [
        0,
        p00_lo << 32,
        (p00_lo >> 32) | (s1 << 32),
        (s1 >> 32) | (s2 << 32),
        (s2 >> 32) | (s3 << 32),
        s3 >> 32,
    ]
}

#[expect(
    clippy::inline_always,
    reason = "register-resident 256x128 widening multiply on Carbon path"
)]
#[inline(always)]
fn carbon_mul_u256_u128_to_u384(a: [u64; 4], b0: u64, b1: u64) -> [u64; 6] {
    let [p0, p1, p2, p3, p4] = carbon_mul4_u64(a, b0);
    if b1 == 0 {
        return [p0, p1, p2, p3, p4, 0];
    }
    let [q1, q2, q3, q4, q5] = carbon_mac4_u64([p1, p2, p3, p4], a, b1);
    [p0, q1, q2, q3, q4, q5]
}

#[expect(
    clippy::inline_always,
    reason = "skips zero high limbs of Carbon rate in numerator product"
)]
#[inline(always)]
fn carbon_mul_u256_wide_trim(a: [u64; 4], b: [u64; 4]) -> [u64; 8] {
    if (a[2] | a[3]) == 0 {
        if (b[2] | b[3]) == 0 {
            let p = carbon_mul_u128_trimmed(join_u128(a[0], a[1]), join_u128(b[0], b[1]));
            return [p[0], p[1], p[2], p[3], 0, 0, 0, 0];
        }
        let p = carbon_mul_u256_u128_to_u384(b, a[0], a[1]);
        return [p[0], p[1], p[2], p[3], p[4], p[5], 0, 0];
    }
    let [r0, r1, r2, r3, r4] = carbon_mul4_u64(b, a[0]);
    let [r1, r2, r3, r4, r5] = carbon_mac4_u64([r1, r2, r3, r4], b, a[1]);
    let [r2, r3, r4, r5, r6] = carbon_mac4_u64([r2, r3, r4, r5], b, a[2]);
    if a[3] == 0 {
        return [r0, r1, r2, r3, r4, r5, r6, 0];
    }
    let [r3, r4, r5, r6, r7] = carbon_mac4_u64([r3, r4, r5, r6], b, a[3]);
    [r0, r1, r2, r3, r4, r5, r6, r7]
}

/// Exact division-free `max(ceil(p / (2^256 - 1)), 1)` for `p < 2^352` (`6` limbs).
///
/// Since `2^256 = (2^256 - 1) + 1`, writing `p = hi * 2^256 + lo` gives
/// `p = hi * (2^256 - 1) + (lo + hi)` with `lo + hi < 2^256 + 2^96 < 2 * (2^256 - 1)`.
#[expect(
    clippy::inline_always,
    reason = "replaces U512::div_rem by 2^256-1 with Mersenne fold"
)]
#[inline(always)]
fn carbon_min_factor_u384(p: [u64; 6]) -> u128 {
    let hi = join_u128(p[4], p[5]);
    let ([s0, s1, s2, s3], carry) = carbon_add4_carry([p[0], p[1], p[2], p[3]], [p[4], p[5], 0, 0]);
    if carry {
        hi.wrapping_add(2)
    } else if (s0 | s1 | s2 | s3) == 0 {
        1
    } else {
        hi.wrapping_add(1)
    }
}

/// Computes `(ceil(cap_sq / factor), ceil(var / factor), floor(wi / factor))` in lockstep using a
/// single Möller-Granlund reciprocal.
///
/// Preconditions (guaranteed whenever `factor = carbon_min_factor_u384(max(cap_sq, var)) <= u64::MAX`):
/// `cap_sq[5] == 0`, `var[5] == 0`, `cap_sq[0] == 0`, and `cap_sq, var, wi < factor * 2^256`.
#[expect(
    clippy::inline_always,
    reason = "keeps 3-way interleaved division in registers"
)]
#[inline(always)]
fn carbon_triple_div_by_u64(
    cap_sq: [u64; 5],
    var: [u64; 5],
    wi: [u64; 4],
    factor: u64,
) -> ([u64; 4], [u64; 4], [u64; 4]) {
    let sh = factor.leading_zeros();
    let dn = factor.wrapping_shl(sh);
    let odd = factor.wrapping_shr(factor.trailing_zeros());
    let v = if odd < 64 {
        let [lo_byte, ..] = (odd >> 1).to_le_bytes();
        CARBON_ODD_RECIP_TABLE
            .get(usize::from(lo_byte))
            .copied()
            .unwrap_or(0)
    } else {
        reciprocal_2by1(dn)
    };
    let (a, b, c) = if sh == 0 {
        (cap_sq, var, [wi[0], wi[1], wi[2], wi[3], 0])
    } else {
        let inv = 64u32.wrapping_sub(sh);
        (
            [
                0,
                cap_sq[1].wrapping_shl(sh),
                cap_sq[2].wrapping_shl(sh) | cap_sq[1].wrapping_shr(inv),
                cap_sq[3].wrapping_shl(sh) | cap_sq[2].wrapping_shr(inv),
                cap_sq[4].wrapping_shl(sh) | cap_sq[3].wrapping_shr(inv),
            ],
            [
                var[0].wrapping_shl(sh),
                var[1].wrapping_shl(sh) | var[0].wrapping_shr(inv),
                var[2].wrapping_shl(sh) | var[1].wrapping_shr(inv),
                var[3].wrapping_shl(sh) | var[2].wrapping_shr(inv),
                var[4].wrapping_shl(sh) | var[3].wrapping_shr(inv),
            ],
            [
                wi[0].wrapping_shl(sh),
                wi[1].wrapping_shl(sh) | wi[0].wrapping_shr(inv),
                wi[2].wrapping_shl(sh) | wi[1].wrapping_shr(inv),
                wi[3].wrapping_shl(sh) | wi[2].wrapping_shr(inv),
                wi[3].wrapping_shr(inv),
            ],
        )
    };

    let (qa3, ra3) = udiv_2by1_norm(a[4], a[3], dn, v);
    let (qb3, rb3) = udiv_2by1_norm(b[4], b[3], dn, v);
    let (qc3, rc3) = if c[4] == 0 && c[3] < dn {
        (0, c[3])
    } else {
        udiv_2by1_norm(c[4], c[3], dn, v)
    };
    let (qa2, ra2) = udiv_2by1_norm(ra3, a[2], dn, v);
    let (qb2, rb2) = udiv_2by1_norm(rb3, b[2], dn, v);
    let (qc2, rc2) = udiv_2by1_norm(rc3, c[2], dn, v);
    let (qa1, ra1) = udiv_2by1_norm(ra2, a[1], dn, v);
    let (qb1, rb1) = udiv_2by1_norm(rb2, b[1], dn, v);
    let (qc1, rc1) = udiv_2by1_norm(rc2, c[1], dn, v);
    let (qa0, ra0) = udiv_2by1_norm(ra1, a[0], dn, v);
    let (qb0, rb0) = udiv_2by1_norm(rb1, b[0], dn, v);
    let (qc0, _) = udiv_2by1_norm(rc1, c[0], dn, v);

    let fixed = carbon_add4_carry([qa0, qa1, qa2, qa3], [u64::from(ra0 != 0), 0, 0, 0]).0;
    let variable = carbon_add4_carry([qb0, qb1, qb2, qb3], [u64::from(rb0 != 0), 0, 0, 0]).0;
    (fixed, variable, [qc0, qc1, qc2, qc3])
}

/// Knuth D3 trial quotient guaranteed in `{q_true, q_true + 1}` (exact with prob `> 1 - 2^-63`).
///
/// For `u_hi < 2^29` (every Carbon `q1` up to `2^94` wei, ~19.8B 18-dec tokens), uses a single
/// inline 64-bit hardware `div` (`num64 / den32`) with provable `q_true <= q <= q_true + 1`.
#[expect(
    clippy::inline_always,
    reason = "inlines single-div trial quotient into Knuth steps"
)]
#[inline(always)]
fn carbon_trial_q_knuth(u_hi: u64, u_mid: u64, u_lo: u64, d_hi: u64, d_lo: u64) -> u64 {
    if u_hi == 0 {
        return u64::from(u_mid >= d_hi);
    }
    if u_hi < (1u64 << 29) {
        return ((u_hi << 32) | (u_mid >> 32)) / (d_hi >> 32);
    }
    if u_hi >= d_hi {
        return u64::MAX;
    }
    let num = join_u128(u_mid, u_hi);
    let q = split_u128(num / u128::from(d_hi)).0;
    let rem = u_mid.wrapping_sub(q.wrapping_mul(d_hi));
    let lhs = join_u128(u_lo, rem);
    let prod = u128::from(q).wrapping_mul(u128::from(d_lo));
    if lhs >= prod {
        return q;
    }
    let deficit = prod.wrapping_sub(lhs);
    q.wrapping_sub(1)
        .wrapping_sub(u64::from(deficit > join_u128(d_lo, d_hi)))
}

#[expect(
    clippy::inline_always,
    reason = "extracts normalized top 3 words without shifting full arrays"
)]
#[inline(always)]
const fn carbon_top3_norm(hi: u64, mid: u64, lo: u64, sub: u64, sh: u32) -> (u64, u64, u64) {
    if sh == 0 {
        (hi, mid, lo)
    } else {
        let inv = 64u32.wrapping_sub(sh);
        (
            hi.wrapping_shl(sh) | mid.wrapping_shr(inv),
            mid.wrapping_shl(sh) | lo.wrapping_shr(inv),
            lo.wrapping_shl(sh) | sub.wrapping_shr(inv),
        )
    }
}

#[expect(
    clippy::inline_always,
    reason = "unshifted 5-by-4 Knuth quotient+remainder step"
)]
#[inline(always)]
fn carbon_div_5by4_rem(u: [u64; 5], d: [u64; 4], sh: u32, d_hi: u64, d_lo: u64) -> (u64, [u64; 4]) {
    let (u_hi, u_mid, u_lo) = carbon_top3_norm(u[4], u[3], u[2], u[1], sh);
    let mut q = carbon_trial_q_knuth(u_hi, u_mid, u_lo, d_hi, d_lo);
    let p = carbon_mul4_u64(d, q);
    let (r0, b0) = u[0].overflowing_sub(p[0]);
    let (t1, b1_lo) = u[1].overflowing_sub(p[1]);
    let (r1, b1_hi) = t1.overflowing_sub(u64::from(b0));
    let (t2, b2_lo) = u[2].overflowing_sub(p[2]);
    let (r2, b2_hi) = t2.overflowing_sub(u64::from(b1_lo || b1_hi));
    let (t3, b3_lo) = u[3].overflowing_sub(p[3]);
    let (r3, b3_hi) = t3.overflowing_sub(u64::from(b2_lo || b2_hi));
    let (t4, b4_lo) = u[4].overflowing_sub(p[4]);
    let (_, b4_hi) = t4.overflowing_sub(u64::from(b3_lo || b3_hi));
    let mut rem = [r0, r1, r2, r3];
    if b4_lo || b4_hi {
        q = q.wrapping_sub(1);
        rem = carbon_add4_carry(rem, d).0;
    }
    (q, rem)
}

#[expect(
    clippy::inline_always,
    reason = "quotient-only final 5-by-4 Knuth step"
)]
#[inline(always)]
fn carbon_div_5by4_qonly(u: [u64; 5], d: [u64; 4], sh: u32, d_hi: u64, d_lo: u64) -> u64 {
    let (u_hi, u_mid, u_lo) = carbon_top3_norm(u[4], u[3], u[2], u[1], sh);
    let q = carbon_trial_q_knuth(u_hi, u_mid, u_lo, d_hi, d_lo);
    let p = carbon_mul4_u64(d, q);
    let over = (p[4], p[3], p[2], p[1], p[0]) > (u[4], u[3], u[2], u[1], u[0]);
    q.wrapping_sub(u64::from(over))
}

#[expect(
    clippy::inline_always,
    reason = "unshifted 4-by-3 Knuth quotient+remainder step"
)]
#[inline(always)]
fn carbon_div_4by3_rem(u: [u64; 4], d: [u64; 3], sh: u32, d_hi: u64, d_lo: u64) -> (u64, [u64; 3]) {
    let (u_hi, u_mid, u_lo) = carbon_top3_norm(u[3], u[2], u[1], u[0], sh);
    let mut q = carbon_trial_q_knuth(u_hi, u_mid, u_lo, d_hi, d_lo);
    let p = carbon_mul3_u64(d, q);
    let (r0, b0) = u[0].overflowing_sub(p[0]);
    let (t1, b1_lo) = u[1].overflowing_sub(p[1]);
    let (r1, b1_hi) = t1.overflowing_sub(u64::from(b0));
    let (t2, b2_lo) = u[2].overflowing_sub(p[2]);
    let (r2, b2_hi) = t2.overflowing_sub(u64::from(b1_lo || b1_hi));
    let (t3, b3_lo) = u[3].overflowing_sub(p[3]);
    let (_, b3_hi) = t3.overflowing_sub(u64::from(b2_lo || b2_hi));
    let rem = if b3_lo || b3_hi {
        q = q.wrapping_sub(1);
        let ([nr0, nr1, nr2, _], _) = carbon_add4_carry([r0, r1, r2, 0], [d[0], d[1], d[2], 0]);
        [nr0, nr1, nr2]
    } else {
        [r0, r1, r2]
    };
    (q, rem)
}

#[expect(
    clippy::inline_always,
    reason = "quotient-only final 4-by-3 Knuth step"
)]
#[inline(always)]
fn carbon_div_4by3_qonly(u: [u64; 4], d: [u64; 3], sh: u32, d_hi: u64, d_lo: u64) -> u64 {
    let (u_hi, u_mid, u_lo) = carbon_top3_norm(u[3], u[2], u[1], u[0], sh);
    let q = carbon_trial_q_knuth(u_hi, u_mid, u_lo, d_hi, d_lo);
    let p = carbon_mul3_u64(d, q);
    let over = (p[3], p[2], p[1], p[0]) > (u[3], u[2], u[1], u[0]);
    q.wrapping_sub(u64::from(over))
}

/// Computes `floor(a * b / d)` when the quotient fits in `u128`; returns `None` iff `q >= 2^128`.
/// Caller ensures `d != 0`.
#[expect(
    clippy::inline_always,
    reason = "single tail-merged call site avoids 96-byte argument copies"
)]
#[inline(always)]
fn carbon_mul_div_down_to_u128(a: [u64; 4], b: [u64; 4], d: [u64; 4]) -> Option<u128> {
    let prod = carbon_mul_u256_wide_trim(a, b);
    if d[3] != 0 {
        if (prod[6] | prod[7]) != 0
            || (prod[5], prod[4], prod[3], prod[2]) >= (d[3], d[2], d[1], d[0])
        {
            return None;
        }
        let sh = d[3].leading_zeros();
        let (d_hi, d_lo, _) = carbon_top3_norm(d[3], d[2], d[1], d[0], sh);
        let (q1, r) =
            if prod[5] == 0 && (prod[4], prod[3], prod[2], prod[1]) < (d[3], d[2], d[1], d[0]) {
                if prod[4] == 0 && (prod[3], prod[2], prod[1], prod[0]) < (d[3], d[2], d[1], d[0]) {
                    return Some(0);
                }
                (0, [prod[1], prod[2], prod[3], prod[4]])
            } else {
                carbon_div_5by4_rem(
                    [prod[1], prod[2], prod[3], prod[4], prod[5]],
                    d,
                    sh,
                    d_hi,
                    d_lo,
                )
            };
        let q0 = carbon_div_5by4_qonly([prod[0], r[0], r[1], r[2], r[3]], d, sh, d_hi, d_lo);
        return Some(join_u128(q0, q1));
    }
    if d[2] != 0 {
        if (prod[5] | prod[6] | prod[7]) != 0 || (prod[4], prod[3], prod[2]) >= (d[2], d[1], d[0]) {
            return None;
        }
        let sh = d[2].leading_zeros();
        let (d_hi, d_lo, _) = carbon_top3_norm(d[2], d[1], d[0], 0, sh);
        let d3 = [d[0], d[1], d[2]];
        let (q1, r) = if prod[4] == 0 && (prod[3], prod[2], prod[1]) < (d[2], d[1], d[0]) {
            if prod[3] == 0 && (prod[2], prod[1], prod[0]) < (d[2], d[1], d[0]) {
                return Some(0);
            }
            (0, [prod[1], prod[2], prod[3]])
        } else {
            carbon_div_4by3_rem([prod[1], prod[2], prod[3], prod[4]], d3, sh, d_hi, d_lo)
        };
        let q0 = carbon_div_4by3_qonly([prod[0], r[0], r[1], r[2]], d3, sh, d_hi, d_lo);
        return Some(join_u128(q0, q1));
    }
    let d128 = join_u128(d[0], d[1]);
    if (prod[4] | prod[5] | prod[6] | prod[7]) != 0 || join_u128(prod[2], prod[3]) >= d128 {
        return None;
    }
    Some(div_u256_by_u128_exact(
        [prod[0], prod[1], prod[2], prod[3]],
        d128,
    ))
}

#[cold]
#[inline(never)]
fn carbon_trade_denom_overflow_fallback(
    order: CarbonOrder,
    rate: [u64; 4],
    wi: [u64; 4],
) -> Result<u128, ProtocolError> {
    let sc = U256::from(order.z) << 48usize;
    let scale = mul_div_up(sc, sc, U256::from_limbs(wi))?;
    let q = U256::from_limbs(rate) / U256::from(order.a).checked_add(scale).ok_or(OVERFLOW)?;
    u128::try_from(q).map_err(|_| ProtocolError::InsufficientLiquidity {
        pool_id: None,
        detail: "Carbon output exceeds the target order's inventory",
    })
}

#[cold]
#[inline(never)]
fn carbon_trade_wide_factor_fallback(
    order: CarbonOrder,
    rate: [u64; 4],
    wi: [u64; 4],
    factor: u128,
) -> Result<u128, ProtocolError> {
    let sc = U256::from(order.z) << 48usize;
    let wi_u = U256::from_limbs(wi);
    let f_u = U256::from(factor);
    let fixed = mul_div_up(sc, sc, f_u)?;
    let variable = mul_div_up(wi_u, U256::from(order.a), f_u)?;
    if let Some(denominator) = fixed.checked_add(variable) {
        let q = mul_div_down(U256::from_limbs(rate), wi_u / f_u, denominator)?;
        u128::try_from(q).map_err(|_| ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Carbon output exceeds the target order's inventory",
        })
    } else {
        carbon_trade_denom_overflow_fallback(order, rate, wi)
    }
}

/// Computes the gross target amount of a Carbon `tradeBySourceAmount` action.
///
/// # Errors
///
/// Returns an error for a disabled or invalid order, a trade above inventory or an overflow.
#[expect(
    clippy::too_many_lines,
    reason = "register-resident Carbon curve kernel with U256 and Mersenne-scaled U512 paths"
)]
pub fn carbon_trade_by_source_amount(
    order: CarbonOrder,
    source_amount: u128,
) -> Result<u128, ProtocolError> {
    if order.y > order.z || order.a >= (1u128 << 96) || order.b >= (1u128 << 96) {
        return Err(ProtocolError::InvalidParameters("invalid Carbon order"));
    }
    if order.a == 0 {
        if order.b == 0 {
            return Err(ProtocolError::InvalidParameters(
                "Carbon target order is disabled",
            ));
        }
        // Exact `floor(source_amount * b^2 / 2^96)` via 5-limb product shift (zero divisions).
        let [s0, s1, s2, _] = mul_u128_wide(order.b, order.b);
        let (i0, i1) = split_u128(source_amount);
        // `b < 2^96 => b^2 < 2^192`, `source_amount < 2^128 => product < 2^320` (5 limbs).
        let (p0, c0) = split_u128(u128::from(i0).wrapping_mul(u128::from(s0)));
        let (t1_lo, t1_hi) = split_u128(
            u128::from(i0)
                .wrapping_mul(u128::from(s1))
                .wrapping_add(u128::from(c0)),
        );
        let (p1, c1b) = split_u128(
            u128::from(i1)
                .wrapping_mul(u128::from(s0))
                .wrapping_add(u128::from(t1_lo)),
        );
        let (t2_lo, t2_hi) = split_u128(
            u128::from(i0)
                .wrapping_mul(u128::from(s2))
                .wrapping_add(u128::from(t1_hi))
                .wrapping_add(u128::from(c1b)),
        );
        let (p2, c2b) = split_u128(
            u128::from(i1)
                .wrapping_mul(u128::from(s1))
                .wrapping_add(u128::from(t2_lo)),
        );
        let (p3, p4) = split_u128(
            u128::from(i1)
                .wrapping_mul(u128::from(s2))
                .wrapping_add(u128::from(t2_hi))
                .wrapping_add(u128::from(c2b)),
        );
        let _ = p0;
        if ((p3 >> 32) | p4) != 0 {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Carbon output exceeds the target order's inventory",
            });
        }
        let output = join_u128((p1 >> 32) | (p2 << 32), (p2 >> 32) | (p3 << 32));
        if output > order.y {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Carbon output exceeds the target order's inventory",
            });
        }
        return Ok(output);
    }
    if source_amount == 0 {
        if order.z == 0 {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        return Ok(0);
    }

    let rate = carbon_add4_carry(
        carbon_mul_u128_trimmed(order.y, order.a),
        carbon_mul_u128_trimmed(order.z, order.b),
    )
    .0;
    let wi = if (rate[2] | rate[3]) == 0 {
        carbon_mul_u128_trimmed(join_u128(rate[0], rate[1]), source_amount)
    } else {
        let (i0, i1) = split_u128(source_amount);
        let wi_full = carbon_mul_u256_u128_to_u384(rate, i0, i1);
        if (wi_full[4] | wi_full[5]) != 0 {
            return Err(OVERFLOW);
        }
        [wi_full[0], wi_full[1], wi_full[2], wi_full[3]]
    };

    let cap_sq = carbon_sqr_u128_shl96(order.z);
    let (a0, a1) = split_u128(order.a);
    let var = carbon_mul_u256_u128_to_u384(wi, a0, a1);

    let (wi_eff, fixed, variable) = if (cap_sq[4] | cap_sq[5] | var[4] | var[5]) == 0 {
        (
            wi,
            [cap_sq[0], cap_sq[1], cap_sq[2], cap_sq[3]],
            [var[0], var[1], var[2], var[3]],
        )
    } else {
        let max_p = if (
            cap_sq[5], cap_sq[4], cap_sq[3], cap_sq[2], cap_sq[1], cap_sq[0],
        ) >= (var[5], var[4], var[3], var[2], var[1], var[0])
        {
            cap_sq
        } else {
            var
        };
        let factor = carbon_min_factor_u384(max_p);
        if let Ok(factor_u64) = u64::try_from(factor) {
            let (f, v, w) = carbon_triple_div_by_u64(
                [cap_sq[0], cap_sq[1], cap_sq[2], cap_sq[3], cap_sq[4]],
                [var[0], var[1], var[2], var[3], var[4]],
                wi,
                factor_u64,
            );
            (w, f, v)
        } else {
            let output = carbon_trade_wide_factor_fallback(order, rate, wi, factor)?;
            if output > order.y {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Carbon output exceeds the target order's inventory",
                });
            }
            return Ok(output);
        }
    };

    let (denom, denom_overflow) = carbon_add4_carry(fixed, variable);
    let output = if denom_overflow {
        carbon_trade_denom_overflow_fallback(order, rate, wi)?
    } else {
        if (denom[0] | denom[1] | denom[2] | denom[3]) == 0 {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        // `denom >= variable >= wi_eff`, so `floor(rate * wi_eff / denom) <= rate < 2^225 < 2^256`;
        // any quotient >= 2^128 therefore exceeds `order.y <= u128::MAX` (`InsufficientLiquidity`).
        match carbon_mul_div_down_to_u128(rate, wi_eff, denom) {
            Some(q) => q,
            None => {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Carbon output exceeds the target order's inventory",
                });
            }
        }
    };

    if output > order.y {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Carbon output exceeds the target order's inventory",
        });
    }
    Ok(output)
}

/// Quotes a Carbon exact-input strategy swap and returns both post-swap orders.
///
/// # Errors
///
/// Returns an error for missing strategy identity, invalid input or insufficient order inventory.
pub fn quote_carbon_exact_in(
    orders: [CarbonOrder; 2],
    strategy_id: U256,
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, [CarbonOrder; 2]), ProtocolError> {
    if strategy_id.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Carbon execution requires a verified strategy ID",
        ));
    }
    let _fee_factor = checked_fee_factor(amount_in, fee_ppm)?;
    let dx = u128::try_from(amount_in).map_err(|_| OVERFLOW)?;
    let [mut first, mut second] = orders;
    let (source, target) = match direction {
        SwapDirection::ZeroForOne => (&mut first, &mut second),
        SwapDirection::OneForZero => (&mut second, &mut first),
    };
    if target.y == 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Carbon target order has no inventory",
        });
    }
    let gross = carbon_trade_by_source_amount(*target, dx)?;
    target.y -= gross;
    source.y = source.y.checked_add(dx).ok_or(OVERFLOW)?;
    source.z = source.z.max(source.y);

    // The controller charges trade-by-source fees on target output after updating the orders.
    let fee_factor_u64 = u64::from(1_000_000u32.wrapping_sub(fee_ppm));
    let amount_out_u128 = mul_div_u128_by_const_down(gross, fee_factor_u64, PPM_U64, RECIP_PPM);
    Ok((
        ShiftedCpQuote {
            amount_in,
            amount_out: U256::from(amount_out_u128),
            fee_paid: U256::from(gross.wrapping_sub(amount_out_u128)),
            new_real_r0: U256::from(first.y),
            new_real_r1: U256::from(second.y),
            estimated_gas: gas_for_shifted_flavor(ShiftedFlavor::CarbonAsym),
        },
        [first, second],
    ))
}

#[derive(Clone, Copy)]
struct FluidCurve {
    reserve_in: U256,
    reserve_out: U256,
    cap: U256,
    enabled: bool,
}

impl FluidCurve {
    fn from_pair(
        reserves: [U256Bytes; 2],
        caps: [U256Bytes; 2],
        enabled_bit: u8,
        direction: SwapDirection,
    ) -> Result<Self, ProtocolError> {
        let [reserve_in, reserve_out] =
            directional_pair(reserves, direction).map(U256Bytes::to_u256);
        let [_, cap] = directional_pair(caps, direction).map(U256Bytes::to_u256);
        let enabled = enabled_bit != 0;
        if enabled && (reserve_in.is_zero() || reserve_out.is_zero()) {
            return Err(ProtocolError::InvalidParameters(
                "enabled Fluid curve lacks imaginary reserves",
            ));
        }
        Ok(Self {
            reserve_in,
            reserve_out,
            cap,
            enabled,
        })
    }

    fn amount_out(self, net: U256) -> Result<U256, ProtocolError> {
        if net.is_zero() {
            return Ok(U256::ZERO);
        }
        let denom = self.reserve_in.checked_add(net).ok_or(OVERFLOW)?;
        mul_div_down_u256_fast(net, self.reserve_out, denom)
    }

    fn amount_out_le_cap(self, net: U256) -> Result<bool, ProtocolError> {
        if net.is_zero() {
            return Ok(true);
        }
        // Since `reserve_in > 0` for enabled curves, `floor(net * reserve_out / (reserve_in + net)) < reserve_out`.
        if self.cap >= self.reserve_out {
            return Ok(true);
        }
        let [n0, n1, n2, n3] = *net.as_limbs();
        let [ri0, ri1, ri2, ri3] = *self.reserve_in.as_limbs();
        let [ro0, ro1, ro2, ro3] = *self.reserve_out.as_limbs();
        let [c0, c1, c2, c3] = *self.cap.as_limbs();
        if (n2 | n3 | ri2 | ri3 | ro2 | ro3 | c2 | c3) == 0 {
            let net_u128 = join_u128(n0, n1);
            let res_in = join_u128(ri0, ri1);
            let res_out = join_u128(ro0, ro1);
            let cap_u128 = join_u128(c0, c1);
            if let Some(den) = res_in.checked_add(net_u128)
                && let Some(cap_plus_one) = cap_u128.checked_add(1)
            {
                // `floor(N / D) <= cap  <==>  N < (cap + 1) * D` (zero divisions!).
                let lhs = mul_u128_wide(net_u128, res_out);
                let rhs = mul_u128_wide(cap_plus_one, den);
                return Ok(cmp_limbs_4(lhs, rhs) == core::cmp::Ordering::Less);
            }
        }
        Ok(self.amount_out(net)? <= self.cap)
    }

    fn max_input(self, amount: U256, net: U256, fee_factor: U256) -> Result<U256, ProtocolError> {
        if !self.enabled || self.cap.is_zero() {
            return Ok(U256::ZERO);
        }
        if self.amount_out_le_cap(net)? {
            return Ok(amount);
        }
        // Invert the floor of the output, then invert the per-curve fee floor.
        let first_forbidden_out = self.cap + U256::ONE;
        let first_forbidden_net = mul_div_up_u256_fast(
            first_forbidden_out,
            self.reserve_in,
            self.reserve_out - first_forbidden_out,
        )?;
        Ok(mul_div_up_u256_fast(first_forbidden_net, PPM_DENOM, fee_factor)? - U256::ONE)
    }

    #[inline]
    fn root_u128(self) -> Option<u128> {
        let [ri0, ri1, ri2, ri3] = *self.reserve_in.as_limbs();
        let [ro0, ro1, ro2, ro3] = *self.reserve_out.as_limbs();
        if (ri2 | ri3 | ro2 | ro3) != 0 {
            return None;
        }
        let prod = mul_u128_wide(join_u128(ri0, ri1), join_u128(ro0, ro1));
        let (p0, c0) = split_u128(u128::from(prod[0]).wrapping_mul(u128::from(WAD_U64)));
        let (p1, c1) = split_u128(
            u128::from(prod[1])
                .wrapping_mul(u128::from(WAD_U64))
                .wrapping_add(u128::from(c0)),
        );
        let (p2, c2) = split_u128(
            u128::from(prod[2])
                .wrapping_mul(u128::from(WAD_U64))
                .wrapping_add(u128::from(c1)),
        );
        let (p3, ov) = split_u128(
            u128::from(prod[3])
                .wrapping_mul(u128::from(WAD_U64))
                .wrapping_add(u128::from(c2)),
        );
        if ov != 0 {
            return None;
        }
        Some(isqrt_u256_to_u128([p0, p1, p2, p3]))
    }

    fn root(self) -> Result<U512, ProtocolError> {
        if let Some(root) = self.root_u128() {
            return Ok(U512::from(root));
        }
        if let Some(prod_256) = self.reserve_in.checked_mul(self.reserve_out)
            && let Some(scaled_256) = prod_256.checked_mul(WAD)
        {
            return Ok(u256_to_u512(isqrt_u256_fast(scaled_256)));
        }
        let product = u256_to_u512(self.reserve_in) * u256_to_u512(self.reserve_out);
        Ok(isqrt_u512_fast(
            product.checked_mul(WAD_U512).ok_or(OVERFLOW)?,
        ))
    }

    fn swap(
        self,
        input: U256,
        fee_factor_u64: u64,
        retained_factor_u64: u64,
    ) -> Result<(Self, U256, U256), ProtocolError> {
        if input.is_zero() {
            return Ok((self, U256::ZERO, U256::ZERO));
        }
        let net = mul_div_by_const_u64_down(input, fee_factor_u64, PPM_U64, RECIP_PPM)?;
        let output = self.amount_out(net)?;
        let retained = mul_div_by_const_u64_down(
            input,
            retained_factor_u64,
            FLUID_RETAINED_DENOM_U64,
            RECIP_1E8,
        )?;
        Ok((
            Self {
                reserve_in: self.reserve_in.checked_add(retained).ok_or(OVERFLOW)?,
                reserve_out: self.reserve_out.checked_sub(output).ok_or(UNDERFLOW)?,
                cap: self.cap.checked_sub(output).ok_or(UNDERFLOW)?,
                enabled: self.enabled,
            },
            output,
            input - net,
        ))
    }
}

const fn directional_pair<T: Copy>([first, second]: [T; 2], direction: SwapDirection) -> [T; 2] {
    match direction {
        SwapDirection::ZeroForOne => [first, second],
        SwapDirection::OneForZero => [second, first],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FluidSplitPolicy {
    Constrained,
    OnChain,
}

fn fluid_split(
    collateral: FluidCurve,
    debt: FluidCurve,
    amount: U256,
    fee_factor: U256,
    fee_factor_u64: u64,
    policy: FluidSplitPolicy,
) -> Result<U256, ProtocolError> {
    let net_all = mul_div_by_const_u64_down(amount, fee_factor_u64, PPM_U64, RECIP_PPM)?;
    let upper = collateral.max_input(amount, net_all, fee_factor)?;
    let lower = amount - debt.max_input(amount, net_all, fee_factor)?;
    if upper < lower {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds combined directional capacity",
        });
    }
    if lower == upper && policy == FluidSplitPolicy::Constrained {
        return Ok(lower);
    }

    let ideal = match (collateral.enabled, debt.enabled) {
        (false, _) => U256::ZERO,
        (true, false) => amount,
        (true, true) => fluid_routing_in(collateral, debt, amount)?,
    };
    if policy == FluidSplitPolicy::OnChain && !(lower..=upper).contains(&ideal) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid's on-chain split exceeds a directional cap",
        });
    }
    Ok(ideal.clamp(lower, upper))
}

fn fluid_routing_in(
    collateral: FluidCurve,
    debt: FluidCurve,
    amount: U256,
) -> Result<U256, ProtocolError> {
    if let (Some(col_root), Some(debt_root)) = (collateral.root_u128(), debt.root_u128()) {
        let [ci0, ci1, ci2, ci3] = *collateral.reserve_in.as_limbs();
        let [di0, di1, di2, di3] = *debt.reserve_in.as_limbs();
        let [a0, a1, a2, a3] = *amount.as_limbs();
        if (ci2 | ci3 | di2 | di3 | a2 | a3) == 0 {
            let amt128 = join_u128(a0, a1);
            let ci128 = join_u128(ci0, ci1);
            let di128 = join_u128(di0, di1);
            if let Some(sum_in) = di128.checked_add(amt128)
                && let Some(den) = col_root.checked_add(debt_root)
                && den != 0
            {
                let left = mul_u128_wide(sum_in, col_root);
                let right = mul_u128_wide(ci128, debt_root);
                let Some(diff) = sub_limbs_4(left, right) else {
                    return Ok(U256::ZERO);
                };
                if let Some((ideal, _)) = div_rem_u256_by_u128_to_u128_checked(diff, den) {
                    return Ok(U256::from(ideal.min(amt128)));
                }
            }
        }
    }
    let col_root = collateral.root()?;
    let debt_root = debt.root()?;
    let cl = col_root.as_limbs();
    let dl = debt_root.as_limbs();
    if (cl[4] | cl[5] | cl[6] | cl[7] | dl[4] | dl[5] | dl[6] | dl[7]) == 0 {
        let col_256 = U256::from_limbs([cl[0], cl[1], cl[2], cl[3]]);
        let debt_256 = U256::from_limbs([dl[0], dl[1], dl[2], dl[3]]);
        if let Some(sum_in) = debt.reserve_in.checked_add(amount)
            && let Some(left) = sum_in.checked_mul(col_256)
            && let Some(right) = collateral.reserve_in.checked_mul(debt_256)
            && let Some(den) = col_256.checked_add(debt_256)
            && !den.is_zero()
        {
            let diff = left.saturating_sub(right);
            let ideal = diff.checked_div(den).unwrap_or(U256::ZERO);
            return Ok(ideal.min(amount));
        }
    }
    let left = (u256_to_u512(debt.reserve_in) + u256_to_u512(amount))
        .checked_mul(col_root)
        .ok_or(OVERFLOW)?;
    let right = u256_to_u512(collateral.reserve_in)
        .checked_mul(debt_root)
        .ok_or(OVERFLOW)?;
    let ideal = left.saturating_sub(right) / (col_root + debt_root);
    u512_to_u256(ideal.min(u256_to_u512(amount)))
}

/// Quotes a Fluid DEX T1 swap against its two imaginary reserve curves and directional caps.
///
/// Amounts are in raw token units and the returned curves remain in the DEX's 12-decimal units.
/// The normal optimal split follows the resolver. When it exceeds a cap this computes a
/// capacity-constrained split. The core independently applies its own split and execution guards.
///
/// # Errors
///
/// Returns an error for missing liquidity, invalid input, or arithmetic overflow.
pub fn quote_fluid_t1_exact_in(
    curves: FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError> {
    quote_fluid_t1_with_policy(
        curves,
        token_decimals,
        fee_ppm,
        direction,
        amount_in,
        FluidSplitPolicy::Constrained,
    )
}

#[derive(Clone, Copy, Debug)]
enum FluidDiv128 {
    One,
    U64(Recip64),
    U128(Recip128),
}

impl FluidDiv128 {
    #[inline]
    fn new(den: u128) -> Self {
        let (d0, d1) = split_u128(den);
        if d1 != 0 {
            Self::U128(Recip128::new(den))
        } else if d0 == 1 {
            Self::One
        } else {
            Self::U64(Recip64::new(d0))
        }
    }

    #[inline]
    fn div_u256_exact(self, limbs: [u64; 4]) -> Option<u128> {
        match self {
            Self::One => Some(join_u128(limbs[0], limbs[1])),
            Self::U64(r) => Some(r.div_u192_to_u128(limbs[0], limbs[1], limbs[2])),
            Self::U128(r) => r.div_rem_u256_to_u128_checked(limbs).map(|(q, _)| q),
        }
    }
}

/// Prepared immutable read-only Fluid DEX T1 context precomputing dual 256-bit square roots
/// (`col_root`, `debt_root`), split denominator reciprocal, and exact directional cap input
/// ceilings once per pool state, matching [`quote_fluid_t1_with_policy`] to 0 wei.
#[derive(Clone, Copy, Debug)]
pub(super) struct PreparedFluidT1 {
    inp: FluidU128Inputs,
    col_cap_max_in: u128,
    debt_cap_max_in: u128,
    col_root: u128,
    right: [u64; 4],
    den_div: FluidDiv128,
    onchain_half_total: u128,
    policy: FluidSplitPolicy,
}

#[inline]
fn fluid_curve_cap_max_in(
    reserve_in: u128,
    reserve_out: u128,
    cap: u128,
    fee_factor_u64: u64,
) -> u128 {
    if cap == 0 {
        return 0;
    }
    if cap >= reserve_out {
        return u128::MAX;
    }
    cap.checked_add(1)
        .and_then(|c| fluid_max_input_u128_capped(reserve_in, reserve_out, c, fee_factor_u64))
        .unwrap_or(u128::MAX)
}

impl PreparedFluidT1 {
    /// Prepares a read-only `u128` Fluid DEX T1 context matching [`quote_fluid_t1_with_policy`],
    /// returning `None` for invalid parameters or `> u128` reserves so the caller falls back
    /// without heap allocation.
    #[inline]
    pub(super) fn try_prepare(
        curves: &FluidDualCurve,
        token_decimals: [u8; 2],
        fee_ppm: u32,
        direction: SwapDirection,
        policy: FluidSplitPolicy,
    ) -> Option<Self> {
        if fee_ppm >= 1_000_000 || curves.revenue_cut_percent > 100 {
            return None;
        }
        let inp = FluidU128Inputs::extract(curves, token_decimals, fee_ppm, direction)?;
        if !inp.reserves_valid() {
            return None;
        }
        let total = (if inp.col_enabled { inp.col_in_res } else { 0 })
            .checked_add(if inp.debt_enabled { inp.debt_in_res } else { 0 })?;
        let (col_root, right, den_div) = if inp.col_enabled && inp.debt_enabled {
            let (c_root, d_root) = isqrt_u256_pair(
                fluid_root_arg_u256(inp.col_in_res, inp.col_out_res)?,
                fluid_root_arg_u256(inp.debt_in_res, inp.debt_out_res)?,
            );
            let den = c_root.checked_add(d_root)?;
            if den == 0 {
                return None;
            }
            (
                c_root,
                mul_u128_wide(inp.col_in_res, d_root),
                FluidDiv128::new(den),
            )
        } else {
            (0, [0; 4], FluidDiv128::One)
        };
        Some(Self {
            col_cap_max_in: if inp.col_enabled {
                fluid_curve_cap_max_in(
                    inp.col_in_res,
                    inp.col_out_res,
                    inp.col_cap,
                    inp.fee_factor_u64,
                )
            } else {
                0
            },
            debt_cap_max_in: if inp.debt_enabled {
                fluid_curve_cap_max_in(
                    inp.debt_in_res,
                    inp.debt_out_res,
                    inp.debt_cap,
                    inp.fee_factor_u64,
                )
            } else {
                0
            },
            inp,
            col_root,
            right,
            den_div,
            onchain_half_total: total >> 1,
            policy,
        })
    }

    /// Evaluates an exact read-only `(amount_out, fee_paid)` on the cached `u128` path, returning
    /// `None` only when `amount_in` or intermediates require full `U256` fallback.
    #[inline]
    pub(super) fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        let inp = &self.inp;
        let raw_in = u256_to_u128_fast(amount_in)?;
        if raw_in == 0 {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let amount = inp.in_scale.adjust(raw_in)?;
        if amount == 0 {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        if self.policy == FluidSplitPolicy::OnChain
            && let Err(err) = fluid_check_onchain_limits(raw_in, amount, self.onchain_half_total)
        {
            return Some(Err(err));
        }
        let upper = amount.min(self.col_cap_max_in);
        let lower = amount.saturating_sub(self.debt_cap_max_in);
        if upper < lower {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Fluid input exceeds combined directional capacity",
            }));
        }
        let col_input = if lower == upper && self.policy == FluidSplitPolicy::Constrained {
            lower
        } else {
            let ideal = match (inp.col_enabled, inp.debt_enabled) {
                (false, _) => 0,
                (true, false) => amount,
                (true, true) => {
                    let left = mul_u128_wide(inp.debt_in_res.checked_add(amount)?, self.col_root);
                    match sub_limbs_4(left, self.right) {
                        Some(diff) => self.den_div.div_u256_exact(diff)?.min(amount),
                        None => 0,
                    }
                }
            };
            if self.policy == FluidSplitPolicy::OnChain && !(lower..=upper).contains(&ideal) {
                return Some(Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Fluid's on-chain split exceeds a directional cap",
                }));
            }
            ideal.max(lower).min(upper)
        };
        let (col_out, col_fee, debt_out, debt_fee) =
            fluid_dual_outputs_u128(inp, col_input, amount.wrapping_sub(col_input))?;
        let amount_out = inp
            .out_scale
            .normalize(col_out)?
            .checked_add(inp.out_scale.normalize(debt_out)?)?;
        let fee_paid = inp.in_scale.normalize(col_fee.checked_add(debt_fee)?)?;
        Some(Ok((U256::from(amount_out), U256::from(fee_paid))))
    }
}

#[expect(
    clippy::large_types_passed_by_value,
    reason = "matches public quote_fluid_t1_exact_in signature"
)]
pub(super) fn quote_fluid_t1_with_policy(
    curves: FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
    policy: FluidSplitPolicy,
) -> Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError> {
    if let Some(res) = quote_fluid_t1_u128_fast(
        &curves,
        token_decimals,
        fee_ppm,
        direction,
        amount_in,
        policy,
    ) {
        return res;
    }
    quote_fluid_t1_fallback(
        &curves,
        token_decimals,
        fee_ppm,
        direction,
        amount_in,
        policy,
    )
}

#[cold]
#[inline(never)]
fn quote_fluid_t1_fallback(
    curves_ref: &FluidDualCurve,
    token_decimals: [u8; 2],
    fee_ppm: u32,
    direction: SwapDirection,
    amount_in: U256,
    policy: FluidSplitPolicy,
) -> Result<(ShiftedCpQuote, FluidDualCurve), ProtocolError> {
    let mut curves = *curves_ref;
    let fee_factor = checked_fee_factor(amount_in, fee_ppm)?;
    let fee_factor_u64 = u64::from(1_000_000u32.wrapping_sub(fee_ppm));
    if curves.revenue_cut_percent > 100 {
        return Err(ProtocolError::InvalidParameters(
            "invalid Fluid revenue cut",
        ));
    }
    let retained_factor_u64 =
        u64::from(100_000_000 - fee_ppm * u32::from(curves.revenue_cut_percent));
    let [in_decimals, out_decimals] = directional_pair(token_decimals, direction);
    let amount = adjust_fluid_t1_reserve(amount_in, in_decimals)?;
    if amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let collateral = FluidCurve::from_pair(
        [curves.col_r0, curves.col_r1],
        [curves.col_max_out_0, curves.col_max_out_1],
        curves.flags & FluidDualCurve::COLLATERAL_ENABLED,
        direction,
    )?;
    let debt = FluidCurve::from_pair(
        [curves.debt_r0, curves.debt_r1],
        [curves.debt_max_out_0, curves.debt_max_out_1],
        curves.flags & FluidDualCurve::DEBT_ENABLED,
        direction,
    )?;
    if policy == FluidSplitPolicy::OnChain {
        check_fluid_execution_input(amount_in, amount, collateral, debt)?;
    }
    let col_in = fluid_split(collateral, debt, amount, fee_factor, fee_factor_u64, policy)?;
    let (col, col_out, col_fee) = collateral.swap(col_in, fee_factor_u64, retained_factor_u64)?;
    let (debt, debt_out, debt_fee) =
        debt.swap(amount - col_in, fee_factor_u64, retained_factor_u64)?;

    [curves.col_r0, curves.col_r1] =
        directional_pair([col.reserve_in, col.reserve_out], direction).map(U256Bytes::from);
    [curves.debt_r0, curves.debt_r1] =
        directional_pair([debt.reserve_in, debt.reserve_out], direction).map(U256Bytes::from);
    match direction {
        SwapDirection::ZeroForOne => {
            curves.col_max_out_1 = col.cap.into();
            curves.debt_max_out_1 = debt.cap.into();
        }
        SwapDirection::OneForZero => {
            curves.col_max_out_0 = col.cap.into();
            curves.debt_max_out_0 = debt.cap.into();
        }
    }

    // The core converts each curve's output independently before summing.
    let amount_out = normalize_fluid_t1_reserve(col_out, out_decimals)?
        .checked_add(normalize_fluid_t1_reserve(debt_out, out_decimals)?)
        .ok_or(OVERFLOW)?;
    let fee_paid = normalize_fluid_t1_reserve(col_fee + debt_fee, in_decimals)?;
    let reserve0 = curves
        .col_max_out_0
        .to_u256()
        .checked_add(curves.debt_max_out_0.to_u256())
        .ok_or(OVERFLOW)?;
    let reserve1 = curves
        .col_max_out_1
        .to_u256()
        .checked_add(curves.debt_max_out_1.to_u256())
        .ok_or(OVERFLOW)?;
    let [decimals0, decimals1] = token_decimals;
    Ok((
        ShiftedCpQuote {
            amount_in,
            amount_out,
            fee_paid,
            new_real_r0: normalize_fluid_t1_reserve(reserve0, decimals0)?,
            new_real_r1: normalize_fluid_t1_reserve(reserve1, decimals1)?,
            estimated_gas: gas_for_shifted_flavor(ShiftedFlavor::FluidDex),
        },
        curves,
    ))
}

fn check_fluid_execution_input(
    raw: U256,
    adjusted: U256,
    collateral: FluidCurve,
    debt: FluidCurve,
) -> Result<(), ProtocolError> {
    if raw < U256::from(100)
        || raw.bit_len() > 128
        || adjusted < U256::from(1_000_000)
        || adjusted.bit_len() > 96
    {
        return Err(ProtocolError::InvalidParameters(
            "Fluid input is outside the core's raw or adjusted amount range",
        ));
    }
    let enabled_reserve = |curve: FluidCurve| {
        if curve.enabled {
            u256_to_u512(curve.reserve_in)
        } else {
            U512::ZERO
        }
    };
    let total = enabled_reserve(collateral) + enabled_reserve(debt);
    if u256_to_u512(adjusted) > total / U512::from(2) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Fluid input exceeds half the enabled imaginary input reserves",
        });
    }
    Ok(())
}

fn checked_fee_factor(amount: U256, fee_ppm: u32) -> Result<U256, ProtocolError> {
    if amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if fee_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "swap fee_ppm must be < 1_000_000",
        ));
    }
    Ok(PPM_DENOM - U256::from(fee_ppm))
}

/// Converts raw token units to the Fluid DEX T1 core's adjusted 12-decimal units.
///
/// # Errors
///
/// Returns an arithmetic error if conversion overflows.
pub fn adjust_fluid_t1_reserve(raw: U256, token_decimals: u8) -> Result<U256, ProtocolError> {
    rescale_fluid_t1(raw, 12, token_decimals)
}

fn rescale_fluid_t1(
    amount: U256,
    to_decimals: u8,
    from_decimals: u8,
) -> Result<U256, ProtocolError> {
    let diff = to_decimals.abs_diff(from_decimals);
    if diff == 0 || amount.is_zero() {
        return Ok(amount);
    }
    if let Some(&factor_u64) = POW10_U64.get(usize::from(diff)) {
        if to_decimals < from_decimals {
            return Ok(div_u256_by_u64(amount, factor_u64));
        }
        let [a0, a1, a2, a3] = *amount.as_limbs();
        if (a2 | a3) == 0 {
            let [p0, p1, p2] = mul_u128_by_u64_to_u192(join_u128(a0, a1), factor_u64);
            return Ok(U256::from_limbs([p0, p1, p2, 0]));
        }
        return amount.checked_mul(U256::from(factor_u64)).ok_or(OVERFLOW);
    }
    let factor = U256::from(10u64)
        .checked_pow(U256::from(diff))
        .ok_or(OVERFLOW)?;
    if to_decimals < from_decimals {
        Ok(amount / factor)
    } else {
        amount.checked_mul(factor).ok_or(OVERFLOW)
    }
}

/// Converts a Fluid DEX T1 core reserve from 12-decimal adjusted units to token atomic units.
///
/// Use adjusted reserves from the DEX core or the resolver's adjusted-reserve endpoint.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] if the conversion overflows.
pub fn normalize_fluid_t1_reserve(
    adjusted: U256,
    token_decimals: u8,
) -> Result<U256, ProtocolError> {
    rescale_fluid_t1(adjusted, token_decimals, 12)
}

/// Quotes an exact-input shifted constant-product swap with an exact `1e18` WAD swap fee
/// (used by Balancer v3 `ReClamm` virtual-balance pools).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
pub fn quote_shifted_cp_wad_fee(
    real_in: U256,
    real_out: U256,
    virt_in: U256,
    virt_out: U256,
    amount_in: U256,
    swap_fee_wad: u64,
) -> Result<(U256, U256, U256, U256), ProtocolError> {
    if let Some(res) = quote_shifted_cp_wad_fee_u128_fast(
        real_in,
        real_out,
        virt_in,
        virt_out,
        amount_in,
        swap_fee_wad,
    ) {
        return res;
    }
    quote_shifted_cp_wad_fee_fallback(
        real_in,
        real_out,
        virt_in,
        virt_out,
        amount_in,
        swap_fee_wad,
    )
}

#[cold]
#[inline(never)]
fn quote_shifted_cp_wad_fee_fallback(
    real_in: U256,
    real_out: U256,
    virt_in: U256,
    virt_out: U256,
    amount_in: U256,
    swap_fee_wad: u64,
) -> Result<(U256, U256, U256, U256), ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let fee_wad = U256::from(swap_fee_wad);
    if fee_wad >= WAD {
        return Err(ProtocolError::InvalidParameters(
            "shifted constant-product swap_fee_wad must be < 1e18",
        ));
    }
    if real_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero real output reserve in ReClamm pool",
        });
    }
    let eff_in = u256_to_u512(real_in)
        .checked_add(u256_to_u512(virt_in))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let eff_out = u256_to_u512(real_out)
        .checked_add(u256_to_u512(virt_out))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if eff_in.is_zero() || eff_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero effective reserve in ReClamm pool",
        });
    }

    let fee_paid = mul_div_by_const_u64_up(amount_in, swap_fee_wad, WAD_U64, RECIP_WAD)?;
    let dx_net = amount_in
        .checked_sub(fee_paid)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    if dx_net.is_zero() {
        let new_in = real_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return Ok((U256::ZERO, fee_paid, new_in, real_out));
    }

    let el_in = eff_in.as_limbs();
    let el_out = eff_out.as_limbs();
    let amount_out = if (el_in[4]
        | el_in[5]
        | el_in[6]
        | el_in[7]
        | el_out[4]
        | el_out[5]
        | el_out[6]
        | el_out[7])
        == 0
    {
        let eff_in_256 = U256::from_limbs([el_in[0], el_in[1], el_in[2], el_in[3]]);
        let eff_out_256 = U256::from_limbs([el_out[0], el_out[1], el_out[2], el_out[3]]);
        if let Some(denom_256) = eff_in_256.checked_add(dx_net) {
            mul_div_down_u256_fast(dx_net, eff_out_256, denom_256)?
        } else {
            let dx_512 = u256_to_u512(dx_net);
            let denom = eff_in
                .checked_add(dx_512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            u512_to_u256(mul_div_u512(dx_512, eff_out, denom, Rounding::Down)?)?
        }
    } else {
        let dx_512 = u256_to_u512(dx_net);
        let denom = eff_in
            .checked_add(dx_512)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        u512_to_u256(mul_div_u512(dx_512, eff_out, denom, Rounding::Down)?)?
    };

    if amount_out >= real_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "ReClamm output exceeds real withdrawable reserve",
        });
    }

    let new_real_in = real_in
        .checked_add(amount_in)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_real_out = real_out
        .checked_sub(amount_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

    Ok((amount_out, fee_paid, new_real_in, new_real_out))
}

/// Default estimated gas by [`ShiftedFlavor`].
#[must_use]
pub const fn gas_for_shifted_flavor(flavor: ShiftedFlavor) -> u64 {
    match flavor {
        ShiftedFlavor::FluidDex => 135_000,
        ShiftedFlavor::KyberDmm | ShiftedFlavor::SmardexFictitious => 118_000,
        ShiftedFlavor::BancorV3 | ShiftedFlavor::CarbonAsym => 130_000,
    }
}

#[cfg(test)]
mod smardex_tests {
    use super::*;

    #[test]
    fn fictitious_reserves_below_real_reserves_set_the_price() {
        let view = ShiftedCpPoolView {
            flavor: ShiftedFlavor::SmardexFictitious,
            real_r0: U256::from(2_000u16),
            real_r1: U256::from(3_000u16),
            virtual_r0: U256::ZERO,
            virtual_r1: U256::ZERO,
            fee_ppm_01: 0,
            fee_ppm_10: 0,
            strategy_id: U256::ZERO,
            max_out_0: U256::ZERO,
            max_out_1: U256::ZERO,
        };
        let fictitious = [U256::from(100u8), U256::from(200u8)];
        let (q, next) = quote_smardex_exact_in(
            &view,
            fictitious,
            SwapDirection::ZeroForOne,
            U256::from(100u8),
        )
        .unwrap();
        assert_eq!(q.amount_out, U256::from(100u8));
        assert_eq!(
            [q.new_real_r0, q.new_real_r1],
            [U256::from(2_100u16), U256::from(2_900u16)]
        );
        assert_eq!(next, [U256::from(200u8), U256::from(100u8)]);
        assert!(
            quote_smardex_exact_in(
                &ShiftedCpPoolView {
                    real_r1: U256::from(100u8),
                    ..view
                },
                fictitious,
                SwapDirection::ZeroForOne,
                U256::from(100u8),
            )
            .is_err()
        );
    }

    #[test]
    fn isqrt_and_rescale_fluid_t1_match_reference_across_boundaries() {
        use crate::math::fixed::{isqrt_u256, isqrt_u512};

        let mut u512_samples = vec![
            U512::ZERO,
            U512::ONE,
            U512::from(u64::MAX),
            U512::from(u128::MAX),
            u256_to_u512(U256::MAX),
            U512::MAX,
        ];
        for shift in [63usize, 127, 192, 255] {
            let k = (U512::ONE << shift) + U512::from(7u64);
            let sq = k * k;
            u512_samples.push(sq - U512::ONE);
            u512_samples.push(sq);
            u512_samples.push(sq + U512::ONE);
        }
        for n in u512_samples {
            assert_eq!(isqrt_u512_fast(n), isqrt_u512(n), "isqrt_u512 mismatch");
        }
        for n256 in [U256::ZERO, U256::ONE, U256::from(u128::MAX), U256::MAX] {
            assert_eq!(isqrt_u256_fast(n256), isqrt_u256(n256));
        }

        // Cover diff == 0 (12), diff <= 19 LUT (0, 6, 8, 18, 24), and diff > 19 fallback (32).
        let amt = U256::from(123_456_789_012_345_678_901_234_567u128);
        for dec in [0u8, 6, 8, 12, 18, 24, 32] {
            let factor = U256::from(10u64).pow(U256::from(12u8.abs_diff(dec)));
            let expected_adj = if 12 < dec { amt / factor } else { amt * factor };
            assert_eq!(adjust_fluid_t1_reserve(amt, dec).unwrap(), expected_adj);
            let expected_norm = if dec < 12 { amt / factor } else { amt * factor };
            assert_eq!(normalize_fluid_t1_reserve(amt, dec).unwrap(), expected_norm);
        }
    }

    #[test]
    fn fluid_t1_u128_u256_and_u512_overflow_boundaries_and_carbon_kyber_parity() {
        // Fluid T1 normal (<= 128-bit) and stress 150-bit reserves hitting U512 isqrt + routing.
        let big_r = (U256::ONE << 120usize) * U256::from(1_000_000u64);
        let half_r = big_r >> 1usize;
        let qtr_r = big_r >> 2usize;
        let fluid_huge = FluidDualCurve {
            col_r0: big_r.into(),
            col_r1: big_r.into(),
            debt_r0: half_r.into(),
            debt_r1: half_r.into(),
            col_max_out_0: qtr_r.into(),
            col_max_out_1: qtr_r.into(),
            debt_max_out_0: qtr_r.into(),
            debt_max_out_1: qtr_r.into(),
            flags: FluidDualCurve::COLLATERAL_ENABLED | FluidDualCurve::DEBT_ENABLED,
            revenue_cut_percent: 10,
        };
        let dx_huge = big_r >> 6usize;
        let (q_huge, post_huge) =
            quote_fluid_t1_exact_in(fluid_huge, [18, 6], 100, SwapDirection::ZeroForOne, dx_huge)
                .unwrap();
        assert!(q_huge.amount_out > U256::ZERO);
        assert!(post_huge.col_r1.to_u256() < big_r);
        assert!(post_huge.debt_r1.to_u256() < half_r);

        // Carbon normal U256 fast path and huge U512 scaling fallback path.
        let normal_order = CarbonOrder {
            y: 50_000_000_000_000_000_000_000u128,
            z: 100_000_000_000_000_000_000_000u128,
            a: 1u128 << 46,
            b: 1u128 << 48,
        };
        let out_norm =
            carbon_trade_by_source_amount(normal_order, 10_000_000_000_000_000_000u128).unwrap();
        assert!(out_norm > 0 && out_norm <= normal_order.y);

        // Forces `scaled_capacity^2 > U256::MAX` (triggering the `U512` `carbon_min_factor`
        // fallback path) while keeping `rate * input <= U256::MAX`.
        let huge_order = CarbonOrder {
            y: 1u128 << 85,
            z: 1u128 << 86,
            a: 1u128 << 50,
            b: 1u128 << 50,
        };
        let out_huge = carbon_trade_by_source_amount(huge_order, 1u128 << 60).unwrap();
        assert!(out_huge > 0 && out_huge <= huge_order.y);

        // KyberDMM normal U256 path and huge reserve U512 fallback path.
        let huge_kyber = ShiftedCpPoolView {
            flavor: ShiftedFlavor::KyberDmm,
            real_r0: U256::ONE << 140usize,
            real_r1: U256::ONE << 140usize,
            virtual_r0: U256::ONE << 142usize,
            virtual_r1: U256::ONE << 142usize,
            fee_ppm_01: 400,
            fee_ppm_10: 400,
            strategy_id: U256::ZERO,
            max_out_0: U256::ZERO,
            max_out_1: U256::ZERO,
        };
        let kq = quote_shifted_cp_exact_in(
            &huge_kyber,
            SwapDirection::ZeroForOne,
            U256::ONE << 130usize,
        )
        .unwrap();
        assert!(kq.amount_out > U256::ZERO && kq.amount_out < huge_kyber.real_r1);
    }

    #[test]
    fn division_free_isqrt_and_pair_match_reference_adversarially() {
        use crate::math::fixed::{isqrt_u256, isqrt_u512};

        let mut samples: Vec<U256> = vec![
            U256::ZERO,
            U256::ONE,
            U256::from(2u8),
            U256::from(3u8),
            U256::from(4u8),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::MAX,
        ];
        for shift in 1usize..=127 {
            let root = U256::ONE << shift;
            let sq = root * root;
            for delta in [U256::ZERO, U256::ONE] {
                if sq > delta {
                    samples.push(sq - delta);
                }
                if let Some(v) = sq.checked_add(delta) {
                    samples.push(v);
                }
            }
            let minus_one = root - U256::ONE;
            let sq_m1 = minus_one * minus_one;
            samples.push(sq_m1);
            if sq_m1 > U256::ZERO {
                samples.push(sq_m1 - U256::ONE);
            }
            samples.push(sq_m1 + U256::ONE);
        }
        // Extreme top-end roots near 2^128 - 1 (perfect-square minus 1 boundaries).
        for offset in 1u128..=32 {
            let root = U256::from(u128::MAX - offset + 1);
            let sq = root * root;
            samples.push(sq - U256::ONE);
            samples.push(sq);
            if let Some(p) = sq.checked_add(U256::ONE) {
                samples.push(p);
            }
        }
        // Deterministic xorshift64* sweep across all 256-bit magnitudes & LUT bucket edges.
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            s.wrapping_mul(0x2545_f491_4f6c_dd1du64)
        };
        for i in 0..1_024u16 {
            let shift = usize::from(i % 256);
            let raw = U256::from_limbs([next_u64(), next_u64(), next_u64(), next_u64()]);
            samples.push(raw >> shift);
        }

        for pair in samples.chunks(2) {
            let a = pair.first().copied().unwrap();
            let b = pair.get(1).copied().unwrap_or(U256::MAX);
            let exp_a = isqrt_u256(a);
            let exp_b = isqrt_u256(b);
            assert_eq!(U256::from(isqrt_u256_to_u128(*a.as_limbs())), exp_a);
            assert_eq!(U256::from(isqrt_u256_to_u128(*b.as_limbs())), exp_b);
            let (pa, pb) = isqrt_u256_pair(*a.as_limbs(), *b.as_limbs());
            assert_eq!(U256::from(pa), exp_a);
            assert_eq!(U256::from(pb), exp_b);
        }

        // Exercise cold multi-step fixup path with deliberately perturbed initial guesses.
        for n in [
            U256::from(1u8),
            U256::from(u128::MAX),
            U256::from(u128::MAX - 1) * U256::from(u128::MAX - 1) - U256::ONE,
            U256::MAX,
        ] {
            let exact = u128::try_from(isqrt_u256(n)).unwrap();
            for delta in -4i128..=4 {
                let guess = if delta < 0 {
                    exact.saturating_sub(delta.unsigned_abs())
                } else {
                    exact.saturating_add(delta.unsigned_abs())
                };
                assert_eq!(isqrt_u256_fixup(guess, *n.as_limbs()), exact);
            }
        }

        // U512 isqrt around 510/511/512-bit boundaries.
        for shift in [254usize, 255] {
            let base = U512::ONE << shift;
            for root in [base, base + U512::ONE, (U512::ONE << 256) - U512::ONE] {
                let sq = root * root;
                for v in [sq - U512::ONE, sq, sq + U512::ONE] {
                    assert_eq!(isqrt_u512_fast(v), isqrt_u512(v));
                }
            }
        }
    }

    #[test]
    fn u256_by_u128_exact_div_and_pair_match_u256_div_rem() {
        let denoms: [u128; 14] = [
            1,
            2,
            3,
            100,
            10_000,
            u128::from(PPM_U64),
            u128::from(FLUID_RETAINED_DENOM_U64),
            u128::from(WAD_U64),
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) + 1,
            (1u128 << 127) + 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        let mut s = 0x243f_6a88_85a3_08d3u64;
        let mut next_u64 = || {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            s.wrapping_mul(0x2545_f491_4f6c_dd1du64)
        };
        for &d in &denoms {
            let du = U256::from(d);
            // Include Knuth `u2 == d1` edge cases (`q = u64::MAX` / `u64::MAX - 1`) and `q = u128::MAX`.
            let quot_cases: [u128; 6] = [
                0,
                1,
                u128::from(u64::MAX),
                u128::from(u64::MAX) - 1,
                (u128::from(u64::MAX) << 64) | u128::from(u64::MAX - 1),
                u128::MAX,
            ];
            for &q in &quot_cases {
                for &rem in &[0u128, 1, d.saturating_sub(1)] {
                    let rem = rem % d;
                    let num = U256::from(q) * du + U256::from(rem);
                    let limbs = *num.as_limbs();
                    assert_eq!(div_u256_by_u128_exact(limbs, d), q);
                    assert_eq!(
                        div_rem_u256_by_u128_to_u128_checked(limbs, d),
                        Some((q, rem != 0))
                    );
                }
            }
            // Overflow check: `q == 2^128` must return `None` from checked division.
            let over = (U256::ONE << 128usize) * du;
            if d < u128::MAX {
                assert_eq!(
                    div_rem_u256_by_u128_to_u128_checked(*over.as_limbs(), d),
                    None
                );
            }
            // Random bounded pairs for `div_u256_by_u128_exact_pair`.
            for _ in 0..32 {
                let d2_idx =
                    usize::try_from(next_u64() % u64::try_from(denoms.len()).unwrap()).unwrap();
                let d2 = denoms.get(d2_idx).copied().unwrap();
                let qa = join_u128(next_u64(), next_u64());
                let qb = join_u128(next_u64(), next_u64());
                let ra = join_u128(next_u64(), next_u64()) % d;
                let rb = join_u128(next_u64(), next_u64()) % d2;
                let na = U256::from(qa) * du + U256::from(ra);
                let nb = U256::from(qb) * U256::from(d2) + U256::from(rb);
                assert_eq!(
                    div_u256_by_u128_exact_pair(*na.as_limbs(), d, *nb.as_limbs(), d2),
                    (qa, qb)
                );
            }
        }
    }

    #[test]
    fn fluid_t1_fast_path_matches_fallback_across_all_edge_cases() {
        let base_curves = FluidDualCurve {
            col_r0: U256::from(50_000_000_000_000_000_000u128).into(),
            col_r1: U256::from(47_000_000_000_000_000_000u128).into(),
            debt_r0: U256::from(30_000_000_000_000_000_000u128).into(),
            debt_r1: U256::from(33_000_000_000_000_000_000u128).into(),
            col_max_out_0: U256::from(20_000_000_000_000_000_000u128).into(),
            col_max_out_1: U256::from(19_000_000_000_000_000_000u128).into(),
            debt_max_out_0: U256::from(15_000_000_000_000_000_000u128).into(),
            debt_max_out_1: U256::from(14_000_000_000_000_000_000u128).into(),
            flags: FluidDualCurve::COLLATERAL_ENABLED | FluidDualCurve::DEBT_ENABLED,
            revenue_cut_percent: 10,
        };
        let curve_variants = [
            base_curves,
            FluidDualCurve {
                flags: FluidDualCurve::COLLATERAL_ENABLED,
                revenue_cut_percent: 0,
                ..base_curves
            },
            FluidDualCurve {
                flags: FluidDualCurve::DEBT_ENABLED,
                revenue_cut_percent: 100,
                ..base_curves
            },
            FluidDualCurve {
                flags: 0,
                ..base_curves
            },
            FluidDualCurve {
                revenue_cut_percent: 101,
                ..base_curves
            },
            FluidDualCurve {
                col_max_out_1: U256::from(47_000_000_000_000_000_000u128 - 1).into(),
                debt_max_out_1: U256::from(33_000_000_000_000_000_000u128).into(),
                col_max_out_0: U256::from(50_000_000_000_000_000_000u128 + 10).into(),
                debt_max_out_0: U256::from(1_000_000u128).into(),
                ..base_curves
            },
            FluidDualCurve {
                col_max_out_1: U256::from(100_000_000_000_000u128).into(),
                debt_max_out_1: U256::from(200_000_000_000_000u128).into(),
                ..base_curves
            },
            FluidDualCurve {
                debt_r1: U256::ZERO.into(),
                ..base_curves
            },
        ];
        let decimal_pairs = [
            [6u8, 18],
            [8, 18],
            [18, 6],
            [12, 12],
            [24, 6],
            [0, 18],
            [35, 18],
        ];
        let fees = [0u32, 100, 3_000, 999_999, 1_000_000];
        let amounts = [
            U256::ZERO,
            U256::ONE,
            U256::from(99u64),
            U256::from(100u64),
            U256::from(999_999u64),
            U256::from(1_000_000u64),
            U256::from(500_000_000_000_000_000u128),
            U256::from(25_000_000_000_000_000_000u128),
            (U256::ONE << 96usize) - U256::ONE,
            U256::ONE << 96usize,
        ];
        for curves in curve_variants {
            for decimals in decimal_pairs {
                for fee_ppm in fees {
                    for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
                        for policy in [FluidSplitPolicy::Constrained, FluidSplitPolicy::OnChain] {
                            for amount_in in amounts {
                                let expected = quote_fluid_t1_fallback(
                                    &curves, decimals, fee_ppm, dir, amount_in, policy,
                                )
                                .map_err(|err| format!("{err:?}"));
                                let actual = quote_fluid_t1_with_policy(
                                    curves, decimals, fee_ppm, dir, amount_in, policy,
                                )
                                .map_err(|err| format!("{err:?}"));
                                assert_eq!(
                                    actual, expected,
                                    "Fluid fast/fallback mismatch: dec={decimals:?} fee={fee_ppm} dir={dir:?} policy={policy:?} amt={amount_in}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn shifted_cp_reclamm_and_carbon_a0_fast_paths_match_reference() {
        let base_view = ShiftedCpPoolView {
            flavor: ShiftedFlavor::KyberDmm,
            real_r0: U256::from(10_000_000_000_000_000_000u128),
            real_r1: U256::from(20_000_000_000_000_000_000u128),
            virtual_r0: U256::from(5_000_000_000_000_000_000u128),
            virtual_r1: U256::from(7_000_000_000_000_000_000u128),
            fee_ppm_01: 300,
            fee_ppm_10: 500,
            strategy_id: U256::ZERO,
            max_out_0: U256::ZERO,
            max_out_1: U256::from(15_000_000_000_000_000_000u128),
        };
        for view in [
            base_view,
            ShiftedCpPoolView {
                real_r1: U256::ZERO,
                ..base_view
            },
            ShiftedCpPoolView {
                fee_ppm_01: 0,
                fee_ppm_10: 1_000_000,
                ..base_view
            },
            ShiftedCpPoolView {
                virtual_r0: U256::ZERO,
                virtual_r1: U256::ZERO,
                ..base_view
            },
        ] {
            for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
                for amt in [
                    U256::ZERO,
                    U256::ONE,
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(100_000_000_000_000_000_000u128),
                ] {
                    assert_eq!(
                        quote_shifted_cp_exact_in(&view, dir, amt)
                            .map_err(|err| format!("{err:?}")),
                        quote_shifted_cp_fallback(&view, dir, amt, None)
                            .map_err(|err| format!("{err:?}"))
                    );
                }
            }
        }

        for swap_fee_wad in [0u64, 1, 3_000_000_000_000_000, WAD_U64 - 1, WAD_U64] {
            for real_out in [U256::ZERO, U256::from(10_000_000_000_000_000_000u128)] {
                for amt in [
                    U256::ZERO,
                    U256::ONE,
                    U256::from(1_000_000_000_000_000_000u128),
                    U256::from(1_000_000_000_000_000_000_000u128),
                ] {
                    assert_eq!(
                        quote_shifted_cp_wad_fee(
                            U256::from(10_000_000_000_000_000_000u128),
                            real_out,
                            U256::from(2_000_000_000_000_000_000u128),
                            U256::from(3_000_000_000_000_000_000u128),
                            amt,
                            swap_fee_wad,
                        )
                        .map_err(|err| format!("{err:?}")),
                        quote_shifted_cp_wad_fee_fallback(
                            U256::from(10_000_000_000_000_000_000u128),
                            real_out,
                            U256::from(2_000_000_000_000_000_000u128),
                            U256::from(3_000_000_000_000_000_000u128),
                            amt,
                            swap_fee_wad,
                        )
                        .map_err(|err| format!("{err:?}"))
                    );
                }
            }
        }
    }

    #[test]
    fn carbon_a0_five_limb_shift_matches_mul_div_down() {
        let denom_2_96 = U256::ONE << 96usize;
        for b in [1u128, (1u128 << 48), (1u128 << 64) - 1, (1u128 << 96) - 1] {
            for source in [0u128, 1, u128::from(u64::MAX), 1u128 << 96, u128::MAX] {
                let expected_u256 = mul_div_down(
                    U256::from(source),
                    U256::from(b) * U256::from(b),
                    denom_2_96,
                )
                .unwrap();
                let order = CarbonOrder {
                    y: u128::MAX,
                    z: u128::MAX,
                    a: 0,
                    b,
                };
                let got = carbon_trade_by_source_amount(order, source);
                if expected_u256 > U256::from(u128::MAX) {
                    assert!(matches!(
                        got,
                        Err(ProtocolError::InsufficientLiquidity { .. })
                    ));
                } else {
                    assert_eq!(got.unwrap(), u128::try_from(expected_u256).unwrap());
                }
            }
        }
    }

    fn carbon_trade_u512_reference(
        order: CarbonOrder,
        source_amount: u128,
    ) -> Result<u128, ProtocolError> {
        use crate::math::fixed::div_ceil_u512;

        if order.y > order.z || order.a >= (1u128 << 96) || order.b >= (1u128 << 96) {
            return Err(ProtocolError::InvalidParameters("invalid Carbon order"));
        }
        let input = U256::from(source_amount);
        let a = U256::from(order.a);
        let b = U256::from(order.b);
        let output = if a.is_zero() {
            if b.is_zero() {
                return Err(ProtocolError::InvalidParameters(
                    "Carbon target order is disabled",
                ));
            }
            mul_div_down(input, b * b, U256::ONE << 96usize)?
        } else {
            let inventory = U256::from(order.y);
            let capacity = U256::from(order.z);
            let scaled_capacity = capacity << 48usize;
            let rate = inventory * a + capacity * b;
            let weighted_input = rate.checked_mul(input).ok_or(OVERFLOW)?;
            if let Some(fixed_256) = scaled_capacity.checked_mul(scaled_capacity)
                && let Some(var_256) = weighted_input.checked_mul(a)
            {
                if let Some(denominator) = fixed_256.checked_add(var_256) {
                    mul_div_down(rate, weighted_input, denominator)?
                } else {
                    let scale = mul_div_up(scaled_capacity, scaled_capacity, weighted_input)?;
                    rate / a.checked_add(scale).ok_or(OVERFLOW)?
                }
            } else {
                let capacity_sq = u256_to_u512(scaled_capacity) * u256_to_u512(scaled_capacity);
                let variable = u256_to_u512(weighted_input) * u256_to_u512(a);
                let factor = u512_to_u256(
                    div_ceil_u512(capacity_sq.max(variable), u256_to_u512(U256::MAX))?
                        .max(U512::ONE),
                )?;
                let fixed = mul_div_up(scaled_capacity, scaled_capacity, factor)?;
                let variable = mul_div_up(weighted_input, a, factor)?;
                if let Some(denominator) = fixed.checked_add(variable) {
                    mul_div_down(rate, weighted_input / factor, denominator)?
                } else {
                    let scale = mul_div_up(scaled_capacity, scaled_capacity, weighted_input)?;
                    rate / a.checked_add(scale).ok_or(OVERFLOW)?
                }
            }
        };
        if output > U256::from(order.y) {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Carbon output exceeds the target order's inventory",
            });
        }
        u128::try_from(output).map_err(|_| OVERFLOW)
    }

    #[test]
    fn carbon_fast_mersenne_and_bounded_div_matches_edges() {
        for idx in 0usize..32 {
            let odd = u64::try_from(2 * idx + 1).unwrap();
            let dn = odd << odd.leading_zeros();
            assert_eq!(
                CARBON_ODD_RECIP_TABLE.get(idx).copied(),
                Some(reciprocal_2by1(dn))
            );
        }

        let mk = |y, z, a, b, dx| (CarbonOrder { y, z, a, b }, dx);
        let m96 = (1u128 << 96) - 1;
        let edges = [
            mk(0, 0, 1, 1, 0),
            mk(0, 0, 1, 1, 1),
            mk(0, 100, 1, 1, 0),
            mk(0, 1u128 << 90, 1, 1, 0),
            mk(1, 1, 1, 1, 1),
            mk(10, 10, 1, 0, 1u128 << 120),
            mk(
                1u128 << 80,
                1u128 << 80,
                1u128 << 95,
                1u128 << 95,
                1u128 << 80,
            ),
            mk(
                1u128 << 86,
                1u128 << 86,
                1u128 << 50,
                1u128 << 50,
                1u128 << 60,
            ),
            mk(
                1u128 << 100,
                1u128 << 100,
                1u128 << 60,
                1u128 << 60,
                1u128 << 70,
            ),
            mk(1u128 << 111, 1u128 << 111, 1, 1, 1),
            mk((1u128 << 112) - 1, (1u128 << 112) - 1, 1, 1, 1),
            mk(u128::MAX, u128::MAX, m96, m96, 1),
            mk(u128::MAX, u128::MAX, m96, m96, 1u128 << 30),
            mk(u128::MAX, u128::MAX, m96, m96, 1u128 << 64),
        ];
        for (order, dx) in edges {
            assert_eq!(
                format!("{:?}", carbon_trade_by_source_amount(order, dx)),
                format!("{:?}", carbon_trade_u512_reference(order, dx)),
                "edge mismatch for {order:?} dx={dx}"
            );
        }
    }

    #[test]
    fn carbon_fast_mersenne_and_bounded_div_matches_fuzz() {
        let mut seed = 0x51a7_c0de_1234_5678u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..10_000 {
            let z_bits = u32::try_from((next() % 128) + 1).unwrap();
            let cap = join_u128(next(), next()) >> (128 - z_bits);
            let inv = if cap == 0 {
                0
            } else {
                join_u128(next(), next()) % cap.saturating_add(1).max(1)
            }
            .min(cap);
            let a_bits = u32::try_from((next() % 96) + 1).unwrap();
            let b_bits = u32::try_from((next() % 96) + 1).unwrap();
            let slope = (join_u128(next(), next()) >> (128 - a_bits)) & ((1u128 << 96) - 1);
            let base = (join_u128(next(), next()) >> (128 - b_bits)) & ((1u128 << 96) - 1);
            let dx_bits = u32::try_from((next() % 128) + 1).unwrap();
            let dx = join_u128(next(), next()) >> (128 - dx_bits);
            let order = CarbonOrder {
                y: inv,
                z: cap,
                a: slope,
                b: base,
            };
            assert_eq!(
                format!("{:?}", carbon_trade_by_source_amount(order, dx)),
                format!("{:?}", carbon_trade_u512_reference(order, dx)),
                "fuzz mismatch for {order:?} dx={dx}"
            );
        }
    }
}

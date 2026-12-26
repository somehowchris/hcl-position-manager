//! Integer arithmetic for the deployed TwoCrypto-NG and TriCrypto-NG swap views.

use alloy_primitives::{U256, U512};
use hpm_kernel::KernelMathError;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::curve_ng::{FEE_DENOM, MAX_NEWTON_ITERS};
use crate::math::fixed::{I512, WAD, WAD_U512, mul_div_down, u256_to_u512, u512_to_u256};

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const FEE_DENOM_U64: u64 = 10_000_000_000;
const PRECISION_U64: u64 = 100_000_000_000_000;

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

#[inline]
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

#[inline]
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

#[derive(Clone, Copy, Debug)]
struct Recip64 {
    shift: u32,
    d_norm: u64,
    v: u64,
}

const RECIP_3: Recip64 = Recip64 {
    shift: 62,
    d_norm: 0xc000_0000_0000_0000,
    v: 0x5555_5555_5555_5555,
};
const RECIP_9: Recip64 = Recip64 {
    shift: 60,
    d_norm: 0x9000_0000_0000_0000,
    v: 0xc71c_71c7_1c71_c71c,
};
const RECIP_27: Recip64 = Recip64 {
    shift: 59,
    d_norm: 0xd800_0000_0000_0000,
    v: 0x2f68_4bda_12f6_84bd,
};
const RECIP_729: Recip64 = Recip64 {
    shift: 54,
    d_norm: 0xb640_0000_0000_0000,
    v: 0x6798_0e0b_f08c_7765,
};
const RECIP_10K: Recip64 = Recip64 {
    shift: 50,
    d_norm: 0x9c40_0000_0000_0000,
    v: 0xa36e_2eb1_c432_ca57,
};
const RECIP_1M: Recip64 = Recip64 {
    shift: 44,
    d_norm: 0xf424_0000_0000_0000,
    v: 0x0c6f_7a0b_5ed8_d36b,
};
const RECIP_400M: Recip64 = Recip64 {
    shift: 35,
    d_norm: 0xbebc_2000_0000_0000,
    v: 0x5798_ee23_08c3_9df9,
};
const RECIP_1E14: Recip64 = Recip64 {
    shift: 17,
    d_norm: 0xb5e6_20f4_8000_0000,
    v: 0x6849_b86a_12b9_b01e,
};
const RECIP_WAD: Recip64 = Recip64 {
    shift: 4,
    d_norm: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
};
const RECIP_FEE_DENOM: Recip64 = Recip64 {
    shift: 30,
    d_norm: 0x9502_f900_0000_0000,
    v: 0xb7cd_fd9d_7bdb_ab7d,
};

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
const fn shl_limbs_8([l0, l1, l2, l3, l4, l5, l6, l7]: [u64; 8], shift: u32) -> [u64; 9] {
    if shift == 0 {
        return [l0, l1, l2, l3, l4, l5, l6, l7, 0];
    }
    let inv = 64u32.wrapping_sub(shift);
    [
        l0.wrapping_shl(shift),
        l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
        l2.wrapping_shl(shift) | l1.wrapping_shr(inv),
        l3.wrapping_shl(shift) | l2.wrapping_shr(inv),
        l4.wrapping_shl(shift) | l3.wrapping_shr(inv),
        l5.wrapping_shl(shift) | l4.wrapping_shr(inv),
        l6.wrapping_shl(shift) | l5.wrapping_shr(inv),
        l7.wrapping_shl(shift) | l6.wrapping_shr(inv),
        l7.wrapping_shr(inv),
    ]
}

#[inline]
const fn active_limbs_u256([l0, l1, l2, l3]: &[u64; 4]) -> usize {
    if *l3 != 0 {
        4
    } else if *l2 != 0 {
        3
    } else if *l1 != 0 {
        2
    } else if *l0 != 0 {
        1
    } else {
        0
    }
}

#[inline]
const fn active_limbs_u512([l0, l1, l2, l3, l4, l5, l6, l7]: &[u64; 8]) -> usize {
    if *l7 != 0 {
        8
    } else if *l6 != 0 {
        7
    } else if *l5 != 0 {
        6
    } else if *l4 != 0 {
        5
    } else if *l3 != 0 {
        4
    } else if *l2 != 0 {
        3
    } else if *l1 != 0 {
        2
    } else if *l0 != 0 {
        1
    } else {
        0
    }
}

impl Recip64 {
    #[inline]
    fn new(d: u64) -> Self {
        match d {
            3 => RECIP_3,
            9 => RECIP_9,
            27 => RECIP_27,
            729 => RECIP_729,
            10_000 => RECIP_10K,
            1_000_000 => RECIP_1M,
            400_000_000 => RECIP_400M,
            PRECISION_U64 => RECIP_1E14,
            FEE_DENOM_U64 => RECIP_FEE_DENOM,
            WAD_U64 => RECIP_WAD,
            _ => {
                let shift = d.leading_zeros();
                let d_norm = d.wrapping_shl(shift);
                Self {
                    shift,
                    d_norm,
                    v: reciprocal_2by1(d_norm),
                }
            }
        }
    }

    #[inline]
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

    #[inline]
    fn div_u256(self, n: U256) -> U256 {
        let [l0, l1, l2, l3] = *n.as_limbs();
        if (l2 | l3) == 0 {
            return U256::from(self.div_u128(join_u128(l0, l1)));
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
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

    #[inline]
    fn div_u512(self, n: U512) -> U512 {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
        if (l4 | l5 | l6 | l7) == 0 {
            if (l2 | l3) == 0 {
                return U512::from(self.div_u128(join_u128(l0, l1)));
            }
            let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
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
            return U512::from_limbs([q0, q1, q2, q3, 0, 0, 0, 0]);
        }
        let [u0, u1, u2, u3, u4, u5, u6, u7, u8] =
            shl_limbs_8([l0, l1, l2, l3, l4, l5, l6, l7], self.shift);
        let (q7, r7) = if u8 == 0 && u7 < self.d_norm {
            (0, u7)
        } else {
            udiv_2by1_norm(u8, u7, self.d_norm, self.v)
        };
        let (q6, r6) = if r7 == 0 && u6 < self.d_norm {
            (0, u6)
        } else {
            udiv_2by1_norm(r7, u6, self.d_norm, self.v)
        };
        let (q5, r5) = if r6 == 0 && u5 < self.d_norm {
            (0, u5)
        } else {
            udiv_2by1_norm(r6, u5, self.d_norm, self.v)
        };
        let (q4, r4) = if r5 == 0 && u4 < self.d_norm {
            (0, u4)
        } else {
            udiv_2by1_norm(r5, u4, self.d_norm, self.v)
        };
        let (q3, r3) = udiv_2by1_norm(r4, u3, self.d_norm, self.v);
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.d_norm, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        U512::from_limbs([q0, q1, q2, q3, q4, q5, q6, q7])
    }

    #[inline]
    fn div_i512(self, n: I512) -> I512 {
        let q = self.div_u512(n.unsigned_abs());
        if n.is_negative() {
            I512::ZERO.wrapping_sub(I512::from_raw(q))
        } else {
            I512::from_raw(q)
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Recip128 {
    shift: u32,
    d1: u64,
    d0: u64,
    v: u64,
    raw: u128,
}

impl Recip128 {
    #[inline]
    fn new(raw: u128) -> Self {
        let shift = raw.leading_zeros();
        let norm = raw.wrapping_shl(shift);
        let (d0, d1) = split_u128(norm);
        Self {
            shift,
            d1,
            d0,
            v: reciprocal_2by1(d1),
            raw,
        }
    }

    #[inline]
    fn step(self, rem1: u64, rem0: u64, limb: u64) -> (u64, u64, u64) {
        let (q, rem) = udiv_3by2_norm(rem1, rem0, limb, self.d1, self.d0, self.v);
        let (lo, hi) = split_u128(rem);
        (q, hi, lo)
    }

    #[inline]
    fn div_u512(self, n: U512) -> U512 {
        let [l0, l1, l2, l3, l4, l5, l6, l7] = *n.as_limbs();
        if (l4 | l5 | l6 | l7) == 0 {
            if (l2 | l3) == 0 {
                let n128 = join_u128(l0, l1);
                if n128 < self.raw {
                    return U512::ZERO;
                }
                let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
                let (q0, _) = udiv_3by2_norm(u2, u1, u0, self.d1, self.d0, self.v);
                return U512::from(q0);
            }
            let [u0, u1, u2, u3, u4] = shl_limbs_4([l0, l1, l2, l3], self.shift);
            let (q2, r1, r0) = if l3 == 0 {
                (0, u3, u2)
            } else {
                self.step(u4, u3, u2)
            };
            let (q1, r1, r0) = self.step(r1, r0, u1);
            let (q0, _, _) = self.step(r1, r0, u0);
            return U512::from_limbs([q0, q1, q2, 0, 0, 0, 0, 0]);
        }
        let [u0, u1, u2, u3, u4, u5, u6, u7, u8] =
            shl_limbs_8([l0, l1, l2, l3, l4, l5, l6, l7], self.shift);
        let (q6, r1, r0) = if l7 == 0 {
            (0, u7, u6)
        } else {
            self.step(u8, u7, u6)
        };
        let (q5, r1, r0) = if r1 == 0 && r0 == 0 && u5 == 0 {
            (0, 0, 0)
        } else {
            self.step(r1, r0, u5)
        };
        let (q4, r1, r0) = if r1 == 0 && r0 == 0 && u4 == 0 {
            (0, 0, 0)
        } else {
            self.step(r1, r0, u4)
        };
        let (q3, r1, r0) = self.step(r1, r0, u3);
        let (q2, r1, r0) = self.step(r1, r0, u2);
        let (q1, r1, r0) = self.step(r1, r0, u1);
        let (q0, _, _) = self.step(r1, r0, u0);
        U512::from_limbs([q0, q1, q2, q3, q4, q5, q6, 0])
    }
}

#[derive(Clone, Copy, Debug)]
enum RecipDiv {
    One,
    U64(Recip64),
    U128(Recip128),
    Large(U512),
}

impl RecipDiv {
    #[inline]
    fn new(den: U512) -> Self {
        let limbs = den.as_limbs();
        match active_limbs_u512(limbs) {
            1 if limbs[0] == 1 => Self::One,
            1 => Self::U64(Recip64::new(limbs[0])),
            2 => Self::U128(Recip128::new(join_u128(limbs[0], limbs[1]))),
            _ => Self::Large(den),
        }
    }

    #[inline]
    fn div_u512(self, num: U512) -> U512 {
        match self {
            Self::One => num,
            Self::U64(r) => r.div_u512(num),
            Self::U128(r) => r.div_u512(num),
            Self::Large(d) => div_u512_large(num, d),
        }
    }

    #[inline]
    fn div_i512(self, num: I512) -> I512 {
        let q = self.div_u512(num.unsigned_abs());
        if num.is_negative() {
            I512::ZERO.wrapping_sub(I512::from_raw(q))
        } else {
            I512::from_raw(q)
        }
    }
}

#[inline]
fn mul_u128_wide(lhs: u128, rhs: u128) -> U256 {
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
    U256::from_limbs([p00_lo, r1, r2, r3])
}

#[inline]
fn mul_u512_u64(lhs: U512, rhs: u64) -> U512 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *lhs.as_limbs();
    let r = u128::from(rhs);
    let (o0, c0) = split_u128(u128::from(a0).wrapping_mul(r));
    let (o1, c1) = split_u128(u128::from(a1).wrapping_mul(r).wrapping_add(u128::from(c0)));
    let (o2, c2) = split_u128(u128::from(a2).wrapping_mul(r).wrapping_add(u128::from(c1)));
    let (o3, c3) = split_u128(u128::from(a3).wrapping_mul(r).wrapping_add(u128::from(c2)));
    if (a4 | a5 | a6 | a7) == 0 {
        return U512::from_limbs([o0, o1, o2, o3, c3, 0, 0, 0]);
    }
    let (o4, c4) = split_u128(u128::from(a4).wrapping_mul(r).wrapping_add(u128::from(c3)));
    let (o5, c5) = split_u128(u128::from(a5).wrapping_mul(r).wrapping_add(u128::from(c4)));
    let (o6, c6) = split_u128(u128::from(a6).wrapping_mul(r).wrapping_add(u128::from(c5)));
    let (o7, _) = split_u128(u128::from(a7).wrapping_mul(r).wrapping_add(u128::from(c6)));
    U512::from_limbs([o0, o1, o2, o3, o4, o5, o6, o7])
}

#[inline]
fn mul_u512_narrow(lhs: U512, rhs: U512) -> U512 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = *lhs.as_limbs();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = *rhs.as_limbs();
    if (a2 | a3 | a4 | a5 | a6 | a7 | b2 | b3 | b4 | b5 | b6 | b7) == 0 {
        return u256_to_u512(mul_u128_wide(join_u128(a0, a1), join_u128(b0, b1)));
    }
    if (b1 | b2 | b3 | b4 | b5 | b6 | b7) == 0 {
        return mul_u512_u64(lhs, b0);
    }
    if (a1 | a2 | a3 | a4 | a5 | a6 | a7) == 0 {
        return mul_u512_u64(rhs, a0);
    }
    lhs.wrapping_mul(rhs)
}

#[inline]
fn mul_i512_narrow(lhs: I512, rhs: I512) -> I512 {
    let prod = mul_u512_narrow(lhs.unsigned_abs(), rhs.unsigned_abs());
    if lhs.is_negative() == rhs.is_negative() {
        I512::from_raw(prod)
    } else {
        I512::ZERO.wrapping_sub(I512::from_raw(prod))
    }
}

#[inline]
fn div_u512_large(num: U512, den: U512) -> U512 {
    let [n0, n1, n2, n3, n4, n5, n6, n7] = *num.as_limbs();
    let [d0, d1, d2, d3, d4, d5, d6, d7] = *den.as_limbs();
    if (n4 | n5 | n6 | n7 | d4 | d5 | d6 | d7) == 0 {
        let q = U256::from_limbs([n0, n1, n2, n3])
            .checked_div(U256::from_limbs([d0, d1, d2, d3]))
            .unwrap_or(U256::ZERO);
        return u256_to_u512(q);
    }
    num.checked_div(den).unwrap_or(U512::ZERO)
}

#[inline]
fn div_u512_fast(num: U512, den: U512) -> U512 {
    if num < den {
        return U512::ZERO;
    }
    let dl = den.as_limbs();
    match active_limbs_u512(dl) {
        1 => {
            let nl = num.as_limbs();
            if (nl[1] | nl[2] | nl[3] | nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
                return U512::from(nl[0].checked_div(dl[0]).unwrap_or(0));
            }
            Recip64::new(dl[0]).div_u512(num)
        }
        2 => {
            let nl = num.as_limbs();
            let d128 = join_u128(dl[0], dl[1]);
            if (nl[2] | nl[3] | nl[4] | nl[5] | nl[6] | nl[7]) == 0 {
                return U512::from(join_u128(nl[0], nl[1]).checked_div(d128).unwrap_or(0));
            }
            Recip128::new(d128).div_u512(num)
        }
        _ => div_u512_large(num, den),
    }
}

#[inline]
fn div_i512_fast(num: I512, den: I512) -> I512 {
    let q = div_u512_fast(num.unsigned_abs(), den.unsigned_abs());
    if num.is_negative() == den.is_negative() {
        I512::from_raw(q)
    } else {
        I512::ZERO.wrapping_sub(I512::from_raw(q))
    }
}

#[inline]
fn div_u256_fast(num: U256, den: U256) -> U256 {
    if num < den {
        return U256::ZERO;
    }
    let dl = den.as_limbs();
    match active_limbs_u256(dl) {
        1 => {
            let nl = num.as_limbs();
            if (nl[1] | nl[2] | nl[3]) == 0 {
                U256::from(nl[0].checked_div(dl[0]).unwrap_or(0))
            } else {
                Recip64::new(dl[0]).div_u256(num)
            }
        }
        2 => {
            let nl = num.as_limbs();
            let d128 = join_u128(dl[0], dl[1]);
            if (nl[2] | nl[3]) == 0 {
                U256::from(join_u128(nl[0], nl[1]).checked_div(d128).unwrap_or(0))
            } else {
                let q = Recip128::new(d128).div_u512(u256_to_u512(num));
                let ql = q.as_limbs();
                U256::from_limbs([ql[0], ql[1], ql[2], ql[3]])
            }
        }
        _ => num.checked_div(den).unwrap_or(U256::ZERO),
    }
}

/// Exact integer `floor(sqrt(n))` over `U256` using `core::u128::isqrt` + 1 single division.
#[inline]
fn isqrt_u256_fast(n: U256) -> U256 {
    let [l0, l1, l2, l3] = *n.as_limbs();
    if (l2 | l3) == 0 {
        if l1 == 0 {
            return U256::from(l0.isqrt());
        }
        return U256::from(join_u128(l0, l1).isqrt());
    }
    let bits = n.bit_len();
    let shift = bits.saturating_sub(127) / 2;
    let hi = n >> (shift * 2);
    let hl = hi.as_limbs();
    let seed = join_u128(hl[0], hl[1]).isqrt();
    let x0 = U256::from(seed.wrapping_add(1)) << shift;
    let q = div_u256_fast(n, x0);
    let mut x1: U256 = x0.wrapping_add(q) >> 1usize;
    if x1.checked_mul(x1).is_none_or(|sq| sq > n) {
        x1 = x1.wrapping_sub(U256::ONE);
    }
    x1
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
    if x1.checked_mul(x1).is_none_or(|sq| sq > n) {
        x1 = x1.wrapping_sub(U512::ONE);
    }
    x1
}

/// Exact integer `floor(cbrt(n))` over `u128` using pure integer Newton (zero floats).
#[inline]
fn icbrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let bits = 128u32.saturating_sub(n.leading_zeros());
    let shift = bits.saturating_add(2) / 3;
    let mut x = 1u128 << shift;
    loop {
        let x2 = x.saturating_mul(x);
        let q = n.checked_div(x2).unwrap_or(0);
        let next = RECIP_3.div_u128((x << 1).wrapping_add(q));
        if next >= x {
            return x;
        }
        x = next;
    }
}

/// Certified 1-division exact Vyper `curve_cbrt` over `U256`: computes `r = floor(cbrt(scaled))`
/// using a 43-bit `u128` seed + 1 single `U256::checked_div`, returning `Some(r)` ONLY when
/// `scaled - r^3 < 3 * r^2` (algebraically certifying Vyper's 7-iter loop terminates at `r`
/// with 0-wei exact parity).
#[inline]
fn curve_cbrt_u256_certified(scaled: U256) -> Option<u128> {
    if scaled.is_zero() {
        return Some(0);
    }
    let bits = scaled.bit_len();
    let r = if bits <= 128 {
        let sl = scaled.as_limbs();
        icbrt_u128(join_u128(sl[0], sl[1]))
    } else {
        let k = bits.saturating_sub(126) / 3;
        let hi = scaled >> (k.saturating_mul(3));
        let hl = hi.as_limbs();
        let seed = icbrt_u128(join_u128(hl[0], hl[1]));
        let x0 = seed
            .wrapping_add(1)
            .wrapping_shl(u32::try_from(k).unwrap_or(0));
        let x0_sq = mul_u128_wide(x0, x0);
        let q = scaled.checked_div(x0_sq).unwrap_or(U256::ZERO);
        let ql = q.as_limbs();
        let mut cand = if (ql[2] | ql[3]) == 0 {
            RECIP_3.div_u128((x0 << 1).wrapping_add(join_u128(ql[0], ql[1])))
        } else {
            let sum = (U256::from(x0) << 1usize).wrapping_add(q);
            let next_256 = RECIP_3.div_u256(sum);
            let nl = next_256.as_limbs();
            join_u128(nl[0], nl[1])
        };
        loop {
            let sq = mul_u128_wide(cand, cand);
            if sq.checked_mul(U256::from(cand)).is_none_or(|c| c > scaled) {
                cand = cand.saturating_sub(1);
            } else {
                break;
            }
        }
        loop {
            let nxt = cand.wrapping_add(1);
            let sq = mul_u128_wide(nxt, nxt);
            if sq.checked_mul(U256::from(nxt)).is_some_and(|c| c <= scaled) {
                cand = nxt;
            } else {
                break;
            }
        }
        cand
    };
    if r == 0 {
        return None;
    }
    let r_sq = mul_u128_wide(r, r);
    let r_cube = r_sq.checked_mul(U256::from(r))?;
    let rem = scaled.checked_sub(r_cube)?;
    let three_r_sq = r_sq.checked_mul(U256::from(3u64))?;
    (rem < three_r_sq).then_some(r)
}

const CBRT_CUTOFF: U512 = U512::from_limbs([
    14_562_287_877_669_245_909,
    5_208_750_325_433_214_395,
    340,
    0,
    0,
    0,
    0,
    0,
]);
const CBRT_CUTOFF_X_WAD: U512 = U512::from_limbs([
    1_420_005_376_000_000_000,
    13_298_093_716_252_839_182,
    4_452_046_393_666_305_351,
    18,
    0,
    0,
    0,
    0,
]);

/// Curve `CryptoSwap` amplification multiplier (`A_MULTIPLIER = 10_000`).
pub const CRYPTO_A_MULTIPLIER: u64 = 10_000;
/// Estimated execution gas for a Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG swap.
pub const CURVE_CRYPTO_SWAP_GAS: u64 = 210_000;
/// Maximum coins supported by Curve `CryptoSwap` (`2` for `TwoCrypto`, `3` for `TriCrypto`).
pub const MAX_CRYPTO_COINS: usize = 3;

/// Borrowed Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG pool state matching `CurveCryptoSoA`.
#[derive(Clone, Copy, Debug)]
pub struct CurveCryptoPoolView<'a> {
    /// Raw per-coin token balances (`len` must be `2` or `3`).
    pub balances: &'a [U256],
    /// Per-coin price scales (`1e18` precision; coin 0 = `1e18`, coin `k >= 1` = `price_scale(k - 1)`).
    pub price_scale: &'a [U256],
    /// Per-coin decimal precision multipliers (`10^(18 - decimals)`).
    pub precisions: &'a [U256],
    /// Hydrated `A()`, already scaled by `N^N * A_MULTIPLIER` (Vyper `ANN`).
    pub a: U256,
    /// `CryptoSwap` `gamma` parameter (`1e18` precision).
    pub gamma: U256,
    /// Cached invariant `D` (`1e18` precision; recomputed via [`newton_d`] when zero).
    pub d: U256,
    /// Mid-peg swap fee (`1e10` scale).
    pub mid_fee: u64,
    /// Out-of-peg swap fee (`1e10` scale).
    pub out_fee: u64,
    /// Dynamic fee transition parameter `fee_gamma` (`1e18` precision).
    pub fee_gamma: U256,
    /// Admin fee fraction of swap fee (`1e10` scale).
    pub admin_fee: u64,
}

/// Exact output and updated coin balances for a Curve `CryptoSwap` exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurveCryptoSwapQuote {
    /// Exact input amount consumed in coin `i`.
    pub amount_in: U256,
    /// Exact net output amount received in coin `j` (strictly rounded down).
    pub amount_out: U256,
    /// Dynamic swap fee charged in coin `j` raw units (rounded down).
    pub fee_paid: U256,
    /// Notional admin share of the fee, retained in the reserve during the swap.
    pub admin_fee_paid: U256,
    /// Effective dynamic fee rate (`1e10` scale) applied to this swap.
    pub effective_fee_e10: u64,
    /// Updated pool balance for coin `i`.
    pub new_balance_in: U256,
    /// Updated pool balance for coin `j`.
    pub new_balance_out: U256,
}

/// Computes the invariant with the deployed NG `newton_D` arithmetic and a zero K0 seed.
///
/// # Errors
///
/// Returns a parameter, arithmetic, or convergence error when the invariant cannot be solved.
pub fn newton_d(ann: U256, gamma: U256, xp: &[U256]) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let mut sorted: SmallVec<[U512; MAX_CRYPTO_COINS]> =
        xp.iter().copied().map(u256_to_u512).collect();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    if sorted.contains(&U512::ZERO) {
        return Ok(U256::ZERO);
    }
    let n_u64 = u64::try_from(sorted.len()).unwrap_or(2);
    let n = U512::from(n_u64);
    let mut d = match sorted.as_slice() {
        [x, y]
            if *x >= U512::from(1_000_000_000u64)
                && *x <= MAX_D
                && div_u512_fast(mul_u512_u64(*y, WAD_U64), *x) >= U512::from(PRECISION_U64) =>
        {
            mul_u512_u64(isqrt_u512_fast(mul_u512_narrow(*x, *y)), n_u64)
        }
        [x, y, z] if *x <= mul_u512_u64(MAX_D, 100) => {
            let pair_wad = RECIP_WAD.div_u512(mul_u512_narrow(*x, *y));
            let triple_wad = RECIP_WAD.div_u512(mul_u512_narrow(pair_wad, *z));
            mul_u512_u64(curve_cbrt(triple_wad), n_u64)
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let sum: U512 = sorted.iter().copied().sum();
    let ann_recip = Recip64::new(ann.as_limbs()[0]);
    let gamma_u64 = gamma.as_limbs()[0];
    let gamma_recip = Recip64::new(gamma_u64);
    let gamma_wide = U512::from(gamma_u64);
    for _ in 0..MAX_NEWTON_ITERS {
        if d.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let previous = d;
        let d_recip = RecipDiv::new(d);
        // TwoCrypto applies N² before the first division. TriCrypto applies N at each coin.
        let k0 = if let [x, y] = sorted.as_slice() {
            let step1 = d_recip.div_u512(mul_u512_u64(*x, WAD_U64.wrapping_mul(4)));
            d_recip.div_u512(mul_u512_narrow(step1, *y))
        } else {
            sorted.iter().fold(WAD_U512, |k, x| {
                d_recip.div_u512(mul_u512_narrow(mul_u512_u64(k, n_u64), *x))
            })
        };
        // The deployed iteration assumes the invariant is near the geometric mean.
        if k0.is_zero() || k0 > mul_u512_u64(WAD_U512, 100) {
            return Err(UNSAFE_BALANCES);
        }
        let g = (gamma_wide + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier_fast(d, gamma_recip, g, ann_recip);
        let mul2 = div_u512_fast(mul_u512_u64(k0, WAD_U64.wrapping_mul(2 * n_u64)), g);
        let k0_recip = RecipDiv::new(k0);
        let derivative = (sum
            + RECIP_WAD.div_u512(mul_u512_narrow(sum, mul2))
            + k0_recip.div_u512(mul_u512_u64(mul1, n_u64)))
        .checked_sub(RECIP_WAD.div_u512(mul_u512_narrow(mul2, d)))
        .filter(|value| !value.is_zero())
        .ok_or(UNSAFE_BALANCES)?;
        let deriv_recip = RecipDiv::new(derivative);
        let plus = deriv_recip.div_u512(mul_u512_narrow(d, derivative + sum));
        let shift = k0_recip.div_u512(mul_u512_narrow(
            RECIP_WAD.div_u512(mul_u512_narrow(d, deriv_recip.div_u512(mul1))),
            WAD_U512.abs_diff(k0),
        ));
        let minus = deriv_recip.div_u512(mul_u512_narrow(d, d));
        let minus = if k0 < WAD_U512 {
            minus + shift
        } else {
            minus.checked_sub(shift).ok_or(UNSAFE_BALANCES)?
        };
        d = if plus > minus {
            plus - minus
        } else {
            (minus - plus) >> 1usize
        };
        if mul_u512_u64(d.abs_diff(previous), PRECISION_U64)
            < d.max(U512::from(10_000_000_000_000_000u64))
        {
            if d.is_zero() {
                return Err(UNSAFE_BALANCES);
            }
            let final_d_recip = RecipDiv::new(d);
            let bounds = if sorted.len() == 2 {
                (
                    U512::from(10_000_000_000_000_000u64) / n,
                    mul_u512_u64(WAD_U512, 100) / n,
                )
            } else {
                (
                    U512::from(9_999_999_999_999_999u64),
                    mul_u512_u64(WAD_U512, 100),
                )
            };
            for &x in &sorted {
                check_fraction(final_d_recip.div_u512(mul_u512_u64(x, WAD_U64)), bounds)?;
            }
            return u512_to_u256(d);
        }
    }
    Err(non_convergence())
}

// 10^33, the upper bound for the deployed get_y solvers.
const MAX_D: U512 = U512::from_limbs([
    4_089_650_035_136_921_600,
    54_210_108_624_275,
    0,
    0,
    0,
    0,
    0,
    0,
]);
const UNSAFE_BALANCES: ProtocolError =
    ProtocolError::InvalidParameters("Curve CryptoSwap balances outside the math domain");

fn check_amplification(ann: U256, gamma: U256, coins: usize) -> Result<(), ProtocolError> {
    let (min_a, max_a, max_gamma) = match coins {
        2 => (4_000u64, 40_000_000u64, 199_000_000_000_000_000u64),
        3 => (2_700u64, 270_000_000u64, 50_000_000_000_000_000u64),
        _ => {
            return Err(ProtocolError::InvalidParameters(
                "Curve CryptoSwap supports 2 or 3 coins only",
            ));
        }
    };
    if !(U256::from(min_a)..=U256::from(max_a)).contains(&ann)
        || !(U256::from(10_000_000_000u64)..=U256::from(max_gamma)).contains(&gamma)
    {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap A or gamma outside the math domain",
        ));
    }
    Ok(())
}

fn check_fraction(value: U512, (lower, upper): (U512, U512)) -> Result<(), ProtocolError> {
    if (lower..=upper).contains(&value) {
        Ok(())
    } else {
        Err(UNSAFE_BALANCES)
    }
}

const fn non_convergence() -> ProtocolError {
    ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    }
}

#[inline]
fn invariant_multiplier_fast(d: U512, gamma_recip: Recip64, g: U512, ann_recip: Recip64) -> U512 {
    let step1 = gamma_recip.div_u512(mul_u512_u64(d, WAD_U64));
    let step2 = gamma_recip.div_u512(mul_u512_narrow(step1, g));
    let step3 = mul_u512_u64(mul_u512_narrow(step2, g), CRYPTO_A_MULTIPLIER);
    ann_recip.div_u512(step3)
}

// Curve's scaled cube root uses seven iterations and rescales large inputs after rounding.
fn curve_cbrt(value: U512) -> U512 {
    let (scaled, scale_u64) = if value >= CBRT_CUTOFF_X_WAD {
        (value, 1_000_000_000_000u64)
    } else if value >= CBRT_CUTOFF {
        (mul_u512_u64(value, WAD_U64), 1_000_000u64)
    } else {
        (mul_u512_u64(mul_u512_u64(value, WAD_U64), WAD_U64), 1u64)
    };
    let sl = scaled.as_limbs();
    let log2 = scaled.bit_len().saturating_sub(1);
    let mantissa: u64 = match log2 % 3 {
        0 => 1_000_000,
        1 => 1_260_000,
        _ => 1_587_600,
    };
    if (sl[4] | sl[5] | sl[6] | sl[7]) == 0 {
        let scaled_256 = U256::from_limbs([sl[0], sl[1], sl[2], sl[3]]);
        if let Some(cert_root) = curve_cbrt_u256_certified(scaled_256) {
            let root_512 = U512::from(cert_root);
            return if scale_u64 == 1 {
                root_512
            } else {
                mul_u512_u64(root_512, scale_u64)
            };
        }
        let shift = u32::try_from(log2 / 3).unwrap_or(0);
        let init_num = (1u128 << shift).wrapping_mul(u128::from(mantissa));
        let mut root = RECIP_1M.div_u128(init_num);
        for _ in 0..7 {
            if root == 0 {
                return U512::ZERO;
            }
            let root_sq = mul_u128_wide(root, root);
            let q = div_u256_fast(scaled_256, root_sq);
            let ql = q.as_limbs();
            let next = if (ql[2] | ql[3]) == 0 {
                let q128 = join_u128(ql[0], ql[1]);
                RECIP_3.div_u128((root << 1).wrapping_add(q128))
            } else {
                let sum = (U256::from(root) << 1usize).wrapping_add(q);
                let next_256 = RECIP_3.div_u256(sum);
                let nl = next_256.as_limbs();
                join_u128(nl[0], nl[1])
            };
            if next == root {
                break;
            }
            root = next;
        }
        let root_512 = U512::from(root);
        return if scale_u64 == 1 {
            root_512
        } else {
            mul_u512_u64(root_512, scale_u64)
        };
    }
    let mut root = RECIP_1M.div_u512(mul_u512_u64(U512::ONE << (log2 / 3), mantissa));
    for _ in 0..7 {
        if root.is_zero() {
            return U512::ZERO;
        }
        let root_sq = mul_u512_narrow(root, root);
        let next = RECIP_3.div_u512((root << 1usize) + div_u512_fast(scaled, root_sq));
        if next == root {
            break;
        }
        root = next;
    }
    if scale_u64 == 1 {
        root
    } else {
        mul_u512_u64(root, scale_u64)
    }
}

/// Computes the post-swap normalized balance using the deployed NG `get_y` solver.
///
/// # Errors
///
/// Returns a parameter, arithmetic, or convergence error for an invalid state.
pub fn newton_y(
    ann: U256,
    gamma: U256,
    xp: &[U256],
    d: U256,
    coin_out_idx: usize,
) -> Result<U256, ProtocolError> {
    check_amplification(ann, gamma, xp.len())?;
    let d = u256_to_u512(d);
    if !(U512::from(100_000_000_000_000_000u64)..=MAX_D).contains(&d) || coin_out_idx >= xp.len() {
        return Err(UNSAFE_BALANCES);
    }
    let mut other: SmallVec<[U512; 2]> = xp
        .iter()
        .enumerate()
        .filter(|(index, _)| *index != coin_out_idx)
        .map(|(_, x)| u256_to_u512(*x))
        .collect();
    let ann = u256_to_u512(ann);
    let gamma = u256_to_u512(gamma);
    let wad_sq = WAD_U512 * WAD_U512;
    let three_bounds = (
        U512::from(10_000_000_000_000_000u64),
        WAD_U512 * U512::from(100),
    );
    let d_recip = RecipDiv::new(d);
    let (y, bounds) = match other.as_slice() {
        [x] => {
            let gamma_clamped = gamma.max(U512::from(20_000_000_000_000_000u64));
            let limit = div_u512_fast(
                mul_u512_u64(mul_u512_u64(WAD_U512, 100), 20_000_000_000_000_000u64),
                gamma_clamped,
            );
            check_fraction(
                d_recip.div_u512(mul_u512_u64(*x, WAD_U64.wrapping_mul(2))),
                (div_u512_fast(wad_sq, limit), limit),
            )?;
            (
                cubic_y(twocrypto_coefficients(ann, gamma, d, *x)?, d, *x, None)?,
                (div_u512_fast(wad_sq >> 1usize, limit), limit >> 1usize),
            )
        }
        [x, z] => {
            for value in [*x, *z] {
                check_fraction(d_recip.div_u512(mul_u512_u64(value, WAD_U64)), three_bounds)?;
            }
            (
                cubic_y(
                    tricrypto_coefficients(ann, gamma, d, *x, *z)?,
                    d,
                    *x,
                    Some(*z),
                )?,
                three_bounds,
            )
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let (y, bounds) = if let Some(y) = y {
        let bounds = if xp.len() == 3 {
            (three_bounds.0 - U512::ONE, three_bounds.1)
        } else {
            bounds
        };
        (y, bounds)
    } else {
        other.sort_unstable();
        (iterative_y(ann, gamma, &other, d, d_recip)?, bounds)
    };
    check_fraction(d_recip.div_u512(mul_u512_u64(y, WAD_U64)), bounds)?;
    u512_to_u256(y)
}

fn iterative_y(
    ann: U512,
    gamma: U512,
    ascending: &[U512],
    d: U512,
    d_recip: RecipDiv,
) -> Result<U512, ProtocolError> {
    let n_u64 = u64::try_from(ascending.len().saturating_add(1)).unwrap_or(2);
    let mut y = match ascending {
        [x] => div_u512_fast(mul_u512_narrow(d, d), mul_u512_u64(*x, n_u64 * n_u64)),
        [x, z] => {
            let n_recip = Recip64::new(n_u64);
            let step1 = div_u512_fast(
                mul_u512_narrow(n_recip.div_u512(d), d),
                mul_u512_u64(*x, n_u64),
            );
            div_u512_fast(mul_u512_narrow(step1, d), mul_u512_u64(*z, n_u64))
        }
        _ => return Err(UNSAFE_BALANCES),
    };
    let largest = ascending.last().copied().ok_or(UNSAFE_BALANCES)?;
    let tolerance = RECIP_1E14.div_u512(largest.max(d)).max(U512::from(100));
    let sum: U512 = ascending.iter().copied().sum();
    let k0_initial = ascending.iter().rev().fold(WAD_U512, |k, x| {
        d_recip.div_u512(mul_u512_u64(mul_u512_narrow(k, *x), n_u64))
    });
    let ann_recip = Recip64::new(ann.as_limbs()[0]);
    let gamma_recip = Recip64::new(gamma.as_limbs()[0]);
    for _ in 0..MAX_NEWTON_ITERS {
        let previous = y;
        let k0 = d_recip.div_u512(mul_u512_u64(mul_u512_narrow(k0_initial, y), n_u64));
        if k0.is_zero() || k0 > mul_u512_u64(WAD_U512, 100) {
            return Err(UNSAFE_BALANCES);
        }
        let current_sum = sum + y;
        let gamma_distance = (gamma + WAD_U512).abs_diff(k0) + U512::ONE;
        let mul1 = invariant_multiplier_fast(d, gamma_recip, gamma_distance, ann_recip);
        let mul2 =
            WAD_U512 + div_u512_fast(mul_u512_u64(k0, WAD_U64.wrapping_mul(2)), gamma_distance);
        let Some(y_derivative) =
            (mul_u512_u64(y, WAD_U64) + mul_u512_narrow(current_sum, mul2) + mul1)
                .checked_sub(mul_u512_narrow(d, mul2))
        else {
            y = previous >> 1usize;
            continue;
        };
        let derivative = div_u512_fast(y_derivative, y);
        if derivative.is_zero() {
            return Err(UNSAFE_BALANCES);
        }
        let deriv_recip = RecipDiv::new(derivative);
        let base = deriv_recip.div_u512(mul1);
        let plus = deriv_recip.div_u512(y_derivative + mul_u512_u64(d, WAD_U64))
            + div_u512_fast(mul_u512_u64(base, WAD_U64), k0);
        let minus = base + deriv_recip.div_u512(mul_u512_u64(current_sum, WAD_U64));
        y = plus
            .checked_sub(minus)
            .unwrap_or_else(|| previous >> 1usize);
        if previous.abs_diff(y) < tolerance.max(RECIP_1E14.div_u512(y)) {
            return Ok(y);
        }
    }
    Err(non_convergence())
}

#[derive(Clone, Copy)]
enum CryptoFlavor {
    Two,
    Three,
}

struct Cubic {
    a: I512,
    b: I512,
    c: I512,
    d: I512,
}

fn signed(value: U512) -> Result<I512, ProtocolError> {
    I512::try_from(value).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn positive(value: I512) -> Result<U512, ProtocolError> {
    U512::try_from(value).map_err(|_| UNSAFE_BALANCES)
}

const fn shl1_limbs(limbs: [u64; 8]) -> [u64; 8] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = limbs;
    [
        a0 << 1,
        (a1 << 1) | (a0 >> 63),
        (a2 << 1) | (a1 >> 63),
        (a3 << 1) | (a2 >> 63),
        (a4 << 1) | (a3 >> 63),
        (a5 << 1) | (a4 >> 63),
        (a6 << 1) | (a5 >> 63),
        (a7 << 1) | (a6 >> 63),
    ]
}

const fn add_limbs(a: [u64; 8], b: [u64; 8]) -> [u64; 8] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b;
    let (r0, c0) = a0.overflowing_add(b0);
    let (s1, c1a) = a1.overflowing_add(b1);
    let (r1, c1b) = s1.overflowing_add(if c0 { 1 } else { 0 });
    let (s2, c2a) = a2.overflowing_add(b2);
    let (r2, c2b) = s2.overflowing_add(if c1a || c1b { 1 } else { 0 });
    let (s3, c3a) = a3.overflowing_add(b3);
    let (r3, c3b) = s3.overflowing_add(if c2a || c2b { 1 } else { 0 });
    let (s4, c4a) = a4.overflowing_add(b4);
    let (r4, c4b) = s4.overflowing_add(if c3a || c3b { 1 } else { 0 });
    let (s5, c5a) = a5.overflowing_add(b5);
    let (r5, c5b) = s5.overflowing_add(if c4a || c4b { 1 } else { 0 });
    let (s6, c6a) = a6.overflowing_add(b6);
    let (r6, c6b) = s6.overflowing_add(if c5a || c5b { 1 } else { 0 });
    let (s7, _) = a7.overflowing_add(b7);
    let (r7, _) = s7.overflowing_add(if c6a || c6b { 1 } else { 0 });
    [r0, r1, r2, r3, r4, r5, r6, r7]
}

const fn pow10_u512_const(mut exp: usize) -> U512 {
    let mut acc = [1u64, 0, 0, 0, 0, 0, 0, 0];
    while exp > 0 {
        let x2 = shl1_limbs(acc);
        let x4 = shl1_limbs(x2);
        let x8 = shl1_limbs(x4);
        acc = add_limbs(x8, x2);
        exp -= 1;
    }
    U512::from_limbs(acc)
}

const fn pow10_i512_const(exp: usize) -> I512 {
    I512::from_raw(pow10_u512_const(exp))
}

/// Compile-time powers of 10 (`10^0..=10^48`) as `U512` for zero-cost threshold comparisons.
const POW10_U512: [U512; 49] = [
    pow10_u512_const(0),
    pow10_u512_const(1),
    pow10_u512_const(2),
    pow10_u512_const(3),
    pow10_u512_const(4),
    pow10_u512_const(5),
    pow10_u512_const(6),
    pow10_u512_const(7),
    pow10_u512_const(8),
    pow10_u512_const(9),
    pow10_u512_const(10),
    pow10_u512_const(11),
    pow10_u512_const(12),
    pow10_u512_const(13),
    pow10_u512_const(14),
    pow10_u512_const(15),
    pow10_u512_const(16),
    pow10_u512_const(17),
    pow10_u512_const(18),
    pow10_u512_const(19),
    pow10_u512_const(20),
    pow10_u512_const(21),
    pow10_u512_const(22),
    pow10_u512_const(23),
    pow10_u512_const(24),
    pow10_u512_const(25),
    pow10_u512_const(26),
    pow10_u512_const(27),
    pow10_u512_const(28),
    pow10_u512_const(29),
    pow10_u512_const(30),
    pow10_u512_const(31),
    pow10_u512_const(32),
    pow10_u512_const(33),
    pow10_u512_const(34),
    pow10_u512_const(35),
    pow10_u512_const(36),
    pow10_u512_const(37),
    pow10_u512_const(38),
    pow10_u512_const(39),
    pow10_u512_const(40),
    pow10_u512_const(41),
    pow10_u512_const(42),
    pow10_u512_const(43),
    pow10_u512_const(44),
    pow10_u512_const(45),
    pow10_u512_const(46),
    pow10_u512_const(47),
    pow10_u512_const(48),
];

/// Compile-time powers of 10 (`10^0..=10^48`) as `I512` avoiding runtime `U512::pow`.
const POW10_I512: [I512; 49] = [
    pow10_i512_const(0),
    pow10_i512_const(1),
    pow10_i512_const(2),
    pow10_i512_const(3),
    pow10_i512_const(4),
    pow10_i512_const(5),
    pow10_i512_const(6),
    pow10_i512_const(7),
    pow10_i512_const(8),
    pow10_i512_const(9),
    pow10_i512_const(10),
    pow10_i512_const(11),
    pow10_i512_const(12),
    pow10_i512_const(13),
    pow10_i512_const(14),
    pow10_i512_const(15),
    pow10_i512_const(16),
    pow10_i512_const(17),
    pow10_i512_const(18),
    pow10_i512_const(19),
    pow10_i512_const(20),
    pow10_i512_const(21),
    pow10_i512_const(22),
    pow10_i512_const(23),
    pow10_i512_const(24),
    pow10_i512_const(25),
    pow10_i512_const(26),
    pow10_i512_const(27),
    pow10_i512_const(28),
    pow10_i512_const(29),
    pow10_i512_const(30),
    pow10_i512_const(31),
    pow10_i512_const(32),
    pow10_i512_const(33),
    pow10_i512_const(34),
    pow10_i512_const(35),
    pow10_i512_const(36),
    pow10_i512_const(37),
    pow10_i512_const(38),
    pow10_i512_const(39),
    pow10_i512_const(40),
    pow10_i512_const(41),
    pow10_i512_const(42),
    pow10_i512_const(43),
    pow10_i512_const(44),
    pow10_i512_const(45),
    pow10_i512_const(46),
    pow10_i512_const(47),
    pow10_i512_const(48),
];

#[inline]
fn pow10(exp: usize) -> I512 {
    POW10_I512
        .get(exp)
        .copied()
        .unwrap_or_else(|| I512::from_raw(U512::from(10u64).pow(U512::from(exp))))
}

#[inline]
fn pow10_u512(exp: usize) -> U512 {
    POW10_U512
        .get(exp)
        .copied()
        .unwrap_or_else(|| U512::from(10u64).pow(U512::from(exp)))
}

/// O(1) `bit_len()`-guided divisor lookup matching the descending exponent table in `Cubic::scaled`.
fn cubic_scale_divisor(threshold: U512, flavor: CryptoFlavor) -> I512 {
    let bits = threshold.bit_len();
    // 2^66 < 10^20 < 2^67; 2^159 < 10^48 < 2^160.
    if bits <= 66 {
        return I512::ONE;
    }
    if bits >= 161 {
        return pow10(30);
    }
    // 1233 / 4096 = 0.301025390625 <= log10(2), so floor(log10(threshold)) in {est_dec, est_dec + 1}.
    let est_dec = (bits.saturating_sub(1).saturating_mul(1233)) >> 12;
    let max_dec = est_dec.saturating_add(1).min(48);
    match flavor {
        CryptoFlavor::Three => {
            // Thresholds: 48, 44, 40, 36, 32, 28, 24, 20.
            let hi = (max_dec / 4) * 4;
            if hi >= 20 && threshold > pow10_u512(hi) {
                return pow10(hi - 18);
            }
            if hi >= 24 {
                let lo = hi - 4;
                if threshold > pow10_u512(lo) {
                    return pow10(lo - 18);
                }
            }
        }
        CryptoFlavor::Two => {
            // Thresholds: 48, 46, 44, 42, 40, 38, 36, 34, 32, 30, 28, 26, 24, 20 (note gap at 22).
            let raw_hi = max_dec & !1;
            let hi = if raw_hi == 22 { 20 } else { raw_hi };
            if hi >= 20 && threshold > pow10_u512(hi) {
                return pow10(hi - 18);
            }
            let prev = match hi.cmp(&24) {
                core::cmp::Ordering::Equal => 20,
                core::cmp::Ordering::Greater => hi - 2,
                core::cmp::Ordering::Less => 0,
            };
            if prev >= 20 && threshold > pow10_u512(prev) {
                return pow10(prev - 18);
            }
        }
    }
    I512::ONE
}

fn twocrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
) -> Result<Cubic, ProtocolError> {
    let _ = [signed(ann)?, signed(gamma)?, signed(d)?, signed(x)?];
    let gamma_sq_u = mul_u512_narrow(gamma, gamma);
    let a = pow10(32);
    let ann_gsq = mul_u512_narrow(ann, gamma_sq_u);
    let scaled_u = RECIP_400M.div_u512(mul_u512_u64(ann_gsq, 4));
    let scaled = I512::from_raw(scaled_u);
    let g_plus_wad = WAD_U512 + gamma;
    // Keep `d` in the numerator before dividing by `400_000_000` so integer rounding matches
    // `floor(floor(d * ann * gamma^2 / 400_000_000) / x)` bit-for-bit when `400_000_000 ∤ ann*gamma^2`.
    let b_first = div_u512_fast(RECIP_400M.div_u512(mul_u512_narrow(d, ann_gsq)), x);
    let c_scaled_x = div_u512_fast(mul_u512_narrow(scaled_u, x), d);
    Ok(Cubic {
        a,
        b: I512::from_raw(b_first)
            - I512::unchecked_from(3) * a
            - I512::from_raw(mul_u512_u64(gamma, 2 * PRECISION_U64)),
        c: I512::unchecked_from(3) * a
            + I512::from_raw(mul_u512_u64(gamma, 4 * PRECISION_U64))
            + I512::from_raw(RECIP_10K.div_u512(gamma_sq_u))
            + I512::from_raw(c_scaled_x)
            - scaled,
        d: I512::ZERO.wrapping_sub(I512::from_raw(
            RECIP_10K.div_u512(mul_u512_narrow(g_plus_wad, g_plus_wad)),
        )),
    })
}

fn tricrypto_coefficients(
    ann: U512,
    gamma: U512,
    d: U512,
    x: U512,
    z: U512,
) -> Result<Cubic, ProtocolError> {
    let [ann_i, gamma_i, d_i, x_i, z_i] = [
        signed(ann)?,
        signed(gamma)?,
        signed(d)?,
        signed(x)?,
        signed(z)?,
    ];
    let gamma_sq_u = mul_u512_narrow(gamma, gamma);
    let g_plus_wad = WAD_U512 + gamma;
    let d_sq_div_x = div_u512_fast(mul_u512_narrow(d, d), x);
    let b_neg_num = mul_u512_narrow(mul_u512_narrow(d_sq_div_x, gamma_sq_u), ann);
    let b_neg = div_u512_fast(RECIP_10K.div_u512(RECIP_729.div_u512(b_neg_num)), z);
    let x_plus_z_minus_d = x_i + z_i - d_i;
    let c_var_num = I512::from_raw(gamma_sq_u) * x_plus_z_minus_d;
    let c_var_div_d = div_i512_fast(c_var_num, d_i);
    let c_var = RECIP_10K.div_i512(RECIP_27.div_i512(c_var_div_d * ann_i));
    let _ = gamma_i;
    Ok(Cubic {
        a: I512::from_raw(RECIP_27.div_u512(POW10_U512[36])),
        b: I512::from_raw(RECIP_9.div_u512(POW10_U512[36]))
            + I512::from_raw(RECIP_27.div_u512(mul_u512_u64(gamma, 2 * WAD_U64)))
            - I512::from_raw(b_neg),
        c: I512::from_raw(RECIP_9.div_u512(POW10_U512[36]))
            + I512::from_raw(
                RECIP_27.div_u512(mul_u512_narrow(gamma, gamma + mul_u512_u64(WAD_U512, 4))),
            )
            + c_var,
        d: I512::from_raw(RECIP_27.div_u512(mul_u512_narrow(g_plus_wad, g_plus_wad))),
    })
}

impl Cubic {
    fn deltas(&self, flavor: CryptoFlavor) -> (I512, I512) {
        let b_recip = RecipDiv::new(self.b.unsigned_abs());
        let b_neg = self.b.is_negative();
        let div_by_b = |val: I512| -> I512 {
            let q = b_recip.div_i512(val);
            if b_neg { I512::ZERO.wrapping_sub(q) } else { q }
        };
        let three = I512::unchecked_from(3);
        let three_ac = mul_i512_narrow(mul_i512_narrow(three, self.a), self.c);
        let delta0 = div_by_b(three_ac) - self.b;
        let a_sq_27 = mul_i512_narrow(mul_i512_narrow(I512::unchecked_from(27), self.a), self.a);
        let term = div_by_b(mul_i512_narrow(div_by_b(a_sq_27), self.d));
        let delta1 = if matches!(flavor, CryptoFlavor::Three) {
            div_by_b(mul_i512_narrow(three, three_ac)) - (self.b << 1usize) - term
        } else {
            mul_i512_narrow(three, delta0) + self.b - term
        };
        (delta0, delta1)
    }

    fn scaled(self, flavor: CryptoFlavor) -> Self {
        let (delta0, delta1) = self.deltas(flavor);
        let threshold = if matches!(flavor, CryptoFlavor::Three) {
            delta0.unsigned_abs()
        } else {
            delta0
                .unsigned_abs()
                .min(delta1.unsigned_abs())
                .min(self.a.unsigned_abs())
        };
        let divisor = cubic_scale_divisor(threshold, flavor);
        let div_recip = RecipDiv::new(divisor.unsigned_abs());
        if matches!(flavor, CryptoFlavor::Two) {
            return Self {
                a: div_recip.div_i512(self.a),
                b: div_recip.div_i512(self.b),
                c: div_recip.div_i512(self.c),
                d: div_recip.div_i512(self.d),
            };
        }
        let (mult, ratio_recip) = if self.a.unsigned_abs() > self.b.unsigned_abs() {
            (
                I512::from_raw(div_u512_fast(self.a.unsigned_abs(), self.b.unsigned_abs())),
                RecipDiv::One,
            )
        } else {
            (
                I512::ONE,
                RecipDiv::new(div_u512_fast(self.b.unsigned_abs(), self.a.unsigned_abs())),
            )
        };
        let scale = |coefficient| div_recip.div_i512(ratio_recip.div_i512(coefficient * mult));
        Self {
            a: scale(self.a),
            b: scale(self.b),
            c: scale(self.c),
            d: scale(self.d),
        }
    }
}

fn cubic_y(cubic: Cubic, d: U512, x: U512, z: Option<U512>) -> Result<Option<U512>, ProtocolError> {
    if cubic.b.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let flavor = if z.is_some() {
        CryptoFlavor::Three
    } else {
        CryptoFlavor::Two
    };
    let cubic = cubic.scaled(flavor);
    if cubic.a.is_zero() || cubic.b.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let (delta0, delta1) = cubic.deltas(flavor);
    let left = delta1.checked_mul(delta1).ok_or(UNSAFE_BALANCES)?;
    let right = I512::unchecked_from(4)
        .checked_mul(delta0)
        .and_then(|product| product.checked_mul(delta0))
        .and_then(|product| div_i512_fast(product, cubic.b).checked_mul(delta0))
        .ok_or(UNSAFE_BALANCES)?;
    let discriminant = left.checked_add(right).ok_or(UNSAFE_BALANCES)?;
    if discriminant <= I512::ZERO {
        return Ok(None);
    }
    let discriminant = u512_to_u256(discriminant.unsigned_abs())?;
    let sqrt = u256_to_u512(isqrt_u256_fast(discriminant));
    let signed_cbrt = |magnitude, negative| -> Result<I512, ProtocolError> {
        let root = signed(curve_cbrt(magnitude))?;
        Ok(if negative { -root } else { root })
    };
    let b_root = signed_cbrt(cubic.b.unsigned_abs(), cubic.b.is_negative())?;
    let other_root = signed_cbrt(
        (sqrt + delta1.unsigned_abs()) >> 1usize,
        delta1 <= I512::ZERO,
    )?;
    let term = RECIP_WAD.div_i512(mul_i512_narrow(
        RECIP_WAD.div_i512(mul_i512_narrow(b_root, b_root)),
        other_root,
    ));
    if term.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let three = I512::unchecked_from(3);
    let y = if let Some(z) = z {
        let root = RECIP_3
            .div_i512(cubic.b + div_i512_fast(mul_i512_narrow(cubic.b, delta0), term) - term);
        let d_sq_27 = RECIP_27.div_u512(mul_u512_narrow(d, d));
        let factor = div_u512_fast(mul_u512_narrow(div_u512_fast(d_sq_27, z), d), x);
        div_i512_fast(
            signed(factor)?.checked_mul(root).ok_or(UNSAFE_BALANCES)?,
            cubic.a,
        )
    } else {
        let wad = pow10(18);
        let wad_b = mul_i512_narrow(wad, cubic.b);
        let root = div_i512_fast(
            mul_i512_narrow(wad, term)
                - wad_b
                - mul_i512_narrow(div_i512_fast(wad_b, term), delta0),
            mul_i512_narrow(three, cubic.a),
        );
        let factor = div_u512_fast(mul_u512_narrow(d, d), x);
        let scaled_y = signed(factor)?.checked_mul(root).ok_or(UNSAFE_BALANCES)?;
        RECIP_WAD.div_i512(scaled_y / I512::unchecked_from(4))
    };
    positive(y).map(Some)
}

/// Computes the Curve `CryptoSwap` dynamic swap fee (`1e10` scale) interpolating between
/// `mid_fee` (near peg) and `out_fee` (off peg) via `fee_gamma` using the deployed reduction coefficient.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`].
pub fn crypto_dynamic_fee(
    xp: &[U256],
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
) -> Result<u64, ProtocolError> {
    let n_usize = xp.len();
    if !(2..=MAX_CRYPTO_COINS).contains(&n_usize) {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap dynamic fee requires 2 or 3 coins",
        ));
    }
    if U256::from(mid_fee) >= FEE_DENOM || U256::from(out_fee) >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve CryptoSwap mid_fee and out_fee must be < 1e10",
        ));
    }
    if mid_fee == out_fee {
        return Ok(mid_fee);
    }
    let n_u64 = u64::try_from(n_usize).unwrap_or(2);
    let sum: U512 = xp.iter().copied().map(u256_to_u512).sum();
    if sum.is_zero() {
        return Err(UNSAFE_BALANCES);
    }
    let sum_recip = RecipDiv::new(sum);
    let k = if let [x, y] = xp {
        let step1 = sum_recip.div_u512(mul_u512_u64(u256_to_u512(*x), WAD_U64.wrapping_mul(4)));
        sum_recip.div_u512(mul_u512_narrow(step1, u256_to_u512(*y)))
    } else {
        xp.iter().fold(WAD_U512, |weight, x| {
            sum_recip.div_u512(mul_u512_narrow(
                mul_u512_u64(weight, n_u64),
                u256_to_u512(*x),
            ))
        })
    };
    let gamma = u256_to_u512(fee_gamma);
    let weight = if n_usize == 3 && gamma.is_zero() {
        k
    } else {
        let denominator = (gamma + WAD_U512)
            .checked_sub(k)
            .filter(|value| !value.is_zero())
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;
        div_u512_fast(mul_u512_u64(gamma, WAD_U64), denominator)
    };
    let fee = RECIP_WAD
        .div_u512(mul_u512_u64(weight, mid_fee) + mul_u512_u64(WAD_U512 - weight, out_fee));
    u64::try_from(fee).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

/// Quotes an exact-input Curve `CryptoSwap` / TwoCrypto-NG / TriCrypto-NG exchange
/// `coin[coin_in_idx] -> coin[coin_out_idx]`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_curve_crypto_exchange(
    pool: &CurveCryptoPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveCryptoSwapQuote, ProtocolError> {
    quote_curve_crypto_exchange_at_time(pool, coin_in_idx, coin_out_idx, amount_in, 0, 0)
}

/// Prepared immutable Curve `CryptoSwap` quote context caching scaled balances `xp` and
/// invariant `D` (recomputed once when `pool.d == 0 || block_timestamp < future_a_gamma_time`).
#[derive(Debug)]
pub(crate) struct PreparedCurveCrypto {
    xp: SmallVec<[U256; MAX_CRYPTO_COINS]>,
    ann: U256,
    gamma: U256,
    invariant_d: U256,
    coin_in_idx: usize,
    coin_out_idx: usize,
    bal_in: U256,
    bal_out: U256,
    prec_in: U256,
    ps_in: U256,
    out_denom: U512,
    xp_out_old: U256,
    mid_fee: u64,
    out_fee: u64,
    fee_gamma: U256,
    admin_fee: u64,
}

impl PreparedCurveCrypto {
    #[expect(
        clippy::too_many_lines,
        reason = "validates CryptoSwap parameters, scales balances, and computes invariant D once"
    )]
    pub(crate) fn prepare(
        pool: &CurveCryptoPoolView<'_>,
        coin_in_idx: usize,
        coin_out_idx: usize,
        block_timestamp: u64,
        future_a_gamma_time: u64,
    ) -> Result<Self, ProtocolError> {
        let coin_count = pool.balances.len();
        if !(2..=MAX_CRYPTO_COINS).contains(&coin_count)
            || pool.price_scale.len() != coin_count
            || pool.precisions.len() != coin_count
            || coin_in_idx == coin_out_idx
            || coin_in_idx >= coin_count
            || coin_out_idx >= coin_count
        {
            return Err(ProtocolError::InvalidParameters(
                "invalid Curve CryptoSwap pool dimensions or coin indices",
            ));
        }
        if U256::from(pool.mid_fee) >= FEE_DENOM
            || U256::from(pool.out_fee) >= FEE_DENOM
            || U256::from(pool.admin_fee) >= FEE_DENOM
        {
            return Err(ProtocolError::InvalidParameters(
                "Curve CryptoSwap fee parameters must be < 1e10",
            ));
        }

        // Scale balances to 1e18 USD/coin0-equivalent units: xp[k] = bal[k] * precisions[k] * price_scale[k] / WAD.
        let mut xp: SmallVec<[U256; MAX_CRYPTO_COINS]> = SmallVec::with_capacity(coin_count);
        for k in 0..coin_count {
            let bal = pool
                .balances
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap balance",
                ))?;
            let prec = pool
                .precisions
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap precision",
                ))?;
            let ps = pool
                .price_scale
                .get(k)
                .copied()
                .ok_or(ProtocolError::InvalidParameters(
                    "missing CryptoSwap price_scale",
                ))?;
            if prec.is_zero() || ps.is_zero() || (k == 0 && ps != WAD) {
                return Err(ProtocolError::InvalidParameters(
                    "invalid Curve CryptoSwap precisions or price scale",
                ));
            }
            let scaled_prod = u256_to_u512(bal)
                .checked_mul(u256_to_u512(prec))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                .checked_mul(u256_to_u512(ps))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let scaled = u512_to_u256(RECIP_WAD.div_u512(scaled_prod))?;
            xp.push(scaled);
        }

        let ann = pool.a;
        let invariant_d = if pool.d.is_zero() || block_timestamp < future_a_gamma_time {
            newton_d(ann, pool.gamma, &xp)?
        } else {
            pool.d
        };
        if invariant_d.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap invariant D == 0",
            });
        }

        let bal_in = pool
            .balances
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance_in"))?;
        let bal_out = pool
            .balances
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance_out"))?;
        let prec_in = pool
            .precisions
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing precision_in"))?;
        let ps_in = pool
            .price_scale
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing price_scale_in"))?;
        let prec_out = pool
            .precisions
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing precision_out"))?;
        let ps_out = pool
            .price_scale
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing price_scale_out"))?;
        let xp_out_old = xp
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing xp_out"))?;
        let out_denom = u256_to_u512(prec_out)
            .checked_mul(u256_to_u512(ps_out))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        Ok(Self {
            xp,
            ann,
            gamma: pool.gamma,
            invariant_d,
            coin_in_idx,
            coin_out_idx,
            bal_in,
            bal_out,
            prec_in,
            ps_in,
            out_denom,
            xp_out_old,
            mid_fee: pool.mid_fee,
            out_fee: pool.out_fee,
            fee_gamma: pool.fee_gamma,
            admin_fee: pool.admin_fee,
        })
    }

    pub(crate) fn quote(&self, amount_in: U256) -> Result<CurveCryptoSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }

        let new_balance_in = self
            .bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let x_new_prod = u256_to_u512(new_balance_in)
            .checked_mul(u256_to_u512(self.prec_in))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_mul(u256_to_u512(self.ps_in))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let x_new_scaled = u512_to_u256(RECIP_WAD.div_u512(x_new_prod))?;

        let mut xp = SmallVec::<[U256; MAX_CRYPTO_COINS]>::from_slice(&self.xp);
        if let Some(slot) = xp.get_mut(self.coin_in_idx) {
            *slot = x_new_scaled;
        }

        let y_post = newton_y(
            self.ann,
            self.gamma,
            &xp,
            self.invariant_d,
            self.coin_out_idx,
        )?;
        let dy_xp = self
            .xp_out_old
            .checked_sub(y_post)
            .and_then(|delta| delta.checked_sub(U256::ONE))
            .ok_or(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap normalized output cannot cover the one-unit offset",
            })?;

        // Convert dy_xp back to raw coin_out units (rounded DOWN).
        let dy_raw = u512_to_u256(div_u512_fast(
            mul_u512_u64(u256_to_u512(dy_xp), WAD_U64),
            self.out_denom,
        ))?;

        // Compute dynamic fee on post-trade state matching Vyper `_fee(xp)`.
        if let Some(slot) = xp.get_mut(self.coin_out_idx) {
            *slot = y_post;
        }
        let eff_fee_e10 = crypto_dynamic_fee(&xp, self.mid_fee, self.out_fee, self.fee_gamma)?;

        let fee_paid = if let Some(prod) = dy_raw.checked_mul(U256::from(eff_fee_e10)) {
            RECIP_FEE_DENOM.div_u256(prod)
        } else {
            mul_div_down(dy_raw, U256::from(eff_fee_e10), FEE_DENOM)?
        };
        let amount_out = dy_raw.saturating_sub(fee_paid);
        let admin_fee_paid = if let Some(prod) = fee_paid.checked_mul(U256::from(self.admin_fee)) {
            RECIP_FEE_DENOM.div_u256(prod)
        } else {
            mul_div_down(fee_paid, U256::from(self.admin_fee), FEE_DENOM)?
        };

        // CryptoSwap accounts for admin profit through LP value, outside the swap transfer.
        if amount_out >= self.bal_out {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve CryptoSwap cannot drain coin reserve",
            });
        }

        let new_balance_out = self
            .bal_out
            .checked_sub(amount_out)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

        Ok(CurveCryptoSwapQuote {
            amount_in,
            amount_out,
            fee_paid,
            admin_fee_paid,
            effective_fee_e10: eff_fee_e10,
            new_balance_in,
            new_balance_out,
        })
    }
}

/// Quotes an exchange using the pinned block timestamp to determine whether to recompute D.
///
/// # Errors
///
/// Returns the same validation, arithmetic and liquidity errors as [`quote_curve_crypto_exchange`].
pub fn quote_curve_crypto_exchange_at_time(
    pool: &CurveCryptoPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
    block_timestamp: u64,
    future_a_gamma_time: u64,
) -> Result<CurveCryptoSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let prepared = PreparedCurveCrypto::prepare(
        pool,
        coin_in_idx,
        coin_out_idx,
        block_timestamp,
        future_a_gamma_time,
    )?;
    prepared.quote(amount_in)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U512;

    use super::{CryptoFlavor, POW10_I512, POW10_U512, cubic_scale_divisor, pow10};
    use crate::math::fixed::I512;

    fn ref_cubic_scale_divisor(threshold: U512, flavor: CryptoFlavor) -> I512 {
        let exponents: &[usize] = if matches!(flavor, CryptoFlavor::Three) {
            &[48, 44, 40, 36, 32, 28, 24, 20]
        } else {
            &[48, 46, 44, 42, 40, 38, 36, 34, 32, 30, 28, 26, 24, 20]
        };
        exponents
            .iter()
            .find(|&&exp| threshold > U512::from(10u64).pow(U512::from(exp)))
            .map_or(I512::ONE, |&exp| {
                I512::from_raw(U512::from(10u64).pow(U512::from(exp - 18)))
            })
    }

    #[test]
    fn pow10_const_tables_and_bit_len_scale_divisor_match_reference_exhaustively() {
        for exp in 0usize..=48 {
            let expected_u = U512::from(10u64).pow(U512::from(exp));
            let expected_i = I512::from_raw(expected_u);
            assert_eq!(POW10_U512.get(exp).copied().unwrap(), expected_u);
            assert_eq!(POW10_I512.get(exp).copied().unwrap(), expected_i);
            assert_eq!(pow10(exp), expected_i);
        }

        let mut samples: Vec<U512> = vec![U512::ZERO, U512::ONE];
        for exp in 0usize..=50 {
            let p = U512::from(10u64).pow(U512::from(exp));
            samples.push(p.saturating_sub(U512::ONE));
            samples.push(p);
            samples.push(p + U512::ONE);
        }
        for bits in 0usize..=200 {
            let p2 = U512::ONE << bits;
            samples.push(p2.saturating_sub(U512::ONE));
            samples.push(p2);
            samples.push(p2 + U512::ONE);
        }
        for threshold in samples {
            for flavor in [CryptoFlavor::Two, CryptoFlavor::Three] {
                assert_eq!(
                    cubic_scale_divisor(threshold, flavor),
                    ref_cubic_scale_divisor(threshold, flavor),
                    "divisor mismatch at threshold={threshold}"
                );
            }
        }

        // Verify every compile-time `Recip64` constant matches `reciprocal_2by1`.
        for (d, r) in [
            (3u64, super::RECIP_3),
            (9, super::RECIP_9),
            (27, super::RECIP_27),
            (729, super::RECIP_729),
            (10_000, super::RECIP_10K),
            (1_000_000, super::RECIP_1M),
            (400_000_000, super::RECIP_400M),
            (super::PRECISION_U64, super::RECIP_1E14),
            (super::FEE_DENOM_U64, super::RECIP_FEE_DENOM),
            (super::WAD_U64, super::RECIP_WAD),
        ] {
            let shift = d.leading_zeros();
            let d_norm = d << shift;
            assert_eq!(r.shift, shift);
            assert_eq!(r.d_norm, d_norm);
            assert_eq!(r.v, super::reciprocal_2by1(d_norm));
        }
    }

    fn ref_curve_cbrt_vyper(value: U512) -> U512 {
        use super::{CBRT_CUTOFF, CBRT_CUTOFF_X_WAD};
        use crate::math::fixed::WAD_U512;

        let (scaled, scale) = if value >= CBRT_CUTOFF_X_WAD {
            (value, U512::from(1_000_000_000_000u64))
        } else if value >= CBRT_CUTOFF {
            (value * WAD_U512, U512::from(1_000_000u64))
        } else {
            (value * WAD_U512 * WAD_U512, U512::ONE)
        };
        let log2 = scaled.bit_len().saturating_sub(1);
        let mantissa: u64 = match log2 % 3 {
            0 => 1_000_000,
            1 => 1_260_000,
            _ => 1_587_600,
        };
        let mut root =
            ((U512::ONE << (log2 / 3)) * U512::from(mantissa)) / U512::from(1_000_000u64);
        for _ in 0..7 {
            if root.is_zero() {
                return U512::ZERO;
            }
            root = ((root << 1usize) + scaled / (root * root)) / U512::from(3u64);
        }
        root * scale
    }

    #[test]
    fn curve_cbrt_matches_vyper_reference_across_all_certificate_boundaries() {
        use alloy_primitives::U256;

        use super::curve_cbrt_u256_certified;
        use crate::math::fixed::u256_to_u512;

        // Verify `curve_cbrt_u256_certified` certificate exactness and fallback triggers on
        // small integers, near `r^3 - 1`, `r^3`, `r^3 + 3r^2 - 1`, `r^3 + 3r^2`, and 256-bit maxima.
        let mut cbrt_u256_cases: Vec<U256> = (0u64..=512).map(U256::from).collect();
        for r in [
            1u128,
            2,
            3,
            10,
            1_000,
            1_000_000,
            u128::from(u64::MAX),
            1u128 << 70,
            1u128 << 84,
            // Largest r such that r^3 <= U256::MAX is ~4.87e25 (< 2^86)
            48_740_834_812_604_277_979_424_521u128,
        ] {
            let r_u256 = U256::from(r);
            if let Some(r_sq) = r_u256.checked_mul(r_u256)
                && let Some(r_cube) = r_sq.checked_mul(r_u256)
            {
                let three_r_sq = r_sq.saturating_mul(U256::from(3u64));
                for cand in [
                    r_cube.saturating_sub(U256::ONE),
                    r_cube,
                    r_cube.saturating_add(U256::ONE),
                    r_cube.saturating_add(three_r_sq.saturating_sub(U256::ONE)),
                    r_cube.saturating_add(three_r_sq),
                    r_cube.saturating_add(three_r_sq.saturating_add(U256::ONE)),
                ] {
                    cbrt_u256_cases.push(cand);
                }
            }
        }
        cbrt_u256_cases.push(U256::from(u64::MAX));
        cbrt_u256_cases.push(U256::from(u128::MAX));
        cbrt_u256_cases.push(U256::MAX - U256::ONE);
        cbrt_u256_cases.push(U256::MAX);

        // Ensure both certified fast path and Vyper fallback path are exercised.
        let mut saw_certified = false;
        let mut saw_fallback = false;
        for scaled in cbrt_u256_cases {
            if let Some(cert) = curve_cbrt_u256_certified(scaled) {
                saw_certified = true;
                let s512 = u256_to_u512(scaled);
                let log2 = s512.bit_len().saturating_sub(1);
                let mantissa: u64 = match log2 % 3 {
                    0 => 1_000_000,
                    1 => 1_260_000,
                    _ => 1_587_600,
                };
                let mut root =
                    ((U512::ONE << (log2 / 3)) * U512::from(mantissa)) / U512::from(1_000_000u64);
                for _ in 0..7 {
                    if root.is_zero() {
                        break;
                    }
                    root = ((root << 1usize) + s512 / (root * root)) / U512::from(3u64);
                }
                assert_eq!(
                    U512::from(cert),
                    root,
                    "certified cbrt mismatch at scaled={scaled}"
                );
            } else {
                saw_fallback = true;
            }
        }
        assert!(saw_certified && saw_fallback);
    }

    #[test]
    fn curve_cbrt_u512_cutoffs_and_large_values_match_vyper_reference() {
        use super::{CBRT_CUTOFF, CBRT_CUTOFF_X_WAD, curve_cbrt};

        let mut cbrt_u512_cases: Vec<U512> = vec![
            U512::ZERO,
            U512::ONE,
            U512::from(2u64),
            U512::from(7u64),
            U512::from(8u64),
            U512::from(26u64),
            U512::from(27u64),
            U512::from(u64::MAX),
            U512::from(u128::MAX),
            CBRT_CUTOFF - U512::ONE,
            CBRT_CUTOFF,
            CBRT_CUTOFF + U512::ONE,
            CBRT_CUTOFF_X_WAD - U512::ONE,
            CBRT_CUTOFF_X_WAD,
            CBRT_CUTOFF_X_WAD + U512::ONE,
            U512::ONE << 255usize,
            U512::ONE << 256usize,
            U512::ONE << 320usize,
            U512::ONE << 380usize,
        ];
        for shift in (10usize..=360).step_by(17) {
            let base = U512::ONE << shift;
            cbrt_u512_cases.push(base - U512::ONE);
            cbrt_u512_cases.push(base);
            cbrt_u512_cases.push(base + U512::from(123_456_789u64));
        }
        for value in cbrt_u512_cases {
            assert_eq!(
                curve_cbrt(value),
                ref_curve_cbrt_vyper(value),
                "curve_cbrt mismatch at value={value}"
            );
        }
    }

    #[test]
    fn isqrt_fast_matches_exact_floor_sqrt_across_boundaries() {
        use alloy_primitives::U256;

        use super::{isqrt_u256_fast, isqrt_u512_fast};

        for k in [
            U256::ZERO,
            U256::ONE,
            U256::from(2u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            (U256::ONE << 127usize) - U256::ONE,
            U256::ONE << 127usize,
        ] {
            if let Some(sq) = k.checked_mul(k) {
                for n in [
                    sq.saturating_sub(U256::ONE),
                    sq,
                    sq.saturating_add(U256::ONE),
                ] {
                    let r = isqrt_u256_fast(n);
                    assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
                    if let Some(r1) = r.checked_add(U256::ONE) {
                        assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
                    }
                }
            }
        }
        for n in [U256::MAX - U256::ONE, U256::MAX] {
            let r = isqrt_u256_fast(n);
            assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
            let r1 = r + U256::ONE;
            assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
        }
        for shift in [0usize, 1, 63, 64, 127, 128, 255, 256, 384, 510] {
            let base = U512::ONE << shift;
            for n in [
                base.saturating_sub(U512::ONE),
                base,
                base.saturating_add(U512::ONE),
            ] {
                let r = isqrt_u512_fast(n);
                assert!(r.checked_mul(r).is_some_and(|rr| rr <= n));
                let r1 = r + U512::ONE;
                assert!(r1.checked_mul(r1).is_none_or(|rr| rr > n));
            }
        }
        let r_max = isqrt_u512_fast(U512::MAX);
        assert!(r_max.checked_mul(r_max).is_some_and(|rr| rr <= U512::MAX));
        assert!((r_max + U512::ONE).checked_mul(r_max + U512::ONE).is_none());
    }

    #[test]
    fn high_gamma_twocrypto_and_tricrypto_quotes_maintain_invariant_and_prepared_parity() {
        use alloy_primitives::U256;

        use super::{
            CurveCryptoPoolView, PreparedCurveCrypto, newton_d, newton_y,
            quote_curve_crypto_exchange,
        };
        use crate::math::fixed::WAD;

        // High-gamma TwoCrypto (exercises cubic & iterative_y paths and dynamic fee).
        let balances_2 = [U256::from(5_000_000u64) * WAD, U256::from(2_100u64) * WAD];
        let prices_2 = [WAD, U256::from(2_400u64) * WAD];
        let prec_2 = [U256::from(1u64), U256::from(1u64)];
        let ann_2 = U256::from(400_000u64);
        for gamma_val in [
            145_000_000_000_000u64,     // standard 0.000145
            10_000_000_000_000_000u64,  // 0.01
            150_000_000_000_000_000u64, // high gamma 0.15 (triggers iterative_y on large swaps)
        ] {
            let gamma = U256::from(gamma_val);
            let pool = CurveCryptoPoolView {
                balances: &balances_2,
                price_scale: &prices_2,
                precisions: &prec_2,
                a: ann_2,
                gamma,
                d: U256::ZERO,
                mid_fee: 3_000_000,
                out_fee: 45_000_000,
                fee_gamma: U256::from(2_300_000_000_000_000u64),
                admin_fee: 5_000_000_000,
            };
            let prepared = PreparedCurveCrypto::prepare(&pool, 0, 1, 0, 0).unwrap();
            for amount_in in [
                U256::from(1_000u64) * WAD,
                U256::from(250_000u64) * WAD,
                U256::from(1_500_000u64) * WAD,
            ] {
                let q_single = quote_curve_crypto_exchange(&pool, 0, 1, amount_in).unwrap();
                let q_prep = prepared.quote(amount_in).unwrap();
                assert_eq!(q_single, q_prep);
                assert!(q_single.amount_out > U256::ZERO);
                assert!(q_single.new_balance_out < balances_2[1]);
            }
        }

        // High-gamma & standard TriCrypto (exercises curve_cbrt, newton_d, tricrypto cubic & iterative_y).
        let balances_3 = [
            U256::from(12_000_000u64) * U256::from(1_000_000u64), // 6-dec USDT
            U256::from(180u64) * U256::from(100_000_000u64),      // 8-dec WBTC
            U256::from(4_800u64) * WAD,                           // 18-dec WETH
        ];
        let prices_3 = [WAD, U256::from(65_000u64) * WAD, U256::from(2_500u64) * WAD];
        let prec_3 = [
            U256::from(1_000_000_000_000u64),
            U256::from(10_000_000_000u64),
            U256::from(1u64),
        ];
        let ann_3 = U256::from(1_707_629u64) * U256::from(27u64);
        for gamma_val in [11_809_167_828_997u64, 10_000_000_000_000_000u64] {
            let gamma = U256::from(gamma_val);
            let xp = [
                balances_3[0] * prec_3[0],
                (balances_3[1] * prec_3[1] * prices_3[1]) / WAD,
                (balances_3[2] * prec_3[2] * prices_3[2]) / WAD,
            ];
            let d = newton_d(ann_3, gamma, &xp).unwrap();
            assert!(d > U256::ZERO);
            let mut xp_after = xp;
            xp_after[0] += U256::from(500_000u64) * WAD;
            let y_out = newton_y(ann_3, gamma, &xp_after, d, 2).unwrap();
            assert!(y_out < xp[2]);

            let pool = CurveCryptoPoolView {
                balances: &balances_3,
                price_scale: &prices_3,
                precisions: &prec_3,
                a: ann_3,
                gamma,
                d,
                mid_fee: 3_000_000,
                out_fee: 30_000_000,
                fee_gamma: U256::from(500_000_000_000_000u64),
                admin_fee: 5_000_000_000,
            };
            let prepared = PreparedCurveCrypto::prepare(&pool, 0, 2, 0, 0).unwrap();
            let amt = U256::from(500_000u64) * U256::from(1_000_000u64);
            let q_single = quote_curve_crypto_exchange(&pool, 0, 2, amt).unwrap();
            let q_prep = prepared.quote(amt).unwrap();
            assert_eq!(q_single, q_prep);
            assert!(q_single.amount_out > U256::ZERO);
        }
    }

    #[test]
    fn twocrypto_and_tricrypto_coefficients_preserve_exact_integer_rounding_order() {
        use alloy_primitives::U256;

        use super::{
            CurveCryptoPoolView, MAX_D, cubic_y, newton_y, quote_curve_crypto_exchange,
            twocrypto_coefficients,
        };
        use crate::math::fixed::{WAD, u512_to_u256};

        // Regression test for non-divisible `ann * gamma^2` (where `400_000_000 ∤ ann * gamma^2`):
        // `floor(floor(d * ann * gamma^2 / 400_000_000) / x) = 26_180_510_033_900_000_000_000_001`,
        // whereas dividing before multiplying by `d` would yield `...000_000` (off by 1 wei).
        let ann_u = U512::from(400_001u64);
        let gamma_u = U512::from(123_456_789_012_345u64);
        let d_u = MAX_D; // 10^33
        let x_u = U512::from(582_174_176_035_907_919_655_420_057_611_736u128);

        let ann_i = I512::from_raw(ann_u);
        let gamma_i = I512::from_raw(gamma_u);
        let d_i = I512::from_raw(d_u);
        let x_i = I512::from_raw(x_u);
        let g_sq_i = gamma_i * gamma_i;
        let a_ref = pow10(32);
        let scaled_ref =
            I512::unchecked_from(4) * ann_i * g_sq_i / I512::unchecked_from(400_000_000);
        let b_first_ref = d_i * ann_i * g_sq_i / I512::unchecked_from(400_000_000) / x_i;
        assert_eq!(
            b_first_ref,
            I512::from_raw(U512::from(26_180_510_033_900_000_000_000_001u128))
        );
        let b_ref = b_first_ref
            - I512::unchecked_from(3) * a_ref
            - I512::unchecked_from(2) * gamma_i * pow10(14);
        let c_ref = I512::unchecked_from(3) * a_ref
            + I512::unchecked_from(4) * gamma_i * pow10(14)
            + g_sq_i / pow10(4)
            + scaled_ref * x_i / d_i
            - scaled_ref;
        let d_ref = -(pow10(18) + gamma_i) * (pow10(18) + gamma_i) / pow10(4);

        let fast_two = twocrypto_coefficients(ann_u, gamma_u, d_u, x_u).unwrap();
        assert_eq!(fast_two.a, a_ref);
        assert_eq!(fast_two.b, b_ref);
        assert_eq!(fast_two.c, c_ref);
        assert_eq!(fast_two.d, d_ref);

        // Verify full `newton_y` and `quote_curve_crypto_exchange` parity on the exact same state.
        let ref_y = cubic_y(
            super::Cubic {
                a: a_ref,
                b: b_ref,
                c: c_ref,
                d: d_ref,
            },
            d_u,
            x_u,
            None,
        )
        .unwrap()
        .unwrap();
        let ann_256 = u512_to_u256(ann_u).unwrap();
        let gamma_256 = u512_to_u256(gamma_u).unwrap();
        let d_256 = u512_to_u256(d_u).unwrap();
        let x_256 = u512_to_u256(x_u).unwrap();
        let ref_y_256 = u512_to_u256(ref_y).unwrap();
        let dx = U256::from(10_000_000_000_000_000_000_000_000_000_000u128); // 1e31
        let y_start = ref_y_256 + dx;
        let fast_y = newton_y(ann_256, gamma_256, &[x_256, y_start], d_256, 1).unwrap();
        assert_eq!(fast_y, ref_y_256);

        let bals = [x_256 - dx, y_start];
        let scales = [WAD, WAD];
        let precs = [U256::ONE, U256::ONE];
        let view = CurveCryptoPoolView {
            balances: &bals,
            price_scale: &scales,
            precisions: &precs,
            a: ann_256,
            gamma: gamma_256,
            d: d_256,
            mid_fee: 3_000_000,
            out_fee: 3_000_000,
            fee_gamma: WAD,
            admin_fee: 5_000_000_000,
        };
        let quote = quote_curve_crypto_exchange(&view, 0, 1, dx).unwrap();
        let expected_gross = y_start - ref_y_256 - U256::ONE;
        let expected_fee =
            expected_gross * U256::from(3_000_000u64) / U256::from(10_000_000_000u64);
        assert_eq!(quote.amount_out, expected_gross - expected_fee);
    }

    #[test]
    fn tricrypto_coefficients_preserve_exact_integer_rounding_order() {
        use super::tricrypto_coefficients;

        // Verify TriCrypto coefficients preserve exact rounding order on non-divisible inputs.
        let tri_ann = U512::from(46_105_987u64);
        let tri_gamma = U512::from(11_809_167_828_999u64);
        let tri_d = U512::from(305_025_218_640_597_297_313_701u128);
        let tri_x = U512::from(160_000_000_000_000_000_000_003u128);
        let tri_z = U512::from(70_000_000_000_000_000_000_007u128);
        let fast_tri = tricrypto_coefficients(tri_ann, tri_gamma, tri_d, tri_x, tri_z).unwrap();
        let [ta, tg, td, tx, tz] = [tri_ann, tri_gamma, tri_d, tri_x, tri_z].map(I512::from_raw);
        let tg2 = tg * tg;
        let n3 = I512::unchecked_from(27);
        assert_eq!(fast_tri.a, pow10(36) / n3);
        assert_eq!(
            fast_tri.b,
            pow10(36) / I512::unchecked_from(9) + I512::unchecked_from(2) * pow10(18) * tg / n3
                - (td * td / tx) * tg2 * ta / (n3 * n3) / pow10(4) / tz
        );
        assert_eq!(
            fast_tri.c,
            pow10(36) / I512::unchecked_from(9)
                + tg * (tg + I512::unchecked_from(4) * pow10(18)) / n3
                + (tg2 * (tx + tz - td) / td) * ta / n3 / pow10(4)
        );
        assert_eq!(fast_tri.d, (pow10(18) + tg) * (pow10(18) + tg) / n3);
    }
}

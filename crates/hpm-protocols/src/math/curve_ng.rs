//! Exact Vyper-parity Curve StableSwap-NG integer Newton solver (`get_D`, `get_y`, ramped `A`,
//! dynamic off-peg fee, and directional floor rounding).
//!
//! Enforces the Vyper 255-iteration convergence limit: non-convergence returns
//! [`ProtocolError::CurveNoConvergence`] cleanly instead of looping or panicking.

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::CurveStableFlavor;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::fixed::{WAD, mul_div_down, mul_div_up};

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const FEE_DENOM_U64: u64 = 10_000_000_000;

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

#[expect(
    clippy::inline_always,
    reason = "eliminates 24-byte x86-64 sret stack round-trips inside Newton inner division loop"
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
fn add_limbs_4(a: [u64; 4], b: [u64; 4]) -> Option<[u64; 4]> {
    let (r0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (r1, c1b) = t1.overflowing_add(u64::from(c0));
    let (t2, c2a) = a[2].overflowing_add(b[2]);
    let (r2, c2b) = t2.overflowing_add(u64::from(c1a | c1b));
    let (t3, c3a) = a[3].overflowing_add(b[3]);
    let (r3, c3b) = t3.overflowing_add(u64::from(c2a | c2b));
    (!(c3a | c3b)).then_some([r0, r1, r2, r3])
}

#[inline]
fn gt_limbs_4(a: [u64; 4], b: [u64; 4]) -> bool {
    U256::from_limbs(a) > U256::from_limbs(b)
}

#[inline]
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
const RECIP_1000: Recip64 = Recip64 {
    shift: 54,
    d_norm: 0xfa00_0000_0000_0000,
    v: 0x0624_dd2f_1a9f_be76,
};
const RECIP_FEE_DENOM: Recip64 = Recip64 {
    shift: 30,
    d_norm: 0x9502_f900_0000_0000,
    v: 0xb7cd_fd9d_7bdb_ab7d,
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
            1_000 => RECIP_1000,
            FEE_DENOM_U64 => RECIP_FEE_DENOM,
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

    #[inline]
    const fn raw(self) -> u64 {
        self.d_norm.wrapping_shr(self.shift)
    }

    #[inline]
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

    #[inline]
    fn div_u192_to_u128(self, l0: u64, l1: u64, l2: u64) -> u128 {
        let [u0, u1, u2, u3, _] = shl_limbs_4([l0, l1, l2, 0], self.shift);
        let (_, r2) = if u3 == 0 && u2 < self.d_norm {
            (0, u2)
        } else {
            udiv_2by1_norm(u3, u2, self.d_norm, self.v)
        };
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, _) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        join_u128(q0, q1)
    }

    #[inline]
    fn div_rem_u256(self, limbs: [u64; 4]) -> ([u64; 4], bool) {
        let [l0, l1, l2, l3] = limbs;
        if (l2 | l3) == 0 {
            let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
            let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
                (0, u1)
            } else {
                udiv_2by1_norm(u2, u1, self.d_norm, self.v)
            };
            let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
            return ([q0, q1, 0, 0], r0 != 0);
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        let (q3, r3) = if l3 == 0 {
            (0, u3)
        } else {
            udiv_2by1_norm(u4, u3, self.d_norm, self.v)
        };
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.d_norm, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        ([q0, q1, q2, q3], r0 != 0)
    }
}

/// Compact 32-byte (align 8) 2-limb reciprocal (`raw` is reconstructed via `>> shift`).
#[derive(Clone, Copy, Debug)]
struct Recip128 {
    d1: u64,
    d0: u64,
    v: u64,
    shift: u32,
}

impl Recip128 {
    const ZERO: Self = Self {
        d1: 0,
        d0: 0,
        v: 0,
        shift: 0,
    };

    #[inline]
    fn new(raw: u128) -> Self {
        debug_assert!(
            raw > u128::from(u64::MAX),
            "Recip128 requires 2-limb divisor > u64::MAX"
        );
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

    #[inline]
    fn raw(self) -> u128 {
        join_u128(self.d0, self.d1).wrapping_shr(self.shift)
    }

    #[inline]
    fn step(self, rem1: u64, rem0: u64, limb: u64) -> (u64, u64, u64) {
        let (q, rem) = udiv_3by2_norm(rem1, rem0, limb, self.d1, self.d0, self.v);
        let (lo, hi) = split_u128(rem);
        (q, hi, lo)
    }

    /// Exact `limbs / self.raw()` returning `(quotient, has_remainder)` when quotient fits in `u128`.
    #[expect(
        clippy::inline_always,
        reason = "eliminates 24-byte Option<(u128, bool)> sret overhead in Newton inner loop"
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
            self.step(u3, u2, u1)
        };
        let (q0, rem0) = udiv_3by2_norm(r1, r0, u0, self.d1, self.d0, self.v);
        Some((join_u128(q0, q1), rem0 != 0))
    }

    #[inline]
    fn div_u256_to_u128_checked(self, limbs: [u64; 4]) -> Option<u128> {
        self.div_rem_u256_to_u128_checked(limbs).map(|(q, _)| q)
    }

    #[inline]
    fn div_rem_u256(self, limbs: [u64; 4]) -> ([u64; 4], bool) {
        let [l0, l1, l2, l3] = limbs;
        if (l2 | l3) == 0 {
            let n128 = join_u128(l0, l1);
            if n128 < self.raw() {
                return ([0; 4], n128 != 0);
            }
            let [u0, u1, u2, _, _] = shl_limbs_4([l0, l1, 0, 0], self.shift);
            let (q0, rem) = udiv_3by2_norm(u2, u1, u0, self.d1, self.d0, self.v);
            return ([q0, 0, 0, 0], rem != 0);
        }
        let [u0, u1, u2, u3, u4] = shl_limbs_4(limbs, self.shift);
        let (q2, r1, r0) = if l3 == 0 {
            (0, u3, u2)
        } else {
            self.step(u4, u3, u2)
        };
        let (q1, r1, r0) = self.step(r1, r0, u1);
        let (q0, rem) = udiv_3by2_norm(r1, r0, u0, self.d1, self.d0, self.v);
        ([q0, q1, q2, 0], rem != 0)
    }
}

/// Compact 40-byte reciprocal wrapper keeping `PreparedCurveSwap` strictly `<= 584 B`.
#[derive(Clone, Copy, Debug)]
enum RecipDiv256 {
    One,
    U64(Recip64),
    U128(Recip128),
    Large(U256),
}

impl RecipDiv256 {
    #[inline]
    fn new(den: U256) -> Self {
        let [d0, d1, d2, d3] = *den.as_limbs();
        if (d2 | d3) != 0 {
            Self::Large(den)
        } else if d1 != 0 {
            Self::U128(Recip128::new(join_u128(d0, d1)))
        } else if d0 == 1 {
            Self::One
        } else if d0 != 0 {
            Self::U64(Recip64::new(d0))
        } else {
            Self::Large(den)
        }
    }

    #[inline]
    fn mul_div(self, lhs: U256, rhs: U256, rounding: Rounding) -> Result<U256, ProtocolError> {
        let [a0, a1, a2, a3] = *lhs.as_limbs();
        let [b0, b1, b2, b3] = *rhs.as_limbs();
        if (a2 | a3 | b2 | b3) == 0 {
            let prod = mul_u128_wide(join_u128(a0, a1), join_u128(b0, b1));
            match self {
                Self::One => return Ok(U256::from_limbs(prod)),
                Self::U64(r) => {
                    let (q, has_rem) = r.div_rem_u256(prod);
                    let q_u = U256::from_limbs(q);
                    return match rounding {
                        Rounding::Down => Ok(q_u),
                        Rounding::Up => {
                            if has_rem {
                                q_u.checked_add(U256::ONE)
                                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                            } else {
                                Ok(q_u)
                            }
                        }
                    };
                }
                Self::U128(r) => {
                    let (q, has_rem) = r.div_rem_u256(prod);
                    let q_u = U256::from_limbs(q);
                    return match rounding {
                        Rounding::Down => Ok(q_u),
                        Rounding::Up => {
                            if has_rem {
                                q_u.checked_add(U256::ONE)
                                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                            } else {
                                Ok(q_u)
                            }
                        }
                    };
                }
                Self::Large(_) => {}
            }
        }
        let den = match self {
            Self::One => {
                return lhs
                    .checked_mul(rhs)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow));
            }
            Self::U64(r) => U256::from(r.raw()),
            Self::U128(r) => U256::from(r.raw()),
            Self::Large(d) => d,
        };
        match rounding {
            Rounding::Down => mul_div_down(lhs, rhs, den),
            Rounding::Up => mul_div_up(lhs, rhs, den),
        }
    }
}

/// Exact integer `floor(sqrt(n))` over `U256` using `core::u128::isqrt` + 1 reciprocal Newton step.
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
    let hi_limbs = hi.as_limbs();
    let seed = join_u128(hi_limbs[0], hi_limbs[1]).isqrt();
    let s1 = seed.wrapping_add(1);
    let n_sh = n >> shift;
    let sh = *n_sh.as_limbs();
    let mut x1 = u64::try_from(s1).map_or_else(
        |_| {
            if shift >= 64 {
                // `s1 == 2^64` and `shift == 64` means `x0 = 2^128` and `q = floor(n / 2^128) = (l3, l2)`,
                // so `floor((2^128 + q) / 2) == 2^127 + (q >> 1)` with zero overflow.
                (1u128 << 127) | (join_u128(l2, l3) >> 1usize)
            } else {
                let x0 = s1 << shift;
                let q = join_u128(sh[1], sh[2]);
                (x0 & q).wrapping_add((x0 ^ q) >> 1usize)
            }
        },
        |s1_u64| {
            let q = Recip64::new(s1_u64).div_u192_to_u128(sh[0], sh[1], sh[2]);
            let x0 = s1 << shift;
            // Overflow-free exact `floor((x0 + q) / 2)` for all `u128`.
            (x0 & q).wrapping_add((x0 ^ q) >> 1usize)
        },
    );
    let sq = U256::from_limbs(mul_u128_wide(x1, x1));
    if sq > n {
        x1 = x1.wrapping_sub(1);
    }
    U256::from(x1)
}

#[inline]
fn mul_div_u256_fast(
    lhs: U256,
    rhs: U256,
    den: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let [a0, a1, a2, a3] = *lhs.as_limbs();
    let [b0, b1, b2, b3] = *rhs.as_limbs();
    let [d0, d1, d2, d3] = *den.as_limbs();
    if (a2 | a3 | b2 | b3 | d2 | d3) == 0 && (d0 | d1) != 0 {
        let a128 = join_u128(a0, a1);
        let b128 = join_u128(b0, b1);
        let den128 = join_u128(d0, d1);
        let prod = mul_u128_wide(a128, b128);
        let (q, has_rem) = if d1 == 0 {
            if d0 == 1 {
                return Ok(U256::from_limbs(prod));
            }
            Recip64::new(d0).div_rem_u256(prod)
        } else {
            Recip128::new(den128).div_rem_u256(prod)
        };
        let q_u = U256::from_limbs(q);
        return match rounding {
            Rounding::Down => Ok(q_u),
            Rounding::Up => {
                if has_rem {
                    q_u.checked_add(U256::ONE)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                } else {
                    Ok(q_u)
                }
            }
        };
    }
    match rounding {
        Rounding::Down => mul_div_down(lhs, rhs, den),
        Rounding::Up => mul_div_up(lhs, rhs, den),
    }
}

#[derive(Clone, Copy, Debug)]
enum Div128 {
    One,
    U64(Recip64),
    U128(Recip128),
}

impl Div128 {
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
    fn mul_div_u128_checked(self, lhs: u128, rhs: u128) -> Option<u128> {
        let prod = mul_u128_wide(lhs, rhs);
        match self {
            Self::One => ((prod[2] | prod[3]) == 0).then(|| join_u128(prod[0], prod[1])),
            Self::U64(r) => {
                let (q, _) = r.div_rem_u256(prod);
                ((q[2] | q[3]) == 0).then(|| join_u128(q[0], q[1]))
            }
            Self::U128(r) => r.div_u256_to_u128_checked(prod),
        }
    }
}

#[inline]
fn mul_div_u128_down_checked(lhs: u128, rhs: u128, den: u128) -> Option<u128> {
    if den == 0 {
        return None;
    }
    Div128::new(den).mul_div_u128_checked(lhs, rhs)
}

#[inline]
fn div_u128_a_prec(prod: u128, a_precision: u64) -> u128 {
    match a_precision {
        1 => prod,
        100 => prod / 100,
        1_000 => prod / 1_000,
        _ => Recip64::new(a_precision).div_rem_u128(prod).0,
    }
}

#[inline]
fn mul_div_u128_a_prec_checked(lhs: u128, rhs: u128, a_precision: u64) -> Option<u128> {
    if let Some(prod) = lhs.checked_mul(rhs) {
        return Some(div_u128_a_prec(prod, a_precision));
    }
    if a_precision == 1 {
        return None;
    }
    let (q, _) = Recip64::new(a_precision).div_rem_u256(mul_u128_wide(lhs, rhs));
    ((q[2] | q[3]) == 0).then(|| join_u128(q[0], q[1]))
}

#[inline]
fn mul_div_fee_denom_fast(
    val: U256,
    fee_u64: u64,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let [v0, v1, v2, v3] = *val.as_limbs();
    if (v2 | v3) == 0
        && let Some(prod) = join_u128(v0, v1).checked_mul(u128::from(fee_u64))
    {
        let q = match rounding {
            Rounding::Down => prod / u128::from(FEE_DENOM_U64),
            Rounding::Up => prod.div_ceil(u128::from(FEE_DENOM_U64)),
        };
        return Ok(U256::from(q));
    }
    RecipDiv256::U64(RECIP_FEE_DENOM).mul_div(val, U256::from(fee_u64), rounding)
}

#[inline]
fn div_rem_u256_by_u128_checked(limbs: [u64; 4], den: u128) -> Option<(u128, bool)> {
    if den == 0 {
        return None;
    }
    if den > u128::from(u64::MAX) {
        Recip128::new(den).div_rem_u256_to_u128_checked(limbs)
    } else if den == 1 {
        ((limbs[2] | limbs[3]) == 0).then(|| (join_u128(limbs[0], limbs[1]), false))
    } else {
        let d64 = u64::try_from(den).ok()?;
        let (q, has_rem) = Recip64::new(d64).div_rem_u256(limbs);
        ((q[2] | q[3]) == 0).then(|| (join_u128(q[0], q[1]), has_rem))
    }
}

#[inline(never)]
fn compute_d_u128_all_128(
    xp: &[U256],
    n_u128: u128,
    ann: u128,
    ann_minus: u128,
    a_precision: u64,
    sum: u128,
) -> Option<Result<U256, ProtocolError>> {
    let n_usize = xp.len();
    if n_usize > MAX_STACK_COINS {
        return None;
    }
    let n_plus_one = n_u128.checked_add(1)?;
    let term_s = mul_div_u128_a_prec_checked(ann, sum, a_precision)?;
    // Fixed stack array avoids `SmallVec` spill/capacity branches while amortizing 1 `Recip128`
    // per coin across all Newton iterations with zero `__udivti3` calls.
    let mut recips = [Recip128::ZERO; MAX_STACK_COINS];
    for (slot, &x) in recips.iter_mut().zip(xp.iter()) {
        let denom = u128::try_from(x).ok()?.checked_mul(n_u128)?;
        if denom <= u128::from(u64::MAX) {
            return None;
        }
        *slot = Recip128::new(denom);
    }
    let active_recips = recips.get(..n_usize)?;
    let mut d = sum;
    for _ in 0..MAX_NEWTON_ITERS {
        let mut d_p = d;
        for &r in active_recips {
            d_p = r.div_u256_to_u128_checked(mul_u128_wide(d_p, d))?;
        }
        let numerator_factor = term_s.checked_add(d_p.checked_mul(n_u128)?)?;
        let denom_a = mul_div_u128_a_prec_checked(ann_minus, d, a_precision)?;
        let denom = denom_a.checked_add(n_plus_one.checked_mul(d_p)?)?;
        if denom == 0 {
            return None;
        }
        // Exact delta-step rewrite of `d_next = floor((numerator_factor * d) / denom)`:
        // - `numerator_factor == denom` => `d_next == d` (0 divisions)
        // - `numerator_factor < denom`: `d_next = d - ceil((denom - numerator_factor) * d / denom)`
        // - `numerator_factor > denom`: `d_next = d + floor((numerator_factor - denom) * d / denom)`
        // Eliminates the final iteration's 256/128 division completely and cuts intermediate
        // iterations to 1 `udiv_3by2_norm` step whenever `|d_next - d| < 2^64`.
        match numerator_factor.cmp(&denom) {
            core::cmp::Ordering::Equal => return Some(Ok(U256::from(d))),
            core::cmp::Ordering::Less => {
                let delta = denom.wrapping_sub(numerator_factor);
                let prod = mul_u128_wide(delta, d);
                if (prod[2] | prod[3]) == 0 {
                    let p128 = join_u128(prod[0], prod[1]);
                    if p128 == 0 {
                        return Some(Ok(U256::from(d)));
                    }
                    if p128 <= denom {
                        return Some(Ok(U256::from(d.checked_sub(1)?)));
                    }
                }
                let (q, has_rem) = div_rem_u256_by_u128_checked(prod, denom)?;
                let step = q.checked_add(u128::from(has_rem))?;
                d = d.checked_sub(step)?;
                if step <= 1 {
                    return Some(Ok(U256::from(d)));
                }
            }
            core::cmp::Ordering::Greater => {
                let delta = numerator_factor.wrapping_sub(denom);
                let prod = mul_u128_wide(delta, d);
                if (prod[2] | prod[3]) == 0 {
                    let p128 = join_u128(prod[0], prod[1]);
                    if p128 < denom {
                        return Some(Ok(U256::from(d)));
                    }
                    if p128.wrapping_sub(denom) < denom {
                        return Some(Ok(U256::from(d.checked_add(1)?)));
                    }
                }
                let (step, _) = div_rem_u256_by_u128_checked(prod, denom)?;
                d = d.checked_add(step)?;
                if step <= 1 {
                    return Some(Ok(U256::from(d)));
                }
            }
        }
    }
    Some(Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    }))
}

#[cold]
#[inline(never)]
fn compute_d_u128_mixed(
    xp: &[U256],
    n_u128: u128,
    ann: u128,
    ann_minus: u128,
    a_precision: u64,
    sum: u128,
) -> Option<Result<U256, ProtocolError>> {
    let n_usize = xp.len();
    let n_plus_one = n_u128.checked_add(1)?;
    let term_s = mul_div_u128_a_prec_checked(ann, sum, a_precision)?;
    let mut xp_n_divs: SmallVec<[Div128; MAX_STACK_COINS]> = SmallVec::with_capacity(n_usize);
    for &x in xp {
        let denom = u128::try_from(x).ok()?.checked_mul(n_u128)?;
        xp_n_divs.push(Div128::new(denom));
    }

    let mut d = sum;
    for _ in 0..MAX_NEWTON_ITERS {
        let mut d_p = d;
        for &denom_div in &xp_n_divs {
            d_p = denom_div.mul_div_u128_checked(d_p, d)?;
        }
        let d_prev = d;
        let numerator_factor = term_s.checked_add(d_p.checked_mul(n_u128)?)?;
        let denom_a = mul_div_u128_a_prec_checked(ann_minus, d, a_precision)?;
        let denom = denom_a.checked_add(n_plus_one.checked_mul(d_p)?)?;
        d = mul_div_u128_down_checked(numerator_factor, d, denom)?;
        if d.abs_diff(d_prev) <= 1 {
            return Some(Ok(U256::from(d)));
        }
    }
    Some(Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    }))
}

#[inline]
fn compute_d_u128_fast(
    xp: &[U256],
    amp_precise: U256,
    a_precision: u64,
) -> Option<Result<U256, ProtocolError>> {
    let n_usize = xp.len();
    if n_usize > MAX_STACK_COINS {
        return None;
    }
    let n_u128 = u128::try_from(n_usize).ok()?;
    let amp_u128 = u128::try_from(amp_precise).ok()?;
    let ann = amp_u128.checked_mul(n_u128)?;
    let a_prec = u128::from(a_precision);
    let ann_minus = ann.checked_sub(a_prec)?;

    let mut sum = 0u128;
    let mut all_gt_u64 = true;
    for &x in xp {
        let x128 = u128::try_from(x).ok()?;
        sum = sum.checked_add(x128)?;
        if x128.checked_mul(n_u128)? <= u128::from(u64::MAX) {
            all_gt_u64 = false;
        }
    }
    if all_gt_u64 {
        compute_d_u128_all_128(xp, n_u128, ann, ann_minus, a_precision, sum)
    } else {
        compute_d_u128_mixed(xp, n_u128, ann, ann_minus, a_precision, sum)
    }
}

#[inline]
fn exact_wad_multiple_u64(rate: U256) -> Option<u64> {
    let [r0, r1, r2, r3] = *rate.as_limbs();
    if (r2 | r3) != 0 {
        return None;
    }
    if r1 == 0 {
        if r0 == WAD_U64 {
            return Some(1);
        }
        return (r0.wrapping_rem(WAD_U64) == 0).then_some(r0 / WAD_U64);
    }
    let (q, has_rem) = RECIP_WAD.div_rem_u256([r0, r1, 0, 0]);
    (!has_rem && q[1] == 0).then_some(q[0])
}

#[inline]
fn mul_rate_div_wad_fast(
    val: U256,
    rate: U256,
    rate_div_wad: Option<u64>,
) -> Result<U256, ProtocolError> {
    if let Some(factor) = rate_div_wad {
        if factor == 1 {
            return Ok(val);
        }
        if let Some(prod) = val.checked_mul(U256::from(factor)) {
            return Ok(prod);
        }
    }
    let [v0, v1, v2, v3] = *val.as_limbs();
    let [r0, r1, r2, r3] = *rate.as_limbs();
    if (v2 | v3 | r2 | r3) == 0
        && let Some(prod) = join_u128(v0, v1).checked_mul(join_u128(r0, r1))
    {
        return Ok(U256::from(prod / u128::from(WAD_U64)));
    }
    RecipDiv256::U64(RECIP_WAD).mul_div(val, rate, Rounding::Down)
}

#[inline]
fn solve_curve_y_certified_u128(d128: u128, b128: u128, coeff_c: U256) -> Option<U256> {
    let cl = *coeff_c.as_limbs();
    if d128 == 0 || (cl[0] | cl[1] | cl[2] | cl[3]) == 0 || cl[3] >= (1u64 << 62) {
        return None;
    }
    let d_sq = mul_u128_wide(d128, d128);
    add_limbs_4(d_sq, cl)?;
    let s_abs = b128.abs_diff(d128);
    let [fc0, fc1, fc2, fc3, _] = shl_limbs_4(cl, 2);
    let disc = add_limbs_4(mul_u128_wide(s_abs, s_abs), [fc0, fc1, fc2, fc3])?;
    let root_disc_u = isqrt_u256_fast(U256::from_limbs(disc));
    let rl = *root_disc_u.as_limbs();
    if (rl[2] | rl[3]) != 0 {
        return None;
    }
    let root_disc = join_u128(rl[0], rl[1]);
    let r = if d128 >= b128 {
        let sum = d128.saturating_sub(b128).checked_add(root_disc)?;
        sum >> 1usize
    } else {
        root_disc.checked_sub(s_abs)? >> 1usize
    };
    if d128 < r {
        return None;
    }
    let r1 = r.checked_add(1)?;
    let denom_r = r.checked_add(r)?.checked_add(b128)?.checked_sub(d128)?;
    if denom_r == 0 {
        return None;
    }
    let r1_sq = mul_u128_wide(r1, r1);
    let c_plus_one = add_limbs_4(cl, [1, 0, 0, 0])?;
    let term = mul_u128_wide(r1, s_abs);
    let cond3 = if b128 >= d128 {
        gt_limbs_4(add_limbs_4(r1_sq, term)?, c_plus_one)
    } else {
        gt_limbs_4(r1_sq, add_limbs_4(c_plus_one, term)?)
    };
    if !cond3 {
        return None;
    }
    let lhs4 = add_limbs_4(mul_u128_wide(r, r), cl)?;
    let rhs4 = mul_u128_wide(r1, denom_r);
    if !gt_limbs_4(rhs4, lhs4) {
        return None;
    }
    Some(U256::from(r))
}

/// Mathematically certified O(1) exact solution to Vyper's `get_y` quadratic Newton loop
/// `y_{k+1} = floor((y_k^2 + c) / (2 * y_k + b - D))` starting at `y_0 = D`.
///
/// Returns `Some(r)` ONLY when ALL four sufficient algebraic conditions are proven with zero
/// divisions:
/// 1. `D^2 + c <= U256::MAX` and `2 * D + b <= U256::MAX` (zero overflow across all iterates),
/// 2. `D >= r` and `2 * r + b > D` (monotone containment `r <= y_k <= D` & convergence in `<= 128 < 255` steps),
/// 3. `f(r + 1) > 1` (proves `g(y) <= y - 2` for every `y >= r + 2` and `g(r + 1) == r`),
/// 4. `r^2 + c < (r + 1) * (2 * r + b - D)` (proves `g(r) == r`).
///
/// Under (1)-(4), every trajectory from `y_0 = D` terminates at `r` with 0-wei exact Vyper parity.
#[inline]
fn solve_curve_y_certified(invariant_d: U256, coeff_b: U256, coeff_c: U256) -> Option<U256> {
    if invariant_d.is_zero() || coeff_c.is_zero() {
        return None;
    }
    let dl = *invariant_d.as_limbs();
    let bl = *coeff_b.as_limbs();
    if (dl[2] | dl[3] | bl[2] | bl[3]) == 0
        && let Some(r) =
            solve_curve_y_certified_u128(join_u128(dl[0], dl[1]), join_u128(bl[0], bl[1]), coeff_c)
    {
        return Some(r);
    }

    invariant_d.checked_mul(invariant_d)?.checked_add(coeff_c)?;
    invariant_d.checked_add(invariant_d)?.checked_add(coeff_b)?;

    let s_abs = coeff_b.abs_diff(invariant_d);
    let four_c = coeff_c.checked_mul(U256::from(4u64))?;
    let disc = s_abs.checked_mul(s_abs)?.checked_add(four_c)?;
    let root_disc = isqrt_u256_fast(disc);
    let r = if invariant_d >= coeff_b {
        invariant_d.saturating_sub(coeff_b).checked_add(root_disc)? >> 1usize
    } else {
        root_disc.checked_sub(s_abs)? >> 1usize
    };

    if invariant_d < r {
        return None;
    }
    let denom_r = r
        .checked_add(r)?
        .checked_add(coeff_b)?
        .checked_sub(invariant_d)?;
    if denom_r.is_zero() {
        return None;
    }
    let r1 = r.checked_add(U256::ONE)?;
    let r1_sq = r1.checked_mul(r1)?;
    let c_plus_one = coeff_c.checked_add(U256::ONE)?;

    // Condition 3: f(r + 1) > 1
    let cond3 = if coeff_b >= invariant_d {
        let term = r1.checked_mul(coeff_b.saturating_sub(invariant_d))?;
        r1_sq.checked_add(term)? > c_plus_one
    } else {
        let term = r1.checked_mul(invariant_d.saturating_sub(coeff_b))?;
        r1_sq > c_plus_one.checked_add(term)?
    };
    if !cond3 {
        return None;
    }

    // Condition 4: g(r) == r <=> r^2 + c < (r + 1) * (2r + b - D)
    let lhs4 = r.checked_mul(r)?.checked_add(coeff_c)?;
    let rhs4 = r1.checked_mul(denom_r)?;
    if lhs4 >= rhs4 {
        return None;
    }

    Some(r)
}

/// Curve StableSwap-NG `A_PRECISION` scaling factor (`100`).
pub const A_PRECISION: u64 = 100;
/// Curve StableSwap-NG `FEE_DENOMINATOR` (`1e10`).
pub const FEE_DENOM: U256 = U256::from_limbs([10_000_000_000u64, 0, 0, 0]);
/// Maximum Newton-Raphson iterations matching Vyper `StableSwapNG`.
pub const MAX_NEWTON_ITERS: u16 = 255;
/// Estimated execution gas for a Curve StableSwap-NG `exchange` call.
pub const CURVE_NG_SWAP_GAS: u64 = 165_000;
/// Maximum coins stack-allocated per Curve pool without heap allocation.
pub const MAX_STACK_COINS: usize = 8;

/// Borrowed Curve StableSwap-NG pool parameters matching `hpm_pool_state::CurveNgSoA`.
#[derive(Clone, Copy, Debug)]
pub struct CurveNgPoolView<'a> {
    /// Raw per-coin token balances.
    pub balances: &'a [U256],
    /// Per-coin rate multipliers scaled by `1e18` (`WAD`).
    pub stored_rates: &'a [U256],
    /// Initial amplification parameter (`A * A_PRECISION`).
    pub initial_a: u64,
    /// Future ramped amplification parameter (`A * A_PRECISION`).
    pub future_a: u64,
    /// Ramp start timestamp.
    pub initial_a_time: u64,
    /// Ramp end timestamp.
    pub future_a_time: u64,
    /// Base swap fee (`1e10` scale).
    pub fee: u64,
    /// Dynamic off-peg fee multiplier (`1e10` scale; `<= 1e10` disables off-peg boost).
    pub offpeg_fee_multiplier: u64,
    /// Admin fee fraction of swap fee (`1e10` scale).
    pub admin_fee: u64,
    /// Current snapshot block timestamp in seconds.
    pub now_timestamp: u64,
}

/// Exact Curve StableSwap-NG exchange quote and post-swap balance deltas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurveNgSwapQuote {
    /// Exact input amount consumed in coin `i`.
    pub amount_in: U256,
    /// Exact net output amount received in coin `j` (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee charged in coin `j` units.
    pub fee_paid: U256,
    /// Admin fee portion deducted from pool balance `j`.
    pub admin_fee_paid: U256,
    /// Updated pool balance for coin `i`.
    pub new_balance_in: U256,
    /// Updated pool balance for coin `j`.
    pub new_balance_out: U256,
}

/// Computes the linearly ramped amplification parameter `A * A_PRECISION` at `now_timestamp`
/// matching Vyper `StableSwapNG._A()`.
#[must_use]
pub fn ramped_a(
    initial_a: u64,
    future_a: u64,
    initial_a_time: u64,
    future_a_time: u64,
    now_timestamp: u64,
) -> U256 {
    if now_timestamp >= future_a_time || future_a_time <= initial_a_time {
        return U256::from(future_a);
    }
    if now_timestamp <= initial_a_time {
        return U256::from(initial_a);
    }
    let elapsed = U256::from(now_timestamp.saturating_sub(initial_a_time));
    let duration = U256::from(future_a_time.saturating_sub(initial_a_time));
    let a0 = U256::from(initial_a);
    let a1 = U256::from(future_a);
    if a1 > a0 {
        let diff = a1.saturating_sub(a0);
        let delta = mul_div_down(diff, elapsed, duration).unwrap_or(U256::ZERO);
        a0.saturating_add(delta)
    } else {
        let diff = a0.saturating_sub(a1);
        let delta = mul_div_down(diff, elapsed, duration).unwrap_or(U256::ZERO);
        a0.saturating_sub(delta)
    }
}

/// Computes the Curve StableSwap-NG dynamic off-peg swap fee (`1e10` scale) matching Vyper
/// `_dynamic_fee(xpi, xpj, fee, offpeg_fee_multiplier)`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] if `base_fee >= FEE_DENOM` or
/// [`ProtocolError::Math`] on arithmetic overflow.
pub fn dynamic_fee(
    xpi: U256,
    xpj: U256,
    base_fee: u64,
    offpeg_fee_multiplier: u64,
) -> Result<U256, ProtocolError> {
    let fee_u = U256::from(base_fee);
    if fee_u >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve base_fee must be < FEE_DENOM",
        ));
    }
    let mult = U256::from(offpeg_fee_multiplier);
    if mult <= FEE_DENOM {
        return Ok(fee_u);
    }
    let xps2 = xpi
        .checked_add(xpj)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if xps2.is_zero() {
        return Ok(fee_u);
    }
    // xps2 = (xpi + xpj)^2; prod = 4 * xpi * xpj.
    // To stay overflow-safe for large 18-dec balances, compute ratio = (4 * xpi * xpj) / (xpi + xpj)^2
    // via two checked mul_divs in WAD precision reusing one reciprocal for `xps2`.
    let xps2_limbs = *xps2.as_limbs();
    let in_limbs = *xpi.as_limbs();
    let out_limbs = *xpj.as_limbs();
    if (xps2_limbs[2] | xps2_limbs[3] | in_limbs[2] | in_limbs[3] | out_limbs[2] | out_limbs[3])
        == 0
    {
        let xps2_128 = join_u128(xps2_limbs[0], xps2_limbs[1]);
        if xps2_128 > u128::from(u64::MAX)
            && let Some(four_xpi) = join_u128(in_limbs[0], in_limbs[1]).checked_mul(4)
        {
            let recip = Recip128::new(xps2_128);
            if let Some(s1_val) =
                recip.div_u256_to_u128_checked(mul_u128_wide(four_xpi, u128::from(WAD_U64)))
                && let Some(br_val) = recip.div_u256_to_u128_checked(mul_u128_wide(
                    s1_val,
                    join_u128(out_limbs[0], out_limbs[1]),
                ))
                && let Some(boost_num) =
                    u128::from(offpeg_fee_multiplier.saturating_sub(FEE_DENOM_U64))
                        .checked_mul(br_val)
            {
                let denom_boost = boost_num / u128::from(WAD_U64);
                let denom_u128 = u128::from(FEE_DENOM_U64).wrapping_add(denom_boost);
                if let Ok(denom_u64) = u64::try_from(denom_u128) {
                    let prod = u128::from(offpeg_fee_multiplier).wrapping_mul(u128::from(base_fee));
                    let (q, has_rem) = Recip64::new(denom_u64).div_rem_u128(prod);
                    let dyn_fee = q.wrapping_add(u128::from(has_rem));
                    return Ok(U256::from(dyn_fee).max(fee_u).min(FEE_DENOM));
                }
            }
        }
    }
    let four = U256::from(4u64);
    let xps2_recip = RecipDiv256::new(xps2);
    let step1 = xps2_recip.mul_div(four.saturating_mul(xpi), WAD, Rounding::Down)?;
    let balance_ratio_wad = xps2_recip.mul_div(step1, xpj, Rounding::Down)?;
    let mult_minus_one = mult.saturating_sub(FEE_DENOM);
    let denom_boost =
        RecipDiv256::U64(RECIP_WAD).mul_div(mult_minus_one, balance_ratio_wad, Rounding::Down)?;
    let denom = FEE_DENOM
        .checked_add(denom_boost)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    // Dynamic fee = (mult * base_fee) / (FEE_DENOM + (mult - FEE_DENOM) * 4*xpi*xpj/(xpi+xpj)^2)
    // Round UP so fee is conservative.
    let dl = denom.as_limbs();
    let dyn_fee = if (dl[1] | dl[2] | dl[3]) == 0 && dl[0] != 0 {
        let prod = u128::from(offpeg_fee_multiplier).wrapping_mul(u128::from(base_fee));
        let (q, has_rem) = Recip64::new(dl[0]).div_rem_u128(prod);
        U256::from(q.wrapping_add(u128::from(has_rem)))
    } else {
        mul_div_up(mult, fee_u, denom)?
    };
    Ok(dyn_fee.max(fee_u).min(FEE_DENOM))
}

/// Computes the Curve `StableSwap` invariant `D` via Newton-Raphson iteration (max 255 iterations),
/// matching Vyper `StableSwapNG.get_D(xp, amp)` with `A_PRECISION = 100`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_d(xp: &[U256], amp_precise: U256) -> Result<U256, ProtocolError> {
    compute_d_with_precision(xp, amp_precise, A_PRECISION)
}

#[inline]
fn compute_d_p_step(
    d: U256,
    iter: u16,
    xp_n: &[U256],
    xp_n_recips: &mut SmallVec<[RecipDiv256; MAX_STACK_COINS]>,
) -> Result<U256, ProtocolError> {
    let mut d_p = d;
    if iter == 0 {
        for &denom in xp_n {
            d_p = mul_div_down(d_p, d, denom)?;
        }
    } else {
        if xp_n_recips.is_empty() {
            xp_n_recips.extend(xp_n.iter().map(|&denom| RecipDiv256::new(denom)));
        }
        for &denom_recip in xp_n_recips.iter() {
            d_p = denom_recip.mul_div(d_p, d, Rounding::Down)?;
        }
    }
    Ok(d_p)
}

/// Computes the Curve / Balancer `StableSwap` invariant `D` with explicit `a_precision` divisor
/// (`1` for Curve v1 unscaled `A`, `100` for Curve StableSwap-NG, `1_000` for Balancer Stable).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_d_with_precision(
    xp: &[U256],
    amp_precise: U256,
    a_precision: u64,
) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2 {
        return Err(ProtocolError::InvalidParameters(
            "Curve pool requires at least 2 coins",
        ));
    }
    if a_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "StableSwap a_precision must be > 0",
        ));
    }
    let n = U256::from(
        u64::try_from(n_usize).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
    );
    let ann = amp_precise
        .checked_mul(n)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let a_prec = U256::from(a_precision);
    if amp_precise.is_zero() || ann < a_prec {
        return Err(ProtocolError::InvalidParameters(
            "Curve amplification A must be non-zero with Ann >= A_PRECISION",
        ));
    }

    let mut sum = U256::ZERO;
    for &x in xp {
        if x.is_zero() {
            return Ok(U256::ZERO);
        }
        sum = sum
            .checked_add(x)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    }
    if sum.is_zero() {
        return Ok(U256::ZERO);
    }

    if let Some(res) = compute_d_u128_fast(xp, amp_precise, a_precision) {
        return res;
    }

    let one = U256::from(1u64);
    let ann_minus = ann
        .checked_sub(a_prec)
        .ok_or(ProtocolError::InvalidParameters(
            "Curve Ann must be >= A_PRECISION",
        ))?;
    let n_plus_one = n
        .checked_add(one)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let a_prec_recip = RecipDiv256::new(a_prec);
    let term_s = if a_precision == 1 {
        ann.checked_mul(sum)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
    } else {
        a_prec_recip.mul_div(ann, sum, Rounding::Down)?
    };
    let mut xp_n: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(n_usize);
    for &x in xp {
        xp_n.push(
            x.checked_mul(n)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        );
    }
    let mut xp_n_recips: SmallVec<[RecipDiv256; MAX_STACK_COINS]> = SmallVec::new();

    let mut d = sum;
    for iter in 0..MAX_NEWTON_ITERS {
        let d_p = compute_d_p_step(d, iter, &xp_n, &mut xp_n_recips)?;
        let d_prev = d;
        // D = (Ann * S / a_prec + D_P * N) * D / ((Ann - a_prec) * D / a_prec + (N + 1) * D_P)
        let term_dp_n = d_p
            .checked_mul(n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let numerator_factor = term_s
            .checked_add(term_dp_n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom_a = if a_precision == 1 {
            ann_minus
                .checked_mul(d)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        } else {
            a_prec_recip.mul_div(ann_minus, d, Rounding::Down)?
        };
        let denom = denom_a
            .checked_add(
                n_plus_one
                    .checked_mul(d_p)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            )
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

        d = mul_div_u256_fast(numerator_factor, d, denom, Rounding::Down)?;
        if d.abs_diff(d_prev) <= one {
            return Ok(d);
        }
    }

    Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    })
}

/// Computes post-swap normalized balance `y` of coin `j` when coin `i` has normalized balance `x`,
/// matching Vyper `StableSwapNG.get_y(i, j, x, xp, amp, D)` with `A_PRECISION = 100`.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_y(
    coin_in_idx: usize,
    coin_out_idx: usize,
    x_new_scaled: U256,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
) -> Result<U256, ProtocolError> {
    compute_y_with_precision(
        coin_in_idx,
        coin_out_idx,
        x_new_scaled,
        xp,
        amp_precise,
        invariant_d,
        A_PRECISION,
    )
}

/// Computes post-swap normalized balance `y` with explicit `a_precision` divisor (`1`, `100`, or `1_000`).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn compute_y_with_precision(
    coin_in_idx: usize,
    coin_out_idx: usize,
    x_new_scaled: U256,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
    a_precision: u64,
) -> Result<U256, ProtocolError> {
    let y = solve_curve_y(
        Some((coin_in_idx, x_new_scaled)),
        coin_out_idx,
        xp,
        amp_precise,
        invariant_d,
        a_precision,
        Rounding::Up,
    )?;
    y.checked_add(U256::ONE)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

#[inline]
fn solve_curve_y_u128_fast(
    input: Option<(usize, U256)>,
    coin_out_idx: usize,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
    a_precision: u64,
    rounding: Rounding,
) -> Option<Result<U256, ProtocolError>> {
    let n_u128 = u128::try_from(xp.len()).ok()?;
    let d128 = u128::try_from(invariant_d).ok()?;
    let amp128 = u128::try_from(amp_precise).ok()?;
    let ann128 = amp128.checked_mul(n_u128)?;
    let ann_u64 = u64::try_from(ann128).ok()?;
    let ann_n_u64 = u64::try_from(ann128.checked_mul(n_u128)?).ok()?;
    let d_a_prec = d128.checked_mul(u128::from(a_precision))?;

    let mut coeff_c = d128;
    let mut sum_other = 0u128;
    for (idx, &bal) in xp.iter().enumerate() {
        if idx == coin_out_idx {
            continue;
        }
        let x_k_u256 = input.filter(|&(i, _)| i == idx).map_or(bal, |(_, x)| x);
        if x_k_u256.is_zero() {
            return Some(Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero coin balance in Curve get_y",
            }));
        }
        let x_k = u128::try_from(x_k_u256).ok()?;
        sum_other = sum_other.checked_add(x_k)?;
        let denom = x_k.checked_mul(n_u128)?;
        if denom <= u128::from(u64::MAX) {
            return None;
        }
        let prod = mul_u128_wide(coeff_c, d128);
        let (mut q128, has_rem) = Recip128::new(denom).div_rem_u256_to_u128_checked(prod)?;
        if matches!(rounding, Rounding::Up) && has_rem {
            q128 = q128.checked_add(1)?;
        }
        coeff_c = q128;
    }
    let (c_limbs, c_rem) = Recip64::new(ann_n_u64).div_rem_u256(mul_u128_wide(coeff_c, d_a_prec));
    let mut coeff_c_u256 = U256::from_limbs(c_limbs);
    if matches!(rounding, Rounding::Up) && c_rem {
        coeff_c_u256 = coeff_c_u256.checked_add(U256::ONE)?;
    }
    let (b_term, _) = Recip64::new(ann_u64).div_rem_u128(d_a_prec);
    let b128 = sum_other.checked_add(b_term)?;
    if let Some(certified) = solve_curve_y_certified_u128(d128, b128, coeff_c_u256) {
        return Some(Ok(certified));
    }
    Some(solve_curve_y_quadratic_newton(
        invariant_d,
        U256::from(b128),
        coeff_c_u256,
    ))
}

fn solve_curve_y(
    input: Option<(usize, U256)>,
    coin_out_idx: usize,
    xp: &[U256],
    amp_precise: U256,
    invariant_d: U256,
    a_precision: u64,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    let n_usize = xp.len();
    if n_usize < 2
        || input.is_some_and(|(i, _)| i >= n_usize || i == coin_out_idx)
        || coin_out_idx >= n_usize
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve coin indices (i, j)",
        ));
    }
    if a_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "StableSwap a_precision must be > 0",
        ));
    }
    let coin_count = U256::from(
        u64::try_from(n_usize).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
    );
    let ann = amp_precise
        .checked_mul(coin_count)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    if ann.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Curve amplification A must be non-zero",
        ));
    }
    if let Some(res) = solve_curve_y_u128_fast(
        input,
        coin_out_idx,
        xp,
        amp_precise,
        invariant_d,
        a_precision,
        rounding,
    ) {
        return res;
    }
    let a_prec = U256::from(a_precision);
    let mut coeff_c = invariant_d;
    let mut sum_other = U256::ZERO;
    for (idx, &bal) in xp.iter().enumerate() {
        if idx == coin_out_idx {
            continue;
        }
        let x_k = input.filter(|&(i, _)| i == idx).map_or(bal, |(_, x)| x);
        if x_k.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero coin balance in Curve get_y",
            });
        }
        sum_other = sum_other
            .checked_add(x_k)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = x_k
            .checked_mul(coin_count)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        coeff_c = mul_div_u256_fast(coeff_c, invariant_d, denom, rounding)?;
    }
    let d_a_prec = invariant_d
        .checked_mul(a_prec)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let ann_n = ann
        .checked_mul(coin_count)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    coeff_c = mul_div_u256_fast(coeff_c, d_a_prec, ann_n, rounding)?;
    let coeff_b = sum_other
        .checked_add(mul_div_u256_fast(invariant_d, a_prec, ann, Rounding::Down)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    solve_curve_y_quadratic(invariant_d, coeff_b, coeff_c)
}

#[inline]
fn solve_curve_y_quadratic(
    invariant_d: U256,
    coeff_b: U256,
    coeff_c: U256,
) -> Result<U256, ProtocolError> {
    if let Some(certified) = solve_curve_y_certified(invariant_d, coeff_b, coeff_c) {
        return Ok(certified);
    }
    solve_curve_y_quadratic_newton(invariant_d, coeff_b, coeff_c)
}

#[cold]
#[inline(never)]
fn solve_curve_y_quadratic_newton(
    invariant_d: U256,
    coeff_b: U256,
    coeff_c: U256,
) -> Result<U256, ProtocolError> {
    let one = U256::from(1u64);
    let two = U256::from(2u64);
    let mut bal_y = invariant_d;
    for _ in 0..MAX_NEWTON_ITERS {
        let y_prev = bal_y;
        // y = (y^2 + c) / (2 * y + b - D)
        let y_sq = bal_y
            .checked_mul(bal_y)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let num = y_sq
            .checked_add(coeff_c)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let denom = two
            .checked_mul(bal_y)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_add(coeff_b)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            .checked_sub(invariant_d)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        if denom.is_zero() {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        bal_y = num
            .checked_div(denom)
            .ok_or(ProtocolError::Math(KernelMathError::DivisionByZero))?;

        let diff = if bal_y >= y_prev {
            bal_y.saturating_sub(y_prev)
        } else {
            y_prev.saturating_sub(bal_y)
        };
        if diff <= one {
            return Ok(bal_y);
        }
    }

    Err(ProtocolError::CurveNoConvergence {
        iterations: MAX_NEWTON_ITERS,
    })
}

/// Quotes an exact-input Curve StableSwap-NG swap `coin[i] -> coin[j]`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_curve_ng_exchange(
    pool: &CurveNgPoolView<'_>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    quote_curve_with_flavor(
        pool,
        CurveStableFlavor::StableNg,
        A_PRECISION,
        None,
        coin_in_idx,
        coin_out_idx,
        amount_in,
    )
}

/// Quotes an exact-input Curve `StableSwap` exchange parameterized by [`CurveStableFlavor`]:
/// - [`CurveStableFlavor::V1Plain`]: static fee (ignores `offpeg_fee_multiplier`), custom `a_precision` (`1` or `100`)
/// - [`CurveStableFlavor::StableNg`]: dynamic `offpeg_fee_multiplier`, `a_precision = 100`
/// - [`CurveStableFlavor::MetaPool`]: scales the trailing base-pool LP token rate by `base_virtual_price` when supplied
/// - [`CurveStableFlavor::LendingUnderlying`]: uses on-chain accrual `stored_rates` + `a_precision`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::CurveNoConvergence`], or
/// [`ProtocolError::Math`].
pub fn quote_curve_with_flavor(
    pool: &CurveNgPoolView<'_>,
    flavor: CurveStableFlavor,
    a_precision: u64,
    base_virtual_price: Option<U256>,
    coin_in_idx: usize,
    coin_out_idx: usize,
    amount_in: U256,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    quote_curve_swap(
        pool,
        flavor,
        a_precision,
        base_virtual_price,
        (coin_in_idx, coin_out_idx),
        amount_in,
        Rounding::Up,
    )
}

const RECIP_TAG_ONE: u8 = 0;
const RECIP_TAG_U64: u8 = 1;
const RECIP_TAG_U128: u8 = 2;
const RECIP_TAG_LARGE: u8 = 3;
const RATE_OUT_TAG_ONE: u8 = 4;
const RATE_OUT_TAG_EXACT_U64: u8 = 5;

const RATE_IN_TAG_ONE: u8 = 0;
const RATE_IN_TAG_EXACT_U64: u8 = 1;
const RATE_IN_TAG_GENERAL: u8 = 2;

impl RecipDiv256 {
    #[inline]
    fn to_packed(self) -> (u8, [u64; 4]) {
        match self {
            Self::One => (RECIP_TAG_ONE, [0; 4]),
            Self::U64(r) => (RECIP_TAG_U64, [r.d_norm, r.v, u64::from(r.shift), 0]),
            Self::U128(r) => (RECIP_TAG_U128, [r.d1, r.d0, r.v, u64::from(r.shift)]),
            Self::Large(d) => (RECIP_TAG_LARGE, *d.as_limbs()),
        }
    }

    #[inline]
    fn from_packed(tag: u8, words: [u64; 4]) -> Self {
        match tag {
            RECIP_TAG_ONE => Self::One,
            RECIP_TAG_U64 => Self::U64(Recip64 {
                shift: u32::try_from(words[2]).unwrap_or(0),
                d_norm: words[0],
                v: words[1],
            }),
            RECIP_TAG_U128 => Self::U128(Recip128 {
                shift: u32::try_from(words[3]).unwrap_or(0),
                d1: words[0],
                d0: words[1],
                v: words[2],
            }),
            _ => Self::Large(U256::from_limbs(words)),
        }
    }
}

/// Compact inline storage for suffix `xp[k] * N` reciprocals: stores up to 6 entries
/// (`MAX_STACK_COINS - 2`, covering all 2..=8 coin Curve pools) inline with zero heap
/// allocations at 33 bytes/entry (vs 40 bytes for an aligned enum), spilling only for >8 coins.
#[derive(Debug)]
struct PackedRecipVec {
    inline_words: [[u64; 4]; MAX_STACK_COINS - 2],
    overflow: Option<Box<[RecipDiv256]>>,
    inline_tags: [u8; MAX_STACK_COINS - 2],
    inline_len: u8,
}

impl PackedRecipVec {
    #[inline]
    const fn new() -> Self {
        Self {
            inline_words: [[0u64; 4]; MAX_STACK_COINS - 2],
            overflow: None,
            inline_tags: [0u8; MAX_STACK_COINS - 2],
            inline_len: 0,
        }
    }

    fn from_vec(items: &[RecipDiv256]) -> Self {
        let mut out = Self::new();
        let inline_cap = MAX_STACK_COINS - 2;
        let inline_count = items.len().min(inline_cap);
        for (idx, &item) in items.iter().take(inline_count).enumerate() {
            let (tag, words) = item.to_packed();
            if let Some(slot) = out.inline_words.get_mut(idx) {
                *slot = words;
            }
            if let Some(tag_slot) = out.inline_tags.get_mut(idx) {
                *tag_slot = tag;
            }
        }
        out.inline_len = u8::try_from(inline_count).unwrap_or(0);
        if let Some(tail) = items.get(inline_cap..)
            && !tail.is_empty()
        {
            out.overflow = Some(Box::from(tail));
        }
        out
    }

    #[inline]
    fn fold_coeff_c(
        &self,
        mut coeff_c: U256,
        invariant_d: U256,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        let len = usize::from(self.inline_len);
        for (&tag, &words) in self
            .inline_tags
            .iter()
            .zip(self.inline_words.iter())
            .take(len)
        {
            let recip = RecipDiv256::from_packed(tag, words);
            coeff_c = recip.mul_div(coeff_c, invariant_d, rounding)?;
        }
        if let Some(extra) = self.overflow.as_deref() {
            for &recip in extra {
                coeff_c = recip.mul_div(coeff_c, invariant_d, rounding)?;
            }
        }
        Ok(coeff_c)
    }
}

#[inline]
fn pack_rate_in(rate_in: U256) -> (u8, [u64; 4]) {
    if let Some(factor) = exact_wad_multiple_u64(rate_in) {
        if factor == 1 {
            return (RATE_IN_TAG_ONE, [0; 4]);
        }
        if factor != 0 {
            return (RATE_IN_TAG_EXACT_U64, [factor, 0, 0, 0]);
        }
    }
    (RATE_IN_TAG_GENERAL, *rate_in.as_limbs())
}

#[inline]
fn apply_packed_rate_in(amount_in: U256, tag: u8, words: [u64; 4]) -> Result<U256, ProtocolError> {
    match tag {
        RATE_IN_TAG_ONE => Ok(amount_in),
        RATE_IN_TAG_EXACT_U64 => amount_in
            .checked_mul(U256::from(words[0]))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow)),
        _ => {
            RecipDiv256::U64(RECIP_WAD).mul_div(amount_in, U256::from_limbs(words), Rounding::Down)
        }
    }
}

#[inline]
fn pack_rate_out(rate_out: U256) -> (u8, [u64; 4]) {
    if let Some(factor) = exact_wad_multiple_u64(rate_out) {
        if factor == 1 {
            return (RATE_OUT_TAG_ONE, [0; 4]);
        }
        if factor != 0 {
            let r = Recip64::new(factor);
            return (
                RATE_OUT_TAG_EXACT_U64,
                [r.d_norm, r.v, u64::from(r.shift), 0],
            );
        }
    }
    RecipDiv256::new(rate_out).to_packed()
}

#[inline]
fn unscale_packed_rate_out(
    scaled: U256,
    tag: u8,
    words: [u64; 4],
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    match tag {
        RATE_OUT_TAG_ONE => Ok(scaled),
        RATE_OUT_TAG_EXACT_U64 => {
            let r = Recip64 {
                shift: u32::try_from(words[2]).unwrap_or(0),
                d_norm: words[0],
                v: words[1],
            };
            let (q, has_rem) = r.div_rem_u256(*scaled.as_limbs());
            let q_u = U256::from_limbs(q);
            match rounding {
                Rounding::Down => Ok(q_u),
                Rounding::Up => {
                    if has_rem {
                        q_u.checked_add(U256::ONE)
                            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
                    } else {
                        Ok(q_u)
                    }
                }
            }
        }
        _ => RecipDiv256::from_packed(tag, words).mul_div(scaled, WAD, rounding),
    }
}

/// Prepared immutable Curve `StableSwap` quote context caching normalized effective rates,
/// scaled balances `xp`, ramped amplification `A`, solved invariant `D`, and loop-invariant
/// `get_y` prefix/suffix terms for O(1) multi-point batch quoting with 0-wei drift.
#[derive(Debug)]
pub(crate) struct PreparedCurveSwap {
    bal_in: U256,
    bal_out: U256,
    xp_in: U256,
    xp_out: U256,
    invariant_d: U256,
    coeff_b_base: U256,
    coeff_c_prefix: U256,
    rate_in_words: [u64; 4],
    rate_out_words: [u64; 4],
    ann_n_words: [u64; 4],
    suffix_recips: PackedRecipVec,
    fee: u64,
    offpeg_fee_multiplier: u64,
    admin_fee: u64,
    a_precision: u64,
    coin_count: u16,
    flavor: CurveStableFlavor,
    rounding: Rounding,
    rate_in_tag: u8,
    rate_out_tag: u8,
    ann_n_tag: u8,
}

impl PreparedCurveSwap {
    /// Prepares a read-only Curve `StableSwap` context once against an immutable pool view.
    #[expect(
        clippy::too_many_lines,
        reason = "precomputes normalized rates, invariant D, and get_y reciprocals for batch quoting"
    )]
    pub(crate) fn prepare(
        pool: &CurveNgPoolView<'_>,
        flavor: CurveStableFlavor,
        a_precision: u64,
        base_virtual_price: Option<U256>,
        (coin_in_idx, coin_out_idx): (usize, usize),
        rounding: Rounding,
    ) -> Result<Self, ProtocolError> {
        if a_precision == 0 {
            return Err(ProtocolError::InvalidParameters(
                "Curve a_precision must be > 0",
            ));
        }
        if U256::from(pool.fee) >= FEE_DENOM || U256::from(pool.admin_fee) >= FEE_DENOM {
            return Err(ProtocolError::InvalidParameters(
                "Curve fee and admin_fee must be < FEE_DENOM",
            ));
        }
        let coin_count_usize = pool.balances.len();
        if coin_count_usize < 2
            || coin_count_usize != pool.stored_rates.len()
            || coin_in_idx == coin_out_idx
            || coin_in_idx >= coin_count_usize
            || coin_out_idx >= coin_count_usize
        {
            return Err(ProtocolError::InvalidParameters(
                "invalid Curve StableSwap-NG pool dimensions or coin indices",
            ));
        }

        let mut eff_rates: SmallVec<[U256; MAX_STACK_COINS]> =
            SmallVec::with_capacity(coin_count_usize);
        for (idx, &rate) in pool.stored_rates.iter().enumerate() {
            if rate.is_zero() {
                return Err(ProtocolError::InvalidParameters(
                    "Curve stored_rate must be non-zero",
                ));
            }
            let adjusted = if flavor == CurveStableFlavor::MetaPool
                && idx + 1 == coin_count_usize
                && let Some(vp) = base_virtual_price
                && !vp.is_zero()
            {
                RecipDiv256::U64(RECIP_WAD).mul_div(rate, vp, Rounding::Down)?
            } else {
                rate
            };
            if adjusted.is_zero() {
                return Err(ProtocolError::InvalidParameters(
                    "Curve effective rate must be non-zero",
                ));
            }
            eff_rates.push(adjusted);
        }

        let mut xp: SmallVec<[U256; MAX_STACK_COINS]> = SmallVec::with_capacity(coin_count_usize);
        for (&bal, &rate) in pool.balances.iter().zip(eff_rates.iter()) {
            xp.push(mul_rate_div_wad_fast(
                bal,
                rate,
                exact_wad_multiple_u64(rate),
            )?);
        }

        let rate_in = eff_rates
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing stored_rate i"))?;
        let rate_out = eff_rates
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing stored_rate j"))?;
        let bal_in = pool
            .balances
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance i"))?;
        let bal_out = pool
            .balances
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing balance j"))?;
        let xp_in = xp
            .get(coin_in_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing xp i"))?;
        let xp_out = xp
            .get(coin_out_idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("missing xp j"))?;

        let amp = ramped_a(
            pool.initial_a,
            pool.future_a,
            pool.initial_a_time,
            pool.future_a_time,
            pool.now_timestamp,
        );
        let invariant_d = compute_d_with_precision(&xp, amp, a_precision)?;
        if invariant_d.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve pool invariant D == 0",
            });
        }

        let coin_count_u16 = u16::try_from(coin_count_usize)
            .map_err(|_| ProtocolError::InvalidParameters("Curve pool coin count exceeds u16"))?;
        let coin_count = U256::from(coin_count_u16);
        let ann = amp
            .checked_mul(coin_count)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if ann.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Curve StableSwap-NG amp must be > 0",
            ));
        }
        let a_prec = U256::from(a_precision);
        let _ = invariant_d
            .checked_mul(a_prec)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let ann_n = ann
            .checked_mul(coin_count)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let (ann_n_tag, ann_n_words) = RecipDiv256::new(ann_n).to_packed();

        let mut coeff_c_prefix = invariant_d;
        let mut sum_other_excl_ij = U256::ZERO;
        let mut suffix_list: SmallVec<[RecipDiv256; MAX_STACK_COINS - 2]> = SmallVec::new();
        for (idx, &bal) in xp.iter().enumerate() {
            if idx == coin_out_idx || idx == coin_in_idx {
                continue;
            }
            if bal.is_zero() {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "zero coin balance in Curve compute_y",
                });
            }
            sum_other_excl_ij = sum_other_excl_ij
                .checked_add(bal)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let denom = bal
                .checked_mul(coin_count)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            if idx < coin_in_idx {
                coeff_c_prefix = mul_div_u256_fast(coeff_c_prefix, invariant_d, denom, rounding)?;
            } else {
                suffix_list.push(RecipDiv256::new(denom));
            }
        }
        let coeff_b_base = sum_other_excl_ij
            .checked_add(mul_div_u256_fast(invariant_d, a_prec, ann, Rounding::Down)?)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let (rate_in_tag, rate_in_words) = pack_rate_in(rate_in);
        let (rate_out_tag, rate_out_words) = pack_rate_out(rate_out);

        Ok(Self {
            bal_in,
            bal_out,
            xp_in,
            xp_out,
            invariant_d,
            coeff_b_base,
            coeff_c_prefix,
            rate_in_words,
            rate_out_words,
            ann_n_words,
            suffix_recips: PackedRecipVec::from_vec(&suffix_list),
            fee: pool.fee,
            offpeg_fee_multiplier: pool.offpeg_fee_multiplier,
            admin_fee: pool.admin_fee,
            a_precision,
            coin_count: coin_count_u16,
            flavor,
            rounding,
            rate_in_tag,
            rate_out_tag,
            ann_n_tag,
        })
    }

    #[inline]
    fn effective_fee(&self, x_new: U256, y: U256, post_y: U256) -> Result<U256, ProtocolError> {
        match self.flavor {
            CurveStableFlavor::V1Plain => Ok(U256::from(self.fee)),
            CurveStableFlavor::StableNg
            | CurveStableFlavor::MetaPool
            | CurveStableFlavor::LendingUnderlying => {
                let mid_in = self
                    .xp_in
                    .checked_add(x_new)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> 1;
                let mid_out = self
                    .xp_out
                    .checked_add(post_y)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
                    >> 1;
                match self.rounding {
                    Rounding::Up => {
                        dynamic_fee(mid_in, mid_out, self.fee, self.offpeg_fee_multiplier)
                    }
                    Rounding::Down => curve_native_dynamic_fee(
                        mid_in,
                        curve_add(self.xp_out, y)? >> 1,
                        self.fee,
                        self.offpeg_fee_multiplier,
                    ),
                }
            }
        }
    }

    /// Evaluates an exact Curve `StableSwap` quote reusing cached `xp`, `amp`, invariant `D`,
    /// and precomputed loop-invariant `get_y` terms.
    pub(crate) fn quote(&self, amount_in: U256) -> Result<CurveNgSwapQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let in_scaled = apply_packed_rate_in(amount_in, self.rate_in_tag, self.rate_in_words)?;
        let x_new = self
            .xp_in
            .checked_add(in_scaled)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if x_new.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "zero coin balance in Curve compute_y",
            });
        }

        let x_new_n = x_new
            .checked_mul(U256::from(self.coin_count))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let mut coeff_c = mul_div_u256_fast(
            self.coeff_c_prefix,
            self.invariant_d,
            x_new_n,
            self.rounding,
        )?;
        coeff_c = self
            .suffix_recips
            .fold_coeff_c(coeff_c, self.invariant_d, self.rounding)?;
        let d_a_prec = self
            .invariant_d
            .checked_mul(U256::from(self.a_precision))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        coeff_c = RecipDiv256::from_packed(self.ann_n_tag, self.ann_n_words).mul_div(
            coeff_c,
            d_a_prec,
            self.rounding,
        )?;
        let coeff_b = self
            .coeff_b_base
            .checked_add(x_new)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let y = solve_curve_y_quadratic(self.invariant_d, coeff_b, coeff_c)?;
        let post_y = curve_add(y, U256::ONE)?;
        let out_scaled = self.xp_out.saturating_sub(post_y);
        let eff_fee = self.effective_fee(x_new, y, post_y)?;

        let fee_recip = RecipDiv256::U64(RECIP_FEE_DENOM);
        let fee_out_scaled = fee_recip.mul_div(out_scaled, eff_fee, self.rounding)?;
        let net_out_scaled = out_scaled.saturating_sub(fee_out_scaled);

        let amount_out = unscale_packed_rate_out(
            net_out_scaled,
            self.rate_out_tag,
            self.rate_out_words,
            Rounding::Down,
        )?;
        let fee_paid = unscale_packed_rate_out(
            fee_out_scaled,
            self.rate_out_tag,
            self.rate_out_words,
            self.rounding,
        )?;
        let admin_fee_paid =
            fee_recip.mul_div(fee_paid, U256::from(self.admin_fee), Rounding::Down)?;

        let total_out_from_pool = amount_out
            .checked_add(admin_fee_paid)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        if total_out_from_pool >= self.bal_out {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve swap cannot drain coin reserve",
            });
        }

        let new_balance_in = self
            .bal_in
            .checked_add(amount_in)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let new_balance_out = self
            .bal_out
            .checked_sub(total_out_from_pool)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

        Ok(CurveNgSwapQuote {
            amount_in,
            amount_out,
            fee_paid,
            admin_fee_paid,
            new_balance_in,
            new_balance_out,
        })
    }
}

#[inline]
fn div_u256_small(val: U256, d: u64) -> U256 {
    let [l0, l1, l2, l3] = *val.as_limbs();
    if (l2 | l3) == 0 {
        let v = join_u128(l0, l1);
        let q = match d {
            2 => v >> 1,
            3 => v / 3,
            4 => v >> 2,
            6 => (v >> 1) / 3,
            8 => v >> 3,
            _ => {
                let (ql, _) = Recip64::new(d).div_rem_u256([l0, l1, 0, 0]);
                join_u128(ql[0], ql[1])
            }
        };
        return U256::from(q);
    }
    let (ql, _) = Recip64::new(d).div_rem_u256([l0, l1, l2, l3]);
    U256::from_limbs(ql)
}

#[expect(
    clippy::too_many_lines,
    reason = "single-shot Curve StableSwap swap avoids 584-byte PreparedCurveSwap packing/unpacking overhead"
)]
fn quote_curve_swap(
    pool: &CurveNgPoolView<'_>,
    flavor: CurveStableFlavor,
    a_precision: u64,
    base_virtual_price: Option<U256>,
    (coin_in_idx, coin_out_idx): (usize, usize),
    amount_in: U256,
    rounding: Rounding,
) -> Result<CurveNgSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if a_precision == 0 {
        return Err(ProtocolError::InvalidParameters(
            "Curve a_precision must be > 0",
        ));
    }
    if U256::from(pool.fee) >= FEE_DENOM || U256::from(pool.admin_fee) >= FEE_DENOM {
        return Err(ProtocolError::InvalidParameters(
            "Curve fee and admin_fee must be < FEE_DENOM",
        ));
    }
    let coin_count_usize = pool.balances.len();
    if coin_count_usize < 2
        || coin_count_usize != pool.stored_rates.len()
        || coin_in_idx == coin_out_idx
        || coin_in_idx >= coin_count_usize
        || coin_out_idx >= coin_count_usize
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve StableSwap-NG pool dimensions or coin indices",
        ));
    }

    let mut xp_stack = [U256::ZERO; MAX_STACK_COINS];
    let mut xp_heap: Vec<U256> = if coin_count_usize > MAX_STACK_COINS {
        Vec::with_capacity(coin_count_usize)
    } else {
        Vec::new()
    };
    let mut rate_in = U256::ZERO;
    let mut rate_in_mult: Option<u64> = None;
    let mut rate_out = U256::ZERO;
    let mut rate_out_mult: Option<u64> = None;
    for (idx, (&bal, &rate)) in pool
        .balances
        .iter()
        .zip(pool.stored_rates.iter())
        .enumerate()
    {
        if rate.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Curve stored_rate must be non-zero",
            ));
        }
        let adjusted = if flavor == CurveStableFlavor::MetaPool
            && idx + 1 == coin_count_usize
            && let Some(vp) = base_virtual_price
            && !vp.is_zero()
        {
            RecipDiv256::U64(RECIP_WAD).mul_div(rate, vp, Rounding::Down)?
        } else {
            rate
        };
        if adjusted.is_zero() {
            return Err(ProtocolError::InvalidParameters(
                "Curve effective rate must be non-zero",
            ));
        }
        let mult = exact_wad_multiple_u64(adjusted);
        if idx == coin_in_idx {
            rate_in = adjusted;
            rate_in_mult = mult;
        } else if idx == coin_out_idx {
            rate_out = adjusted;
            rate_out_mult = mult;
        }
        let scaled = mul_rate_div_wad_fast(bal, adjusted, mult)?;
        if coin_count_usize <= MAX_STACK_COINS {
            if let Some(slot) = xp_stack.get_mut(idx) {
                *slot = scaled;
            }
        } else {
            xp_heap.push(scaled);
        }
    }
    let xp: &[U256] = if coin_count_usize <= MAX_STACK_COINS {
        xp_stack
            .get(..coin_count_usize)
            .ok_or(ProtocolError::InvalidParameters("missing xp slice"))?
    } else {
        &xp_heap
    };

    let bal_in = pool
        .balances
        .get(coin_in_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing balance i"))?;
    let bal_out = pool
        .balances
        .get(coin_out_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing balance j"))?;
    let xp_in = xp
        .get(coin_in_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing xp i"))?;
    let xp_out = xp
        .get(coin_out_idx)
        .copied()
        .ok_or(ProtocolError::InvalidParameters("missing xp j"))?;

    let amp = ramped_a(
        pool.initial_a,
        pool.future_a,
        pool.initial_a_time,
        pool.future_a_time,
        pool.now_timestamp,
    );
    let invariant_d = compute_d_with_precision(xp, amp, a_precision)?;
    if invariant_d.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Curve pool invariant D == 0",
        });
    }

    let in_scaled = mul_rate_div_wad_fast(amount_in, rate_in, rate_in_mult)?;
    let x_new = curve_add(xp_in, in_scaled)?;
    if x_new.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "zero coin balance in Curve compute_y",
        });
    }

    let y = solve_curve_y(
        Some((coin_in_idx, x_new)),
        coin_out_idx,
        xp,
        amp,
        invariant_d,
        a_precision,
        rounding,
    )?;
    let post_y = curve_add(y, U256::ONE)?;
    let out_scaled = xp_out.saturating_sub(post_y);
    let eff_fee = match flavor {
        CurveStableFlavor::V1Plain => U256::from(pool.fee),
        CurveStableFlavor::StableNg
        | CurveStableFlavor::MetaPool
        | CurveStableFlavor::LendingUnderlying => {
            let mid_in = curve_add(xp_in, x_new)? >> 1;
            match rounding {
                Rounding::Up => dynamic_fee(
                    mid_in,
                    curve_add(xp_out, post_y)? >> 1,
                    pool.fee,
                    pool.offpeg_fee_multiplier,
                )?,
                Rounding::Down => curve_native_dynamic_fee(
                    mid_in,
                    curve_add(xp_out, y)? >> 1,
                    pool.fee,
                    pool.offpeg_fee_multiplier,
                )?,
            }
        }
    };

    let fee_out_scaled = if let Ok(eff_fee_u64) = u64::try_from(eff_fee) {
        mul_div_fee_denom_fast(out_scaled, eff_fee_u64, rounding)?
    } else {
        RecipDiv256::U64(RECIP_FEE_DENOM).mul_div(out_scaled, eff_fee, rounding)?
    };
    let net_out_scaled = out_scaled.saturating_sub(fee_out_scaled);

    let (amount_out, fee_paid) = match rate_out_mult {
        Some(1) => (net_out_scaled, fee_out_scaled),
        Some(factor) if factor != 0 => {
            let r = Recip64::new(factor);
            let (q_out, _) = r.div_rem_u256(*net_out_scaled.as_limbs());
            let (q_fee, has_rem) = r.div_rem_u256(*fee_out_scaled.as_limbs());
            let q_fee_u = U256::from_limbs(q_fee);
            let fee_paid = match rounding {
                Rounding::Down => q_fee_u,
                Rounding::Up => {
                    if has_rem {
                        curve_add(q_fee_u, U256::ONE)?
                    } else {
                        q_fee_u
                    }
                }
            };
            (U256::from_limbs(q_out), fee_paid)
        }
        _ => {
            let rate_out_recip = RecipDiv256::new(rate_out);
            (
                rate_out_recip.mul_div(net_out_scaled, WAD, Rounding::Down)?,
                rate_out_recip.mul_div(fee_out_scaled, WAD, rounding)?,
            )
        }
    };
    let admin_fee_paid = mul_div_fee_denom_fast(fee_paid, pool.admin_fee, Rounding::Down)?;

    let total_out_from_pool = curve_add(amount_out, admin_fee_paid)?;
    if total_out_from_pool >= bal_out {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Curve swap cannot drain coin reserve",
        });
    }

    Ok(CurveNgSwapQuote {
        amount_in,
        amount_out,
        fee_paid,
        admin_fee_paid,
        new_balance_in: curve_add(bal_in, amount_in)?,
        new_balance_out: curve_sub(bal_out, total_out_from_pool)?,
    })
}

/// Pinned state needed to mint or redeem the LP token of a Curve base pool.
#[derive(Clone, Copy, Debug)]
pub struct CurveBasePoolView<'a> {
    /// The base pool in its native coin order.
    pub pool: CurveNgPoolView<'a>,
    /// Native base pool flavor.
    pub flavor: CurveStableFlavor,
    /// Amplification precision for the base pool.
    pub a_precision: u64,
    /// ERC-20 LP supply at the snapshot block.
    pub lp_total_supply: U256,
}

/// Result and reserve changes of a metapool underlying swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurveMetaUnderlyingQuote {
    /// Amount of the final underlying coin received.
    pub amount_out: U256,
    /// Fee charged by the metapool, in that leg's output token.
    pub meta_fee_paid: U256,
    /// Fee charged by the base withdrawal or base-only swap, in the final output token.
    pub base_fee_paid: U256,
    /// Updated native balances in the metapool.
    pub meta_balances: [U256; 2],
    /// Updated native balances of the base pool.
    pub base_balances: SmallVec<[U256; MAX_STACK_COINS]>,
    /// Updated base LP supply after a deposit or withdrawal.
    pub base_lp_total_supply: U256,
}

/// Quotes `exchange_underlying` for a two-coin Curve metapool.
///
/// Underlying index 0 is the metacoin. Indices starting at 1 are the pinned base pool's
/// coins. The virtual price is applied to the LP slot, with the base pool LP supply used to
/// price its single-sided deposit or withdrawal. The metapool's LP rate must exclude the
/// virtual price supplied separately here.
///
/// # Errors
///
/// Returns an error for missing or invalid pool parameters, invalid indices, or insufficient
/// liquidity in either pool.
pub fn quote_curve_metapool_underlying(
    meta: &CurveNgPoolView<'_>,
    meta_a_precision: u64,
    base_virtual_price: U256,
    base: CurveBasePoolView<'_>,
    i: usize,
    j: usize,
    amount_in: U256,
) -> Result<CurveMetaUnderlyingQuote, ProtocolError> {
    let [meta_coin, lp] = meta.balances else {
        return Err(ProtocolError::InvalidParameters(
            "Curve metapool must have two balances",
        ));
    };
    let n = base.pool.balances.len();
    if i == j
        || i > n
        || j > n
        || !(2..=MAX_STACK_COINS).contains(&n)
        || n != base.pool.stored_rates.len()
        || base_virtual_price.is_zero()
        || base.flavor == CurveStableFlavor::MetaPool
    {
        return Err(ProtocolError::InvalidParameters(
            "invalid Curve metapool indices or base state",
        ));
    }
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    let mut result = CurveMetaUnderlyingQuote {
        amount_out: U256::ZERO,
        meta_fee_paid: U256::ZERO,
        base_fee_paid: U256::ZERO,
        meta_balances: [*meta_coin, *lp],
        base_balances: SmallVec::from_slice(base.pool.balances),
        base_lp_total_supply: base.lp_total_supply,
    };
    if let (Some(i), Some(j)) = (i.checked_sub(1), j.checked_sub(1)) {
        let quote = quote_curve_swap(
            &base.pool,
            base.flavor,
            base.a_precision,
            None,
            (i, j),
            amount_in,
            Rounding::Down,
        )?;
        *curve_coin_mut(&mut result.base_balances, i)? = quote.new_balance_in;
        *curve_coin_mut(&mut result.base_balances, j)? = quote.new_balance_out;
        result.base_fee_paid = quote.fee_paid;
        result.amount_out = quote.amount_out;
        return Ok(result);
    }

    let rounded_base = CurveBaseLpMath::new(base)?;
    if let Some(base_i) = i.checked_sub(1) {
        let minted = rounded_base.deposit_one(&mut result.base_balances, base_i, amount_in)?;
        let quote = quote_curve_swap(
            meta,
            CurveStableFlavor::MetaPool,
            meta_a_precision,
            Some(base_virtual_price),
            (1, 0),
            minted,
            Rounding::Down,
        )?;
        result.meta_balances = [quote.new_balance_out, quote.new_balance_in];
        result.meta_fee_paid = quote.fee_paid;
        result.amount_out = quote.amount_out;
        result.base_lp_total_supply = curve_add(base.lp_total_supply, minted)?;
    } else if let Some(base_j) = j.checked_sub(1) {
        let quote = quote_curve_swap(
            meta,
            CurveStableFlavor::MetaPool,
            meta_a_precision,
            Some(base_virtual_price),
            (0, 1),
            amount_in,
            Rounding::Down,
        )?;
        let (received, withdrawal_fee) =
            rounded_base.withdraw_one(&mut result.base_balances, base_j, quote.amount_out)?;
        result.meta_balances = [quote.new_balance_in, quote.new_balance_out];
        result.meta_fee_paid = quote.fee_paid;
        result.base_fee_paid = withdrawal_fee;
        result.amount_out = received;
        result.base_lp_total_supply = curve_sub(base.lp_total_supply, quote.amount_out)?;
    }
    Ok(result)
}

const INVALID_COIN: ProtocolError =
    ProtocolError::InvalidParameters("Curve coin index out of bounds");

fn curve_coin(coins: &[U256], i: usize) -> Result<U256, ProtocolError> {
    coins.get(i).copied().ok_or(INVALID_COIN)
}

fn curve_coin_mut(coins: &mut [U256], i: usize) -> Result<&mut U256, ProtocolError> {
    coins.get_mut(i).ok_or(INVALID_COIN)
}

fn curve_add(a: U256, b: U256) -> Result<U256, ProtocolError> {
    a.checked_add(b)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))
}

fn curve_sub(a: U256, b: U256) -> Result<U256, ProtocolError> {
    a.checked_sub(b)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))
}

struct CurveBaseLpMath<'a> {
    base: CurveBasePoolView<'a>,
    xp: SmallVec<[U256; MAX_STACK_COINS]>,
    rate_mults: SmallVec<[Option<u64>; MAX_STACK_COINS]>,
    amp: U256,
    d0: U256,
    d0_recip: RecipDiv256,
    n_u64: u64,
    fee: u64,
}

impl<'a> CurveBaseLpMath<'a> {
    fn new(base: CurveBasePoolView<'a>) -> Result<Self, ProtocolError> {
        let pool = base.pool;
        let n_coins = u64::try_from(pool.balances.len())
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        let mut rate_mults: SmallVec<[Option<u64>; MAX_STACK_COINS]> =
            SmallVec::with_capacity(pool.stored_rates.len());
        let mut xp: SmallVec<[U256; MAX_STACK_COINS]> =
            SmallVec::with_capacity(pool.balances.len());
        for (&r, &b) in pool.stored_rates.iter().zip(pool.balances) {
            let mult = exact_wad_multiple_u64(r);
            rate_mults.push(mult);
            xp.push(mul_rate_div_wad_fast(b, r, mult)?);
        }
        let amp = ramped_a(
            pool.initial_a,
            pool.future_a,
            pool.initial_a_time,
            pool.future_a_time,
            pool.now_timestamp,
        );
        let d0 = compute_d_with_precision(&xp, amp, base.a_precision)?;
        if d0.is_zero() || base.lp_total_supply.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve base invariant or LP supply is zero",
            });
        }
        let fee = pool
            .fee
            .checked_mul(n_coins)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
            / (4 * (n_coins - 1));
        Ok(Self {
            base,
            xp,
            rate_mults,
            amp,
            d0,
            d0_recip: RecipDiv256::new(d0),
            n_u64: n_coins,
            fee,
        })
    }

    fn fee_rate(&self, xs: U256, ys: U256) -> Result<U256, ProtocolError> {
        if self.base.flavor == CurveStableFlavor::V1Plain {
            return Ok(U256::from(self.fee));
        }
        curve_native_dynamic_fee(xs, ys, self.fee, self.base.pool.offpeg_fee_multiplier)
    }

    fn deposit_one(
        &self,
        balances: &mut [U256],
        i: usize,
        amount: U256,
    ) -> Result<U256, ProtocolError> {
        let slot = curve_coin_mut(balances, i)?;
        *slot = curve_add(*slot, amount)?;
        let updated_raw_i = *slot;
        let rates = self.base.pool.stored_rates;
        let n_coins = balances.len();
        let mut next_xp_arr = [U256::ZERO; MAX_STACK_COINS];
        for (dst, &src) in next_xp_arr.iter_mut().zip(self.xp.iter()) {
            *dst = src;
        }
        let rate_i = curve_coin(rates, i)?;
        let mult_i = self.rate_mults.get(i).copied().flatten();
        if let Some(xp_slot) = next_xp_arr.get_mut(i) {
            *xp_slot = mul_rate_div_wad_fast(updated_raw_i, rate_i, mult_i)?;
        }
        let next_xp = next_xp_arr
            .get(..n_coins)
            .ok_or(ProtocolError::InvalidParameters(
                "Curve base coin count > 8",
            ))?;
        let d1 = compute_d_with_precision(next_xp, self.amp, self.base.a_precision)?;
        let ys = div_u256_small(curve_add(self.d0, d1)?, self.n_u64);
        let fee_recip = RecipDiv256::U64(RECIP_FEE_DENOM);
        let mut after_fees_arr = [U256::ZERO; MAX_STACK_COINS];
        for (idx, ((raw, &old), &rate)) in balances
            .iter_mut()
            .zip(self.base.pool.balances)
            .zip(rates)
            .enumerate()
        {
            let mult = self.rate_mults.get(idx).copied().flatten();
            let ideal = self.d0_recip.mul_div(d1, old, Rounding::Down)?;
            let xs = mul_rate_div_wad_fast(curve_add(old, *raw)?, rate, mult)?;
            let fr = self.fee_rate(xs, ys)?;
            let diff = ideal.abs_diff(*raw);
            let fee = if let Ok(fr_u64) = u64::try_from(fr) {
                mul_div_fee_denom_fast(diff, fr_u64, Rounding::Down)?
            } else {
                fee_recip.mul_div(fr, diff, Rounding::Down)?
            };
            if let Some(slot) = after_fees_arr.get_mut(idx) {
                *slot = mul_rate_div_wad_fast(curve_sub(*raw, fee)?, rate, mult)?;
            }
            let admin = mul_div_fee_denom_fast(fee, self.base.pool.admin_fee, Rounding::Down)?;
            *raw = curve_sub(*raw, admin)?;
        }
        let after_fees = after_fees_arr
            .get(..n_coins)
            .ok_or(ProtocolError::InvalidParameters(
                "Curve base coin count > 8",
            ))?;
        let d2 = compute_d_with_precision(after_fees, self.amp, self.base.a_precision)?;
        self.d0_recip.mul_div(
            self.base.lp_total_supply,
            curve_sub(d2, self.d0)?,
            Rounding::Down,
        )
    }

    fn withdraw_one(
        &self,
        balances: &mut [U256],
        i: usize,
        burn: U256,
    ) -> Result<(U256, U256), ProtocolError> {
        if burn.is_zero() || burn >= self.base.lp_total_supply {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Curve base withdrawal requires a partial LP burn",
            });
        }
        let d1 = curve_sub(
            self.d0,
            mul_div_u256_fast(burn, self.d0, self.base.lp_total_supply, Rounding::Down)?,
        )?;
        let solve = |xp: &[U256]| {
            solve_curve_y(
                None,
                i,
                xp,
                self.amp,
                d1,
                self.base.a_precision,
                Rounding::Down,
            )
        };
        let new_y = solve(&self.xp)?;
        let ys = div_u256_small(curve_add(self.d0, d1)?, self.n_u64.saturating_mul(2));
        let fee_recip = RecipDiv256::U64(RECIP_FEE_DENOM);
        let n_coins = self.xp.len();
        let mut reduced_arr = [U256::ZERO; MAX_STACK_COINS];
        for (j, &xp) in self.xp.iter().enumerate() {
            let ideal = self.d0_recip.mul_div(xp, d1, Rounding::Down)?;
            let (expected, xavg) = if i == j {
                (curve_sub(ideal, new_y)?, curve_add(xp, new_y)? >> 1)
            } else {
                (curve_sub(xp, ideal)?, xp)
            };
            let fr = self.fee_rate(xavg, ys)?;
            let fee = if let Ok(fr_u64) = u64::try_from(fr) {
                mul_div_fee_denom_fast(expected, fr_u64, Rounding::Down)?
            } else {
                fee_recip.mul_div(fr, expected, Rounding::Down)?
            };
            if let Some(slot) = reduced_arr.get_mut(j) {
                *slot = curve_sub(xp, fee)?;
            }
        }
        let reduced = reduced_arr
            .get(..n_coins)
            .ok_or(ProtocolError::InvalidParameters(
                "Curve base coin count > 8",
            ))?;
        let dy = curve_sub(
            curve_sub(curve_coin(reduced, i)?, solve(reduced)?)?,
            U256::ONE,
        )?;
        let rate = curve_coin(self.base.pool.stored_rates, i)?;
        let (rate_tag, rate_words) = pack_rate_out(rate);
        let out = unscale_packed_rate_out(dy, rate_tag, rate_words, Rounding::Down)?;
        let gross = unscale_packed_rate_out(
            curve_sub(curve_coin(&self.xp, i)?, new_y)?,
            rate_tag,
            rate_words,
            Rounding::Down,
        )?;
        let fee = curve_sub(gross, out)?;
        let admin = mul_div_fee_denom_fast(fee, self.base.pool.admin_fee, Rounding::Down)?;
        let slot = curve_coin_mut(balances, i)?;
        *slot = curve_sub(*slot, curve_add(out, admin)?)?;
        Ok((out, fee))
    }
}

/// Exact single-limb (`u64`) quotient `floor(num / denom)` when `denom` is 3 limbs (`d2 != 0`)
/// and `num < denom * 2^64` (mathematically guaranteed for `boost <= mult - FEE_DENOM < 2^64`).
#[inline]
fn div_u256_by_u192_to_u64(num: [u64; 4], denom: [u64; 3]) -> u64 {
    let shift = denom[2].leading_zeros();
    let [dn0, dn1, dn2, _, _] = shl_limbs_4([denom[0], denom[1], denom[2], 0], shift);
    let [u0, u1, u2, u3, u4] = shl_limbs_4(num, shift);
    let mut q = if u3 > dn2 || (u3 == dn2 && u2 >= dn1) {
        u64::MAX
    } else {
        udiv_3by2_norm(u3, u2, u1, dn2, dn1, reciprocal_2by1(dn2)).0
    };
    if q == 0 {
        return 0;
    }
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
    let (_, b0) = u0.overflowing_sub(p0);
    let (t1, b1a) = u1.overflowing_sub(p1);
    let (_, b1b) = t1.overflowing_sub(u64::from(b0));
    let (t2, b2a) = u2.overflowing_sub(p2);
    let (_, b2b) = t2.overflowing_sub(u64::from(b1a || b1b));
    let (t3, b3a) = u3.overflowing_sub(p3);
    let (_, b3b) = t3.overflowing_sub(u64::from(b2a || b2b));
    if u4 == 0 && (b3a || b3b) {
        q = q.wrapping_sub(1);
    }
    q
}

fn curve_native_dynamic_fee(
    xs: U256,
    ys: U256,
    fee: u64,
    multiplier: u64,
) -> Result<U256, ProtocolError> {
    if multiplier <= FEE_DENOM_U64 {
        return Ok(U256::from(fee));
    }
    let sum = curve_add(xs, ys)?;
    let [x0, x1, x2, x3] = *xs.as_limbs();
    let [y0, y1, y2, y3] = *ys.as_limbs();
    let [s0, s1, s2, s3] = *sum.as_limbs();
    if (x2 | x3 | y2 | y3 | s2 | s3) == 0 {
        let sum128 = join_u128(s0, s1);
        if sum128 == 0 {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        let denom_limbs = mul_u128_wide(sum128, sum128);
        let prod_limbs = mul_u128_wide(join_u128(x0, x1), join_u128(y0, y1));
        let mult_delta = u128::from(multiplier.saturating_sub(FEE_DENOM_U64));
        if let Some(m4) = mult_delta.checked_mul(4)
            && let Ok(m4_u64) = u64::try_from(m4)
            && denom_limbs[3] == 0
            && denom_limbs[2] != 0
            && prod_limbs[3] == 0
        {
            let m4_128 = u128::from(m4_u64);
            let (n0, c0) = split_u128(u128::from(prod_limbs[0]).wrapping_mul(m4_128));
            let (n1, c1) = split_u128(
                u128::from(prod_limbs[1])
                    .wrapping_mul(m4_128)
                    .wrapping_add(u128::from(c0)),
            );
            let (n2, n3) = split_u128(
                u128::from(prod_limbs[2])
                    .wrapping_mul(m4_128)
                    .wrapping_add(u128::from(c1)),
            );
            let boost = div_u256_by_u192_to_u64(
                [n0, n1, n2, n3],
                [denom_limbs[0], denom_limbs[1], denom_limbs[2]],
            );
            let final_denom = u128::from(FEE_DENOM_U64).wrapping_add(u128::from(boost));
            let num = u128::from(multiplier).wrapping_mul(u128::from(fee));
            if let Ok(fd_u64) = u64::try_from(final_denom) {
                return Ok(U256::from(Recip64::new(fd_u64).div_rem_u128(num).0));
            }
            return Ok(U256::from(num.checked_div(final_denom).unwrap_or(0)));
        }
    }
    let denom = sum
        .checked_mul(sum)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let product = xs
        .checked_mul(ys)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let mult_minus_one_4 = U256::from(multiplier.saturating_sub(FEE_DENOM_U64))
        .checked_mul(U256::from(4u8))
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let boost = if let Some(num) = product.checked_mul(mult_minus_one_4) {
        if denom.is_zero() {
            return Err(ProtocolError::Math(KernelMathError::DivisionByZero));
        }
        num.checked_div(denom).unwrap_or(U256::ZERO)
    } else {
        mul_div_down(mult_minus_one_4, product, denom)?
    };
    let final_denom = curve_add(FEE_DENOM, boost)?;
    let dl = final_denom.as_limbs();
    if (dl[2] | dl[3]) == 0 {
        let num = u128::from(multiplier).wrapping_mul(u128::from(fee));
        return Ok(U256::from(
            num.checked_div(join_u128(dl[0], dl[1])).unwrap_or(0),
        ));
    }
    mul_div_down(U256::from(multiplier), U256::from(fee), final_denom)
}

#[cfg(test)]
mod metapool_tests {
    use super::*;

    #[test]
    fn underlying_swap_composes_lp_mint_and_burn_against_the_pinned_base_pool() {
        let base_balances = [U256::from(1_000_000u64) * WAD; 3];
        let base_rates = [WAD; 3];
        let meta_balances = [U256::from(1_000_000u64) * WAD; 2];
        let meta_rates = [WAD; 2];
        let meta = CurveNgPoolView {
            balances: &meta_balances,
            stored_rates: &meta_rates,
            initial_a: 10_000,
            future_a: 10_000,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 0,
            admin_fee: 5_000_000_000,
            now_timestamp: 1,
        };
        let base = CurveBasePoolView {
            pool: CurveNgPoolView {
                balances: &base_balances,
                stored_rates: &base_rates,
                ..meta
            },
            flavor: CurveStableFlavor::V1Plain,
            a_precision: 100,
            lp_total_supply: U256::from(3_000_000u64) * WAD,
        };
        let dx = U256::from(1_000u16) * WAD;
        let mint = quote_curve_metapool_underlying(&meta, 100, WAD, base, 2, 0, dx).unwrap();
        let burn = quote_curve_metapool_underlying(&meta, 100, WAD, base, 0, 2, dx).unwrap();
        let base_only = quote_curve_metapool_underlying(&meta, 100, WAD, base, 2, 3, dx).unwrap();
        for q in [&mint, &burn, &base_only] {
            assert!(q.amount_out > U256::from(999u16) * WAD);
            assert!(q.amount_out < dx);
        }
        assert!(mint.base_lp_total_supply > base.lp_total_supply);
        assert!(mint.meta_balances[1] > meta_balances[1]);
        assert!(burn.base_lp_total_supply < base.lp_total_supply);
        assert!(burn.base_balances.get(1).unwrap() < &base_balances[1]);
        assert_eq!(base_only.base_lp_total_supply, base.lp_total_supply);
        assert_eq!(base_only.meta_balances, meta_balances);
        assert!(quote_curve_metapool_underlying(&meta, 100, WAD, base, 0, 4, dx).is_err());
    }

    #[test]
    fn compute_d_with_precision_hoisted_matches_unhoisted_for_all_precisions() {
        let xp = [
            U256::from(1_200_000u64) * WAD,
            U256::from(950_000u64) * WAD,
            U256::from(1_050_000u64) * WAD,
        ];
        for (amp, prec) in [(200u64, 1u64), (20_000, 100), (200_000, 1_000)] {
            let fast = compute_d_with_precision(&xp, U256::from(amp), prec).unwrap();
            let n = U256::from(3u64);
            let ann = U256::from(amp) * n;
            let a_prec = U256::from(prec);
            let sum = xp.iter().copied().fold(U256::ZERO, |acc, x| acc + x);
            let mut d = sum;
            for _ in 0..MAX_NEWTON_ITERS {
                let mut d_p = d;
                for &x in &xp {
                    d_p = mul_div_down(d_p, d, x * n).unwrap();
                }
                let d_prev = d;
                let num = mul_div_down(ann, sum, a_prec).unwrap() + d_p * n;
                let den = mul_div_down(ann - a_prec, d, a_prec).unwrap() + (n + U256::ONE) * d_p;
                d = mul_div_down(num, d, den).unwrap();
                if d.abs_diff(d_prev) <= U256::ONE {
                    break;
                }
            }
            assert_eq!(fast, d, "compute_d mismatch for amp={amp} prec={prec}");
        }
    }

    fn ref_vyper_newton_y(invariant_d: U256, coeff_b: U256, coeff_c: U256) -> Option<U256> {
        let one = U256::from(1u64);
        let two = U256::from(2u64);
        let mut y = invariant_d;
        for _ in 0..MAX_NEWTON_ITERS {
            let y_prev = y;
            let num = y.checked_mul(y)?.checked_add(coeff_c)?;
            let den = two
                .checked_mul(y)?
                .checked_add(coeff_b)?
                .checked_sub(invariant_d)?;
            y = num.checked_div(den)?;
            if y.abs_diff(y_prev) <= one {
                return Some(y);
            }
        }
        None
    }

    #[test]
    fn prepared_curve_swap_fits_within_baseline_budget_and_matches_single_shot() {
        assert!(
            size_of::<PreparedCurveSwap>() <= 584,
            "PreparedCurveSwap grew to {} bytes (> 584 baseline)",
            size_of::<PreparedCurveSwap>()
        );

        let balances_8 = [
            U256::from(50_000_000u64) * U256::from(1_000_000u64),
            U256::from(500_000u64) * U256::from(1_000_000u64),
            U256::from(12_000_000u64) * WAD,
            U256::from(25_000_000u64) * WAD,
            U256::from(800_000u64) * U256::from(100_000_000u64),
            U256::from(40_000_000u64) * WAD,
            U256::from(1_500_000u64) * WAD,
            U256::from(30_000_000u64) * WAD,
        ];
        // Mix exact WAD multiples (10^12*WAD, 10^10*WAD, WAD) and non-WAD accrual rates (1.073e18).
        let rates_8 = [
            U256::from(1_000_000_000_000u64) * WAD,
            U256::from(1_000_000_000_000u64) * WAD,
            WAD,
            U256::from(1_073_123_456_789_012_345u64),
            U256::from(10_000_000_000u64) * WAD,
            WAD,
            U256::from(1_021_999_888_777_666_555u64),
            WAD,
        ];
        let pool_8 = CurveNgPoolView {
            balances: &balances_8,
            stored_rates: &rates_8,
            initial_a: 500_000,
            future_a: 500_000,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 50_000_000_000,
            admin_fee: 5_000_000_000,
            now_timestamp: 1_795_000_000,
        };
        // Test pairs covering k < i (prefix), k > i (suffix), exact-WAD, and general rate_out.
        for &(i, j) in &[(0, 1), (0, 3), (3, 0), (4, 6), (7, 2)] {
            for rounding in [Rounding::Up, Rounding::Down] {
                let prepared = PreparedCurveSwap::prepare(
                    &pool_8,
                    CurveStableFlavor::StableNg,
                    100,
                    None,
                    (i, j),
                    rounding,
                )
                .unwrap();
                for mult in [1u64, 5, 25] {
                    let bal_in = balances_8.get(i).copied().unwrap();
                    let dx = bal_in / U256::from(1000u64) * U256::from(mult);
                    let batch_q = prepared.quote(dx).unwrap();
                    let single_q = quote_curve_swap(
                        &pool_8,
                        CurveStableFlavor::StableNg,
                        100,
                        None,
                        (i, j),
                        dx,
                        rounding,
                    )
                    .unwrap();
                    assert_eq!(batch_q, single_q, "mismatch at ({i},{j}) mult={mult}");
                }
            }
        }
    }

    #[test]
    fn solve_curve_y_certified_and_fallback_match_vyper_newton_bit_for_bit() {
        // Explicit fallback triggers: coeff_c == 0, D == 0, and D^2 overflow.
        assert_eq!(
            solve_curve_y_certified(U256::from(1_000u64), U256::from(500u64), U256::ZERO),
            None
        );
        assert_eq!(
            solve_curve_y_certified(U256::ZERO, U256::from(500u64), U256::from(100u64)),
            None
        );
        let huge_d = U256::ONE << 130usize;
        assert_eq!(
            solve_curve_y_certified(huge_d, U256::from(10u64), U256::from(10u64)),
            None
        );
        // Small boundary where D < r (triggers fallback, still exact via Newton).
        let d_small = U256::from(10u64);
        let b_small = U256::from(1u64);
        let c_small = U256::from(1_000u64);
        assert_eq!(solve_curve_y_certified(d_small, b_small, c_small), None);
        assert_eq!(
            solve_curve_y_quadratic(d_small, b_small, c_small).unwrap(),
            ref_vyper_newton_y(d_small, b_small, c_small).unwrap()
        );
    }

    #[test]
    fn solve_curve_y_certified_matches_vyper_newton_across_coins_amp_and_precision() {
        // Extreme A, 2/3/8 coins, imbalanced pools, and all a_precision values.
        let configs: [(&[U256], u64, u64); 5] = [
            (
                &[U256::from(1_000_000u64) * WAD, U256::from(1_000u64) * WAD],
                1,
                1,
            ),
            (
                &[U256::from(1_000_000u64) * WAD, U256::from(1_000u64) * WAD],
                1_000_000,
                100,
            ),
            (
                &[
                    U256::from(100_000_000u64) * WAD,
                    U256::from(100_000u64) * WAD,
                    U256::from(50_000_000u64) * WAD,
                ],
                500_000,
                100,
            ),
            (
                &[
                    U256::from(10_000_000u64) * WAD,
                    U256::from(9_000_000u64) * WAD,
                    U256::from(11_000_000u64) * WAD,
                ],
                200_000,
                1_000,
            ),
            (
                &[
                    U256::from(50_000_000u64) * WAD,
                    U256::from(500_000u64) * WAD,
                    U256::from(12_000_000u64) * WAD,
                    U256::from(25_000_000u64) * WAD,
                    U256::from(800_000u64) * WAD,
                    U256::from(40_000_000u64) * WAD,
                    U256::from(1_500_000u64) * WAD,
                    U256::from(30_000_000u64) * WAD,
                ],
                500_000,
                100,
            ),
        ];
        for (xp, amp_u64, a_prec) in configs {
            let amp = U256::from(amp_u64);
            let inv_d = compute_d_with_precision(xp, amp, a_prec).unwrap();
            let n_coins = U256::from(xp.len());
            let ann = amp * n_coins;
            let a_prec_u = U256::from(a_prec);
            let xp0 = xp.first().copied().unwrap();
            for rounding in [Rounding::Up, Rounding::Down] {
                let x_new = xp0 + xp0 / U256::from(10u64);
                let fast_y =
                    solve_curve_y(Some((0, x_new)), 1, xp, amp, inv_d, a_prec, rounding).unwrap();
                let mut coeff_c = inv_d;
                let mut sum_s = U256::ZERO;
                for (idx, &bal) in xp.iter().enumerate() {
                    if idx == 1 {
                        continue;
                    }
                    let xk = if idx == 0 { x_new } else { bal };
                    sum_s += xk;
                    coeff_c = match rounding {
                        Rounding::Up => mul_div_up(coeff_c, inv_d, xk * n_coins).unwrap(),
                        Rounding::Down => mul_div_down(coeff_c, inv_d, xk * n_coins).unwrap(),
                    };
                }
                coeff_c = match rounding {
                    Rounding::Up => mul_div_up(coeff_c, inv_d * a_prec_u, ann * n_coins).unwrap(),
                    Rounding::Down => {
                        mul_div_down(coeff_c, inv_d * a_prec_u, ann * n_coins).unwrap()
                    }
                };
                let coeff_b = sum_s + mul_div_down(inv_d, a_prec_u, ann).unwrap();
                assert!(
                    solve_curve_y_certified(inv_d, coeff_b, coeff_c).is_some(),
                    "expected O(1) certificate hit for amp={amp_u64} coins={}",
                    xp.len()
                );
                assert_eq!(fast_y, ref_vyper_newton_y(inv_d, coeff_b, coeff_c).unwrap());
            }
        }
    }

    fn ref_compute_d(
        xp: &[U256],
        amp_precise: U256,
        a_precision: u64,
    ) -> Result<U256, ProtocolError> {
        let n = U256::from(xp.len());
        let ann = amp_precise
            .checked_mul(n)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let a_prec = U256::from(a_precision);
        let sum = xp.iter().copied().fold(U256::ZERO, |acc, x| acc + x);
        let mut d = sum;
        for _ in 0..MAX_NEWTON_ITERS {
            let mut d_p = d;
            for &x in xp {
                d_p = mul_div_down(d_p, d, x * n)?;
            }
            let d_prev = d;
            let num = mul_div_down(ann, sum, a_prec)? + d_p * n;
            let den = mul_div_down(ann - a_prec, d, a_prec)? + (n + U256::ONE) * d_p;
            d = mul_div_down(num, d, den)?;
            if d.abs_diff(d_prev) <= U256::ONE {
                return Ok(d);
            }
        }
        Err(ProtocolError::CurveNoConvergence {
            iterations: MAX_NEWTON_ITERS,
        })
    }

    fn ref_dynamic_fee(xpi: U256, xpj: U256, base_fee: u64, offpeg: u64) -> U256 {
        let fee_u = U256::from(base_fee);
        let mult = U256::from(offpeg);
        if mult <= FEE_DENOM {
            return fee_u;
        }
        let xps2 = xpi + xpj;
        if xps2.is_zero() {
            return fee_u;
        }
        let s1 = mul_div_down(U256::from(4u64).saturating_mul(xpi), WAD, xps2).unwrap();
        let br = mul_div_down(s1, xpj, xps2).unwrap();
        let boost = mul_div_down(mult.saturating_sub(FEE_DENOM), br, WAD).unwrap();
        let denom = FEE_DENOM + boost;
        mul_div_up(mult, fee_u, denom)
            .unwrap()
            .max(fee_u)
            .min(FEE_DENOM)
    }

    fn ref_native_dynamic_fee(xs: U256, ys: U256, fee: u64, mult: u64) -> U256 {
        if mult <= FEE_DENOM_U64 {
            return U256::from(fee);
        }
        let sum = xs + ys;
        let denom = sum * sum;
        let prod = xs * ys;
        let m4 = U256::from(mult - FEE_DENOM_U64) * U256::from(4u64);
        let boost = mul_div_down(m4, prod, denom).unwrap();
        mul_div_down(U256::from(mult), U256::from(fee), FEE_DENOM + boost).unwrap()
    }

    #[test]
    fn isqrt_u256_fast_is_exact_at_u256_max_and_power_of_two_boundaries() {
        let max_root = U256::from(u128::MAX);
        let max_root_sq = max_root * max_root;
        let min_s1_overflow_root = U256::from(u128::MAX - u128::from(u64::MAX));
        let min_s1_overflow_sq = min_s1_overflow_root * min_s1_overflow_root;
        let edge_inputs = [
            U256::ZERO,
            U256::ONE,
            U256::from(3u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::ONE,
            U256::ONE << 128usize,
            (U256::ONE << 128usize) - U256::ONE,
            U256::ONE << 129usize,
            U256::ONE << 254usize,
            (U256::ONE << 254usize) - U256::ONE,
            U256::ONE << 255usize,
            (U256::ONE << 255usize) - U256::ONE,
            min_s1_overflow_sq - U256::ONE,
            min_s1_overflow_sq,
            min_s1_overflow_sq + U256::ONE,
            max_root_sq - U256::ONE,
            max_root_sq,
            max_root_sq + U256::ONE,
            U256::MAX - U256::from(u128::MAX),
            U256::MAX - U256::ONE,
            U256::MAX,
        ];
        for n in edge_inputs {
            let r = isqrt_u256_fast(n);
            let r_sq = r * r;
            assert!(r_sq <= n, "r^2 > n for n={n:#x}, r={r:#x}");
            if r < max_root {
                let next_sq = (r + U256::ONE) * (r + U256::ONE);
                assert!(next_sq > n, "(r+1)^2 <= n for n={n:#x}, r={r:#x}");
            }
        }
    }

    #[test]
    fn recip128_and_exact_wad_multiple_match_u256_at_boundaries() {
        assert_eq!(exact_wad_multiple_u64(U256::ZERO), Some(0));
        assert_eq!(exact_wad_multiple_u64(U256::ONE), None);
        assert_eq!(exact_wad_multiple_u64(WAD - U256::ONE), None);
        assert_eq!(exact_wad_multiple_u64(WAD), Some(1));
        assert_eq!(exact_wad_multiple_u64(WAD + U256::ONE), None);
        assert_eq!(
            exact_wad_multiple_u64(WAD * U256::from(1_000_000_000_000u64)),
            Some(1_000_000_000_000)
        );
        assert_eq!(
            exact_wad_multiple_u64(WAD * U256::from(u64::MAX)),
            Some(u64::MAX)
        );
        assert_eq!(
            exact_wad_multiple_u64(WAD * (U256::from(u64::MAX) + U256::ONE)),
            None
        );
        assert_eq!(exact_wad_multiple_u64(U256::MAX), None);

        let divisors = [
            (1u128 << 64),
            (1u128 << 64) + 1,
            (1u128 << 65) - 1,
            (1u128 << 96) + 123_456_789,
            (1u128 << 127),
            (1u128 << 127) + 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for den in divisors {
            let recip = Recip128::new(den);
            let den_u = U256::from(den);
            let nums = [
                U256::ZERO,
                den_u - U256::ONE,
                den_u,
                den_u + U256::ONE,
                den_u * U256::from(u64::MAX) + (den_u - U256::ONE),
                den_u * U256::from(u128::MAX) + (den_u - U256::ONE),
                den_u * (U256::ONE << 128usize),
                U256::MAX,
            ];
            for num in nums {
                let (exp_q, exp_r) = num.div_rem(den_u);
                let got = recip.div_rem_u256_to_u128_checked(*num.as_limbs());
                if let Ok(exp_q128) = u128::try_from(exp_q) {
                    assert_eq!(got, Some((exp_q128, !exp_r.is_zero())));
                } else {
                    assert_eq!(
                        got, None,
                        "expected overflow None for num={num:#x} den={den:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn dynamic_fee_and_native_fee_match_reference_on_extreme_u128_boundaries() {
        let cases = [
            (
                U256::from(1u128 << 126),
                U256::from(1u64),
                4_000_000u64,
                50_000_000_000u64,
            ),
            (
                U256::from(1u128 << 127),
                U256::from(1u64),
                4_000_000,
                50_000_000_000,
            ),
            (
                U256::from(u128::MAX - 1),
                U256::from(1u64),
                9_999_999_999,
                u64::MAX,
            ),
            (
                U256::from((1u128 << 127) - 1),
                U256::from((1u128 << 127) - 1),
                4_000_000,
                20_000_000_000,
            ),
            (
                U256::from(10_000_000u64) * WAD,
                U256::from(10_000_000u64) * WAD,
                4_000_000,
                u64::MAX,
            ),
            (
                U256::from(500_000u64) * WAD,
                U256::from(50_000_000u64) * WAD,
                4_000_000,
                50_000_000_000,
            ),
            (
                U256::from(100u64),
                U256::from(200u64),
                4_000_000,
                50_000_000_000,
            ),
        ];
        for (xpi, xpj, fee, mult) in cases {
            assert_eq!(
                dynamic_fee(xpi, xpj, fee, mult).unwrap(),
                ref_dynamic_fee(xpi, xpj, fee, mult),
                "dynamic_fee mismatch for xpi={xpi:#x} xpj={xpj:#x} mult={mult}"
            );
            assert_eq!(
                curve_native_dynamic_fee(xpi, xpj, fee, mult).unwrap(),
                ref_native_dynamic_fee(xpi, xpj, fee, mult),
                "curve_native_dynamic_fee mismatch for xs={xpi:#x} ys={xpj:#x} mult={mult}"
            );
        }
        // `(u128::MAX + u128::MAX)^2` overflows U256 in native fee, while `dynamic_fee` stays exact.
        assert_eq!(
            dynamic_fee(
                U256::from(u128::MAX),
                U256::from(u128::MAX),
                4_000_000,
                20_000_000_000
            )
            .unwrap(),
            ref_dynamic_fee(
                U256::from(u128::MAX),
                U256::from(u128::MAX),
                4_000_000,
                20_000_000_000
            )
        );
        assert!(matches!(
            curve_native_dynamic_fee(
                U256::from(u128::MAX),
                U256::from(u128::MAX),
                4_000_000,
                20_000_000_000
            ),
            Err(ProtocolError::Math(KernelMathError::Overflow))
        ));
    }

    #[test]
    fn compute_d_u128_fast_mixed_and_u256_fallback_match_reference_exact() {
        // 1) Tiny balances (<= u64::MAX) exercising compute_d_u128_mixed.
        let tiny = [
            U256::from(5_000u64),
            U256::from(7_500u64),
            U256::from(6_200u64),
        ];
        for (amp, prec) in [
            (100u64, 1u64),
            (20_000, 100),
            (77_700, 777),
            (200_000, 1_000),
        ] {
            assert_eq!(
                compute_d_with_precision(&tiny, U256::from(amp), prec).unwrap(),
                ref_compute_d(&tiny, U256::from(amp), prec).unwrap()
            );
        }

        // 2) Huge (> u128::MAX) balances exercising U256 fallback.
        let huge = [
            U256::ONE << 130usize,
            (U256::ONE << 130usize) + (U256::ONE << 125usize),
        ];
        assert_eq!(
            compute_d_with_precision(&huge, U256::from(20_000u64), 100).unwrap(),
            ref_compute_d(&huge, U256::from(20_000u64), 100).unwrap()
        );

        // 3) 9-coin pool (> MAX_STACK_COINS = 8) exercising heap fallback in compute_d + quote_curve_swap.
        let xp9 = [
            U256::from(10_000_000u64) * WAD,
            U256::from(9_500_000u64) * WAD,
            U256::from(11_000_000u64) * WAD,
            U256::from(8_500_000u64) * WAD,
            U256::from(12_000_000u64) * WAD,
            U256::from(9_000_000u64) * WAD,
            U256::from(10_500_000u64) * WAD,
            U256::from(11_500_000u64) * WAD,
            U256::from(10_200_000u64) * WAD,
        ];
        assert_eq!(
            compute_d_with_precision(&xp9, U256::from(200_000u64), 100).unwrap(),
            ref_compute_d(&xp9, U256::from(200_000u64), 100).unwrap()
        );
        let rates9 = [WAD; 9];
        let pool9 = CurveNgPoolView {
            balances: &xp9,
            stored_rates: &rates9,
            initial_a: 200_000,
            future_a: 200_000,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 20_000_000_000,
            admin_fee: 5_000_000_000,
            now_timestamp: 1_000,
        };
        let dx = U256::from(100_000u64) * WAD;
        let prep9 = PreparedCurveSwap::prepare(
            &pool9,
            CurveStableFlavor::StableNg,
            100,
            None,
            (0, 8),
            Rounding::Up,
        )
        .unwrap();
        assert_eq!(
            quote_curve_ng_exchange(&pool9, 0, 8, dx).unwrap(),
            prep9.quote(dx).unwrap()
        );
    }

    #[test]
    fn deterministic_sweep_compute_d_and_compute_y_100_percent_exact() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let precs = [1u64, 100, 777, 1_000];
        for case_idx in 0..128usize {
            let n = 2 + (case_idx % 7);
            let a_prec = precs.get(case_idx % 4).copied().unwrap();
            let amp = U256::from(a_prec * (1 + (next_u64() % 5_000)));
            let mut xp = Vec::with_capacity(n);
            for _ in 0..n {
                let scale = if case_idx % 8 == 0 {
                    U256::from(1u64 + (next_u64() % 1_000_000))
                } else {
                    U256::from(1u64 + (next_u64() % 50_000_000)) * WAD
                };
                xp.push(scale);
            }
            let d_fast = compute_d_with_precision(&xp, amp, a_prec).unwrap();
            let d_ref = ref_compute_d(&xp, amp, a_prec).unwrap();
            assert_eq!(d_fast, d_ref, "compute_d mismatch on case {case_idx}");

            let xp0 = xp.first().copied().unwrap();
            let x_new = xp0 + (xp0 / U256::from(20u64)).max(U256::ONE);
            for rounding in [Rounding::Up, Rounding::Down] {
                let y_fast =
                    solve_curve_y(Some((0, x_new)), 1, &xp, amp, d_fast, a_prec, rounding).unwrap();
                let n_u = U256::from(n);
                let ann = amp * n_u;
                let a_prec_u = U256::from(a_prec);
                let mut c = d_fast;
                let mut s = U256::ZERO;
                for (k, &bal) in xp.iter().enumerate() {
                    if k == 1 {
                        continue;
                    }
                    let xk = if k == 0 { x_new } else { bal };
                    s += xk;
                    c = match rounding {
                        Rounding::Up => mul_div_up(c, d_fast, xk * n_u).unwrap(),
                        Rounding::Down => mul_div_down(c, d_fast, xk * n_u).unwrap(),
                    };
                }
                c = match rounding {
                    Rounding::Up => mul_div_up(c, d_fast * a_prec_u, ann * n_u).unwrap(),
                    Rounding::Down => mul_div_down(c, d_fast * a_prec_u, ann * n_u).unwrap(),
                };
                let b = s + mul_div_down(d_fast, a_prec_u, ann).unwrap();
                let y_ref = ref_vyper_newton_y(d_fast, b, c).unwrap();
                assert_eq!(y_fast, y_ref, "solve_curve_y mismatch on case {case_idx}");
            }
        }
    }
}

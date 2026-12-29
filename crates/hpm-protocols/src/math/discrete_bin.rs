//! Exact `U256`/`U512` discrete constant-sum bin-stepping AMM kernel over `BinPageStore`:
//! - Trader Joe / LFJ Liquidity Book v2.1 & v2.2 (`P_i = (1 + bin_step / 10_000)^(id - 2^23)`
//!   in Q128.128 via exact binary exponentiation, base + variable volatility fee)
//! - Maverick v1 / v2 (signed tick bins `P_i = 1.0001^tick`, directional `fee_a_in` / `fee_b_in`)
//! - `PancakeSwap` Infinity Bin singleton (`BinPoolManager`, LB-style bins).
//!
//! Zero floats, zero snapshot cloning, strict rounding against the trader, and fail-closed
//! hydrated bin-window boundary enforcement.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};

use alloy_primitives::{U256, U512};
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::BinFlavor;
use smallvec::SmallVec;

use crate::error::ProtocolError;
use crate::math::clmm::{SwapDirection, composite_swap_fee_ppm, get_sqrt_ratio_at_tick};
use crate::math::fixed::{
    Q128, Q128_U512, WAD, WAD_U512, isqrt_u256, mul_div_down, mul_div_u512, mul_shr_u256,
    mul_wad_down, mul_wad_up, u256_to_u512, u512_to_u256,
};

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const OVERLAY_LINEAR_THRESHOLD: usize = 8;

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
fn split_u128(value: u128) -> (u64, u64) {
    (
        u64::try_from(value & u128::from(u64::MAX)).unwrap_or(0),
        u64::try_from(value >> 64).unwrap_or(0),
    )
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

#[derive(Clone, Copy, Debug)]
struct Recip64 {
    d_norm: u64,
    v: u64,
    shift: u32,
}

impl Recip64 {
    #[inline]
    fn new(d: u64) -> Self {
        let shift = d.leading_zeros();
        let d_norm = d.wrapping_shl(shift);
        Self {
            d_norm,
            v: reciprocal_2by1(d_norm),
            shift,
        }
    }

    #[inline]
    const fn raw(self) -> u64 {
        self.d_norm.wrapping_shr(self.shift)
    }

    #[inline]
    fn div_ceil_u128(self, val: u128) -> u128 {
        let (l0, l1) = split_u128(val);
        let shift = self.shift;
        let (u0, u1, u2) = if shift == 0 {
            (l0, l1, 0u64)
        } else {
            let inv = 64u32.wrapping_sub(shift);
            (
                l0.wrapping_shl(shift),
                l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
                l1.wrapping_shr(inv),
            )
        };
        let (q1, r1) = if u2 == 0 && u1 < self.d_norm {
            (0, u1)
        } else {
            udiv_2by1_norm(u2, u1, self.d_norm, self.v)
        };
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        let q = join_u128(q0, q1);
        if r0 != 0 { q.wrapping_add(1) } else { q }
    }

    /// Exact `ceil(val * WAD_U64 / self.raw())` returning `Overflow` iff result `>= 2^256`.
    #[inline]
    fn mul_wad_div_ceil(self, val: U256) -> Result<U256, ProtocolError> {
        if self.raw() == WAD_U64 || val.is_zero() {
            return Ok(val);
        }
        let [a0, a1, a2, a3] = *val.as_limbs();
        let wad = u128::from(WAD_U64);
        if (a2 | a3) == 0 {
            if let Some(prod) = join_u128(a0, a1).checked_mul(wad) {
                return Ok(U256::from(self.div_ceil_u128(prod)));
            }
            let (p0, c0) = split_u128(u128::from(a0).wrapping_mul(wad));
            let (p1, p2) = split_u128(
                u128::from(a1)
                    .wrapping_mul(wad)
                    .wrapping_add(u128::from(c0)),
            );
            let [u0, u1, u2, u3, _] = shl_limbs_4([p0, p1, p2, 0], self.shift);
            let (q2, r2) = if u3 == 0 && u2 < self.d_norm {
                (0, u2)
            } else {
                udiv_2by1_norm(u3, u2, self.d_norm, self.v)
            };
            let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
            let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
            let q = U256::from_limbs([q0, q1, q2, 0]);
            return Ok(if r0 != 0 {
                q.wrapping_add(U256::ONE)
            } else {
                q
            });
        }
        let (p0, c0) = split_u128(u128::from(a0).wrapping_mul(wad));
        let (p1, c1) = split_u128(
            u128::from(a1)
                .wrapping_mul(wad)
                .wrapping_add(u128::from(c0)),
        );
        let (p2, c2) = split_u128(
            u128::from(a2)
                .wrapping_mul(wad)
                .wrapping_add(u128::from(c1)),
        );
        let (p3, p4) = split_u128(
            u128::from(a3)
                .wrapping_mul(wad)
                .wrapping_add(u128::from(c2)),
        );
        let shift = self.shift;
        let (u0, u1, u2, u3, u4, u5) = if shift == 0 {
            (p0, p1, p2, p3, p4, 0u64)
        } else {
            let inv = 64u32.wrapping_sub(shift);
            (
                p0.wrapping_shl(shift),
                p1.wrapping_shl(shift) | p0.wrapping_shr(inv),
                p2.wrapping_shl(shift) | p1.wrapping_shr(inv),
                p3.wrapping_shl(shift) | p2.wrapping_shr(inv),
                p4.wrapping_shl(shift) | p3.wrapping_shr(inv),
                p4.wrapping_shr(inv),
            )
        };
        if u5 != 0 || u4 >= self.d_norm {
            return Err(ProtocolError::Math(KernelMathError::Overflow));
        }
        let (q3, r3) = udiv_2by1_norm(u4, u3, self.d_norm, self.v);
        let (q2, r2) = udiv_2by1_norm(r3, u2, self.d_norm, self.v);
        let (q1, r1) = udiv_2by1_norm(r2, u1, self.d_norm, self.v);
        let (q0, r0) = udiv_2by1_norm(r1, u0, self.d_norm, self.v);
        let q = U256::from_limbs([q0, q1, q2, q3]);
        if r0 != 0 {
            q.checked_add(U256::ONE)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))
        } else {
            Ok(q)
        }
    }
}

/// Exact 384-bit product `a * b` returned as `(lo: U256, hi: u128)`.
#[inline]
fn mul_u256_u128_wide(a: U256, b: u128) -> (U256, u128) {
    let [a0, a1, a2, a3] = *a.as_limbs();
    let (b0, b1) = split_u128(b);
    let b0_128 = u128::from(b0);
    let (r0, c0) = split_u128(u128::from(a0).wrapping_mul(b0_128));
    let (mut r1, c1) = split_u128(
        u128::from(a1)
            .wrapping_mul(b0_128)
            .wrapping_add(u128::from(c0)),
    );
    let (mut r2, c2) = split_u128(
        u128::from(a2)
            .wrapping_mul(b0_128)
            .wrapping_add(u128::from(c1)),
    );
    let (mut r3, mut r4) = split_u128(
        u128::from(a3)
            .wrapping_mul(b0_128)
            .wrapping_add(u128::from(c2)),
    );
    let r5 = if b1 != 0 {
        let b1_128 = u128::from(b1);
        let (t1, k1) = split_u128(
            u128::from(a0)
                .wrapping_mul(b1_128)
                .wrapping_add(u128::from(r1)),
        );
        r1 = t1;
        let (t2, k2) = split_u128(
            u128::from(a1)
                .wrapping_mul(b1_128)
                .wrapping_add(u128::from(r2))
                .wrapping_add(u128::from(k1)),
        );
        r2 = t2;
        let (t3, k3) = split_u128(
            u128::from(a2)
                .wrapping_mul(b1_128)
                .wrapping_add(u128::from(r3))
                .wrapping_add(u128::from(k2)),
        );
        r3 = t3;
        let (t4, k4) = split_u128(
            u128::from(a3)
                .wrapping_mul(b1_128)
                .wrapping_add(u128::from(r4))
                .wrapping_add(u128::from(k3)),
        );
        r4 = t4;
        k4
    } else {
        0u64
    };
    (U256::from_limbs([r0, r1, r2, r3]), join_u128(r4, r5))
}

/// Exact `ceil((U256::from(avail) << 128) / price)` for `price > 0` (mathematically `< 2^256`).
///
/// When `recip == Some(r)` (where `price == U256::MAX / U256::from(r)`), uses the algebraic bound
/// `q0 * price < avail << 128` for `q0 = floor(avail * r / 2^128)` to certify `q0 + 1` or `q0 + 2`
/// with zero division instructions.
#[inline]
fn div_u128_shl128_by_price_ceil(avail: u128, price: U256, recip: Option<u128>) -> U256 {
    if avail == 0 {
        return U256::ZERO;
    }
    if price == Q128 {
        return U256::from(avail);
    }
    let (a_lo, a_hi) = split_u128(avail);
    let num = U256::from_limbs([0, 0, a_lo, a_hi]);
    if num <= price {
        return U256::ONE;
    }
    if let Some(r) = recip {
        let q1 = mul_u128_shr128(avail, r).wrapping_add(1);
        let (lo, hi) = mul_u256_u128_wide(price, q1);
        if hi != 0 || lo >= num {
            return U256::from(q1);
        }
        let (lo2, carry2) = lo.overflowing_add(price);
        if carry2 || lo2 >= num {
            return U256::from(q1.wrapping_add(1));
        }
    }
    let (q, r) = num.div_rem(price);
    if r.is_zero() {
        q
    } else {
        q.wrapping_add(U256::ONE)
    }
}

/// Exact `ceil(val * WAD_U64 / fee_comp_u64)` for one-shot dynamic fees without computing a
/// Möller-Granlund reciprocal.
#[inline]
fn mul_wad_div_ceil_dynamic(val: U256, fee_comp_u64: u64) -> Result<U256, ProtocolError> {
    if fee_comp_u64 == WAD_U64 || val.is_zero() {
        return Ok(val);
    }
    let [a0, a1, a2, a3] = *val.as_limbs();
    if (a2 | a3) == 0
        && let Some(prod) = join_u128(a0, a1).checked_mul(u128::from(WAD_U64))
    {
        return Ok(U256::from(prod.div_ceil(u128::from(fee_comp_u64))));
    }
    crate::math::fixed::mul_div_up(val, WAD, U256::from(fee_comp_u64))
}

/// Exact `ceil((avail * price) / 2^128)` for `avail: u128`, `price: U256` (mathematically `< 2^256`).
#[inline]
fn mul_u128_u256_shr128_ceil(avail: u128, price: U256) -> U256 {
    if avail == 0 {
        return U256::ZERO;
    }
    let (a0, a1) = split_u128(avail);
    let [b0, b1, b2, b3] = *price.as_limbs();
    let a0_128 = u128::from(a0);
    let (r0, c0) = split_u128(u128::from(b0).wrapping_mul(a0_128));
    let (mut r1, c1) = split_u128(
        u128::from(b1)
            .wrapping_mul(a0_128)
            .wrapping_add(u128::from(c0)),
    );
    let (mut r2, c2) = split_u128(
        u128::from(b2)
            .wrapping_mul(a0_128)
            .wrapping_add(u128::from(c1)),
    );
    let (mut r3, mut r4) = split_u128(
        u128::from(b3)
            .wrapping_mul(a0_128)
            .wrapping_add(u128::from(c2)),
    );
    let r5 = if a1 != 0 {
        let a1_128 = u128::from(a1);
        let (t1, k1) = split_u128(
            u128::from(b0)
                .wrapping_mul(a1_128)
                .wrapping_add(u128::from(r1)),
        );
        r1 = t1;
        let (t2, k2) = split_u128(
            u128::from(b1)
                .wrapping_mul(a1_128)
                .wrapping_add(u128::from(r2))
                .wrapping_add(u128::from(k1)),
        );
        r2 = t2;
        let (t3, k3) = split_u128(
            u128::from(b2)
                .wrapping_mul(a1_128)
                .wrapping_add(u128::from(r3))
                .wrapping_add(u128::from(k2)),
        );
        r3 = t3;
        let (t4, k4) = split_u128(
            u128::from(b3)
                .wrapping_mul(a1_128)
                .wrapping_add(u128::from(r4))
                .wrapping_add(u128::from(k3)),
        );
        r4 = t4;
        k4
    } else {
        0u64
    };
    let q = U256::from_limbs([r2, r3, r4, r5]);
    if (r0 | r1) != 0 {
        q.wrapping_add(U256::ONE)
    } else {
        q
    }
}

/// Deterministic zero-dependency Fx-style hasher for `i32` bin IDs in unsorted overlays.
#[derive(Clone, Copy, Default)]
struct BinIdBuildHasher;

struct BinIdHasher(u64);

impl BuildHasher for BinIdBuildHasher {
    type Hasher = BinIdHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        BinIdHasher(0)
    }
}

impl Hasher for BinIdHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(5) ^ u64::from(b);
            self.0 = self.0.wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_i32(&mut self, i: i32) {
        let bits = u64::from(u32::from_ne_bytes(i.to_ne_bytes()));
        self.0 = bits.wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

/// Adaptive O(B + K) lookup over an incoming overlay prefix `(bin_id, rx, ry)`:
/// - `Empty` / `Linear` (len <= 8): zero heap allocations.
/// - Strictly ascending or descending overlays (standard single-direction prior swap): zero heap
///   allocations, O(1) amortized advancing cursor.
/// - Unsorted / multi-direction overlays: O(1) `HashMap` preserving first-match semantics.
enum OverlayLookup {
    Empty,
    Linear,
    Unclassified,
    /// Overlay is strictly ascending; `walk_direction == OneForZero` (ascending) scans forward.
    AscForward(usize),
    /// Overlay is strictly ascending; `walk_direction == ZeroForOne` (descending) scans backward.
    AscBackward(usize),
    /// Overlay is strictly descending; `walk_direction == ZeroForOne` (descending) scans forward.
    DescForward(usize),
    /// Overlay is strictly descending; `walk_direction == OneForZero` (ascending) scans backward.
    DescBackward(usize),
    /// Unsorted overlay indexed in O(K) preserving first-match `Iterator::position` order.
    Hashed(HashMap<i32, usize, BinIdBuildHasher>),
}

impl OverlayLookup {
    #[inline]
    const fn new(overlay_len: usize) -> Self {
        if overlay_len == 0 {
            Self::Empty
        } else if overlay_len <= OVERLAY_LINEAR_THRESHOLD {
            Self::Linear
        } else {
            Self::Unclassified
        }
    }

    #[inline]
    fn find(
        &mut self,
        overlay: &[(i32, u128, u128)],
        bin_id: i32,
        walk_direction: SwapDirection,
    ) -> Option<usize> {
        match self {
            Self::Empty => None,
            Self::Linear => overlay.iter().position(|&(id, _, _)| id == bin_id),
            Self::AscForward(cursor) => {
                while let Some(&(id, _, _)) = overlay.get(*cursor) {
                    match id.cmp(&bin_id) {
                        Ordering::Less => *cursor = cursor.saturating_add(1),
                        Ordering::Equal => {
                            let found = *cursor;
                            *cursor = cursor.saturating_add(1);
                            return Some(found);
                        }
                        Ordering::Greater => return None,
                    }
                }
                None
            }
            Self::AscBackward(rem) => {
                while let Some(idx) = rem.checked_sub(1) {
                    let Some(&(id, _, _)) = overlay.get(idx) else {
                        break;
                    };
                    match id.cmp(&bin_id) {
                        Ordering::Greater => *rem = idx,
                        Ordering::Equal => {
                            *rem = idx;
                            return Some(idx);
                        }
                        Ordering::Less => return None,
                    }
                }
                None
            }
            Self::DescForward(cursor) => {
                while let Some(&(id, _, _)) = overlay.get(*cursor) {
                    match id.cmp(&bin_id) {
                        Ordering::Greater => *cursor = cursor.saturating_add(1),
                        Ordering::Equal => {
                            let found = *cursor;
                            *cursor = cursor.saturating_add(1);
                            return Some(found);
                        }
                        Ordering::Less => return None,
                    }
                }
                None
            }
            Self::DescBackward(rem) => {
                while let Some(idx) = rem.checked_sub(1) {
                    let Some(&(id, _, _)) = overlay.get(idx) else {
                        break;
                    };
                    match id.cmp(&bin_id) {
                        Ordering::Less => *rem = idx,
                        Ordering::Equal => {
                            *rem = idx;
                            return Some(idx);
                        }
                        Ordering::Greater => return None,
                    }
                }
                None
            }
            Self::Hashed(map) => map.get(&bin_id).copied(),
            Self::Unclassified => self.classify_and_find(overlay, bin_id, walk_direction),
        }
    }

    #[cold]
    fn classify_and_find(
        &mut self,
        overlay: &[(i32, u128, u128)],
        bin_id: i32,
        walk_direction: SwapDirection,
    ) -> Option<usize> {
        let mut strictly_asc = true;
        let mut strictly_desc = true;
        let mut prev_id: Option<i32> = None;
        let mut first_match: Option<usize> = None;
        for (pos, &(id, _, _)) in overlay.iter().enumerate() {
            if first_match.is_none() && id == bin_id {
                first_match = Some(pos);
            }
            if let Some(prev) = prev_id {
                if id <= prev {
                    strictly_asc = false;
                }
                if id >= prev {
                    strictly_desc = false;
                }
            }
            prev_id = Some(id);
        }

        if strictly_asc {
            match walk_direction {
                SwapDirection::OneForZero => {
                    let start = first_match.map_or_else(
                        || overlay.partition_point(|&(id, _, _)| id < bin_id),
                        |p| p.saturating_add(1),
                    );
                    *self = Self::AscForward(start);
                }
                SwapDirection::ZeroForOne => {
                    let rem = first_match
                        .unwrap_or_else(|| overlay.partition_point(|&(id, _, _)| id <= bin_id));
                    *self = Self::AscBackward(rem);
                }
            }
        } else if strictly_desc {
            match walk_direction {
                SwapDirection::ZeroForOne => {
                    let start = first_match.map_or_else(
                        || overlay.partition_point(|&(id, _, _)| id > bin_id),
                        |p| p.saturating_add(1),
                    );
                    *self = Self::DescForward(start);
                }
                SwapDirection::OneForZero => {
                    let rem = first_match
                        .unwrap_or_else(|| overlay.partition_point(|&(id, _, _)| id >= bin_id));
                    *self = Self::DescBackward(rem);
                }
            }
        } else {
            let mut map = HashMap::with_capacity_and_hasher(overlay.len(), BinIdBuildHasher);
            for (pos, &(id, _, _)) in overlay.iter().enumerate() {
                let _ = map.entry(id).or_insert(pos);
            }
            *self = Self::Hashed(map);
        }
        first_match
    }
}

/// Trader Joe / LFJ Liquidity Book center bin ID (`2^23 = 8_388_608`, where `P = 1.0`).
pub const LB_ID_OFFSET: i32 = 1 << 23;
/// Maximum Liquidity Book bin ID (`2^24 - 1`).
pub const LB_MAX_ID: i32 = (1 << 24) - 1;
/// Liquidity Book maximum total fee rate (`10% = 1e17` WAD).
pub const LB_MAX_FEE_WAD: u64 = 100_000_000_000_000_000;
/// Base execution gas for a discrete-bin swap.
pub const DISCRETE_BIN_BASE_GAS: u64 = 135_000;
/// Incremental gas per crossed discrete bin.
pub const DISCRETE_BIN_PER_STEP_GAS: u64 = 24_000;
/// Inline stack capacity for touched bin updates in [`DiscreteBinOverlayState`].
pub const MAX_INLINE_TOUCHED_BINS: usize = 6;

/// Liquidity Book fee references after the swap-start reference update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiquidityBookVolatility {
    /// Reference bin ID.
    pub id_reference: i32,
    /// Reference accumulator before distance is added.
    pub volatility_reference: u32,
    /// Maximum accumulator, including zero.
    pub max_volatility_accumulator: u32,
}

impl LiquidityBookVolatility {
    /// Computes the accumulator for the given priced bin.
    #[must_use]
    pub const fn at_bin(self, bin_id: i32) -> u32 {
        let value = self
            .volatility_reference
            .saturating_add(bin_id.abs_diff(self.id_reference).saturating_mul(10_000));
        if value < self.max_volatility_accumulator {
            value
        } else {
            self.max_volatility_accumulator
        }
    }
}

/// Pinned Liquidity Book parameters used to update the fee references at swap time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiquidityBookTiming {
    /// Minimum interval between reference updates, in seconds.
    pub filter_period: u16,
    /// Interval after which the volatility reference resets, in seconds.
    pub decay_period: u16,
    /// Volatility carried into the next update, in basis points.
    pub reduction_factor: u16,
    /// Timestamp of the previous update.
    pub time_of_last_update: u64,
}

impl LiquidityBookTiming {
    fn update_references(
        self,
        mut reference: LiquidityBookVolatility,
        active_id: i32,
        vol_accum: u32,
        timestamp: u64,
    ) -> Result<LiquidityBookVolatility, ProtocolError> {
        let elapsed = timestamp.checked_sub(self.time_of_last_update).ok_or(
            ProtocolError::InvalidParameters("Liquidity Book timestamp precedes last update"),
        )?;
        if elapsed >= u64::from(self.filter_period) {
            reference.id_reference = active_id;
            reference.volatility_reference = if elapsed < u64::from(self.decay_period) {
                u32::try_from(u64::from(vol_accum) * u64::from(self.reduction_factor) / 10_000)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            } else {
                0
            };
        }
        Ok(reference)
    }
}

/// Borrowed discrete-bin pool parameters matching `hpm_pool_state::DiscreteBinSoA`.
#[derive(Clone, Copy, Debug)]
pub struct DiscreteBinPoolView<'a> {
    /// Discrete-bin flavor (`LiquidityBook`, `MaverickV1V2`, or `PancakeInfinityBin`).
    pub flavor: BinFlavor,
    /// Current active bin ID (`0..2^24` for LB/Infinity Bin, signed tick for Maverick).
    pub active_id: i32,
    /// Bin step in bps (`1..=10_000` for LB/Infinity Bin) or tick spacing for Maverick.
    pub bin_step: u16,
    /// LB static base fee factor (`baseFactor`).
    pub base_factor: u16,
    /// LB variable fee control (`variableFeeControl`).
    pub var_fee_ctl: u32,
    /// LB current volatility accumulator (`volatilityAccumulator`).
    pub vol_accum: u32,
    /// Exact Liquidity Book fee references. Legacy state anchors to the initial active bin.
    pub lb_volatility: Option<LiquidityBookVolatility>,
    /// Directional `X -> Y` (`A -> B`) fee in ppm (`1_000_000 = 100%`).
    pub fee_a_in_ppm: u32,
    /// Directional `Y -> X` (`B -> A`) fee in ppm (`1_000_000 = 100%`).
    pub fee_b_in_ppm: u32,
    /// Strictly ascending hydrated bin IDs.
    pub bin_ids: &'a [i32],
    /// Token X (token0) reserves aligned 1:1 with `bin_ids`.
    pub reserve_x: &'a [u128],
    /// Token Y (token1) reserves aligned 1:1 with `bin_ids`.
    pub reserve_y: &'a [u128],
}

/// Compact mutable overlay state for a single discrete-bin pool across sequential multi-leg replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteBinOverlayState {
    /// Updated active bin ID.
    pub active_id: i32,
    /// Updated Liquidity Book volatility accumulator.
    pub vol_accum: u32,
    /// Fee references after applying Liquidity Book's swap-time update.
    pub lb_volatility: Option<LiquidityBookVolatility>,
    /// Timestamp of the executed Liquidity Book reference update.
    pub time_of_last_update: Option<u64>,
    /// Modified bin reserves `(bin_id, reserve_x, reserve_y)` overlaid onto the base snapshot.
    pub modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]>,
}

/// Exact output and updated bin state of a discrete-bin swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscreteBinQuote {
    /// Exact input amount consumed.
    pub amount_in: U256,
    /// Exact output amount produced (strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee paid in input-token units.
    pub fee_paid: U256,
    /// Number of discrete bin boundaries crossed.
    pub crossed_bins: u16,
    /// Estimated execution gas units.
    pub estimated_gas: u64,
    /// Updated active ID, volatility accumulator, and mutated bin reserves.
    pub post_state: DiscreteBinOverlayState,
}

/// Exact `(a * b) >> 128` for `a, b: u128` using four 64x64->128-bit multiplies (zero `as` casts).
#[inline]
const fn mul_u128_shr128(a: u128, b: u128) -> u128 {
    const LO_MASK: u128 = 0xffff_ffff_ffff_ffff_u128;
    let a_lo = a & LO_MASK;
    let a_hi = a >> 64;
    let b_lo = b & LO_MASK;
    let b_hi = b >> 64;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid = (ll >> 64) + (lh & LO_MASK) + (hl & LO_MASK);
    hh + (lh >> 64) + (hl >> 64) + (mid >> 64)
}

/// Computes `U256::MAX / (2^128 + floor(bin_step * 2^128 / 10_000))`, which always fits in `u128`.
fn lb_reciprocal_base_x128(bin_step: u16) -> Result<u128, ProtocolError> {
    if bin_step == 0 || bin_step > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_step must be in 1..=10_000",
        ));
    }
    let q128 = U256::ONE << 128usize;
    let base = q128 + ((U256::from(bin_step) << 128usize) / U256::from(10_000u64));
    let inv = U256::MAX / base;
    u128::try_from(inv).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

/// Stack-allocated power-of-two cache for multi-bin Liquidity Book / Infinity Bin swaps.
///
/// Precomputes `base` and `U256::MAX / base` once per swap and caches repeated squarings
/// `p[k] = p[0]^(2^k)` (truncated `>> 128`) lazily across bins for 100% bit-exact parity with
/// [`lb_price_from_id_x128`], returning both `price` and the exact `u128` reciprocal factor `r`
/// when `bin_id > LB_ID_OFFSET` so `ZeroForOne` bin capacity avoids 256-bit division.
struct LbPriceCache {
    powers: [u128; 20],
    computed_len: usize,
}

impl LbPriceCache {
    fn new(bin_step: u16) -> Result<Self, ProtocolError> {
        let p0 = lb_reciprocal_base_x128(bin_step)?;
        let mut powers = [0u128; 20];
        if let Some(slot) = powers.get_mut(0) {
            *slot = p0;
        }
        Ok(Self {
            powers,
            computed_len: 1,
        })
    }

    #[cfg(test)]
    fn price_x128(&mut self, bin_id: i32) -> Result<U256, ProtocolError> {
        self.price_and_recip_x128(bin_id).map(|(price, _)| price)
    }

    fn price_and_recip_x128(&mut self, bin_id: i32) -> Result<(U256, Option<u128>), ProtocolError> {
        if !(0..=LB_MAX_ID).contains(&bin_id) {
            return Err(ProtocolError::InvalidParameters(
                "Liquidity Book bin_id out of [0, 2^24 - 1]",
            ));
        }
        let exponent = bin_id - LB_ID_OFFSET;
        if exponent == 0 {
            return Ok((U256::ONE << 128usize, None));
        }
        let mut remaining = exponent.unsigned_abs();
        if remaining >= 0x10_0000 {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }

        let needed_len = usize::try_from(32u32.saturating_sub(remaining.leading_zeros()))
            .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        while self.computed_len < needed_len {
            let prev = self
                .powers
                .get(self.computed_len.saturating_sub(1))
                .copied()
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let sq = mul_u128_shr128(prev, prev);
            if let Some(slot) = self.powers.get_mut(self.computed_len) {
                *slot = sq;
            }
            self.computed_len = self.computed_len.saturating_add(1);
        }

        let mut acc: Option<u128> = None;
        while remaining != 0 {
            let bit = usize::try_from(remaining.trailing_zeros())
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
            let factor = self
                .powers
                .get(bit)
                .copied()
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            acc = Some(acc.map_or(factor, |prev| mul_u128_shr128(prev, factor)));
            remaining &= remaining.wrapping_sub(1);
        }

        let result = acc.unwrap_or(0);
        if result == 0 {
            return Err(ProtocolError::Math(KernelMathError::Underflow));
        }
        if exponent > 0 {
            Ok((U256::MAX / U256::from(result), Some(result)))
        } else {
            Ok((U256::from(result), None))
        }
    }
}

/// Computes exact Q128.128 bin price `P_i = (1 + bin_step / 10_000)^(bin_id - 2^23)` for
/// Liquidity Book / `PancakeSwap` Infinity Bin using pure integer binary exponentiation.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] on invalid `bin_step`/`bin_id` or
/// [`ProtocolError::Math`] if the resulting price overflows `U256`.
pub fn lb_price_from_id_x128(bin_id: i32, bin_step: u16) -> Result<U256, ProtocolError> {
    if bin_step == 0 || bin_step > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_step must be in 1..=10_000",
        ));
    }
    if !(0..=LB_MAX_ID).contains(&bin_id) {
        return Err(ProtocolError::InvalidParameters(
            "Liquidity Book bin_id out of [0, 2^24 - 1]",
        ));
    }

    let exponent = bin_id - LB_ID_OFFSET;
    if exponent == 0 {
        return Ok(U256::ONE << 128usize);
    }

    let mut remaining = exponent.unsigned_abs();
    if remaining >= 0x10_0000 {
        return Err(ProtocolError::Math(KernelMathError::Underflow));
    }
    // The on-chain pow squares the reciprocal so each intermediate product fits in u128 (< 2^128).
    let mut squared = lb_reciprocal_base_x128(bin_step)?;
    let mut acc: Option<u128> = None;
    while remaining > 0 {
        if (remaining & 1) != 0 {
            acc = Some(acc.map_or(squared, |prev| mul_u128_shr128(prev, squared)));
        }
        remaining >>= 1;
        if remaining > 0 {
            squared = mul_u128_shr128(squared, squared);
        }
    }
    let result = acc.unwrap_or(0);
    if result == 0 {
        return Err(ProtocolError::Math(KernelMathError::Underflow));
    }
    Ok(if exponent > 0 {
        U256::MAX / U256::from(result)
    } else {
        U256::from(result)
    })
}

/// Computes exact Q128.128 bin price for any [`BinFlavor`]:
/// - `LiquidityBook` / `PancakeInfinityBin`: [`lb_price_from_id_x128`]
/// - `MaverickV1V2`: exact `1.0001^tick` derived from CLMM Q64.96 `sqrtPriceX96^2 >> 64`.
///
/// # Errors
///
/// Propagates tick/bin range or overflow errors.
pub fn bin_price_x128(
    flavor: BinFlavor,
    bin_id: i32,
    bin_step: u16,
) -> Result<U256, ProtocolError> {
    match flavor {
        BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin => {
            lb_price_from_id_x128(bin_id, bin_step)
        }
        BinFlavor::MaverickV1V2 => {
            let sqrt_x96 = get_sqrt_ratio_at_tick(bin_id)?;
            let s512 = u256_to_u512(sqrt_x96);
            let sq = s512
                .checked_mul(s512)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            // (sqrt(P) * 2^96)^2 = P * 2^192 -> >> 64 yields P * 2^128 (Q128.128).
            let p_x128 = u512_to_u256(sq >> 64)?;
            if p_x128.is_zero() {
                return Err(ProtocolError::Math(KernelMathError::Underflow));
            }
            Ok(p_x128)
        }
    }
}

/// Computes the Liquidity Book total fee rate in `1e18` WAD for `(base_factor, bin_step, var_fee_ctl, vol_accum)`
/// matching LFJ `FeeHelper.getTotalFee` (`<= LB_MAX_FEE_WAD`).
#[must_use]
pub fn lb_total_fee_wad(
    base_factor: u16,
    bin_step: u16,
    var_fee_ctl: u32,
    vol_accum: u32,
    fallback_fee_ppm: u32,
) -> U256 {
    let max_fee = u128::from(LB_MAX_FEE_WAD);
    let base_fee = u128::from(base_factor)
        .saturating_mul(u128::from(bin_step))
        .saturating_mul(10_000_000_000u128);
    let prod = u128::from(vol_accum).saturating_mul(u128::from(bin_step));
    let var_fee = if var_fee_ctl > 0 && prod > 0 {
        // Any u128 overflow implies ceil(prod^2 * var_fee_ctl / 100) > 3.4e36 >> LB_MAX_FEE_WAD.
        prod.checked_mul(prod)
            .and_then(|sq| sq.checked_mul(u128::from(var_fee_ctl)))
            .and_then(|raw| raw.checked_add(99))
            .map_or(max_fee, |num| num / 100)
    } else {
        0u128
    };
    let lb_sum = base_fee.saturating_add(var_fee);
    let fallback_wad = u128::from(fallback_fee_ppm).saturating_mul(1_000_000_000_000u128);
    let eff = lb_sum.max(fallback_wad).min(max_fee);
    U256::from(eff)
}

/// Quotes an exact-input swap stepping across hydrated constant-sum discrete bins.
///
/// Optionally accepts an existing [`DiscreteBinOverlayState`] from a prior swap on the same pool
/// so sequential replay sees exact mutated bin reserves without cloning `BinPageStore`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::TickWindowExhausted`], or
/// [`ProtocolError::Math`].
pub fn quote_discrete_bin_exact_in(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_exact_in_at_time(
        view,
        overlay,
        direction,
        amount_in,
        LiquidityBookTiming::default(),
        0,
    )
}

/// Quotes a discrete-bin swap at the pinned block timestamp.
///
/// # Errors
///
/// Returns the same validation, liquidity and arithmetic errors as
/// [`quote_discrete_bin_exact_in`].
pub fn quote_discrete_bin_exact_in_at_time(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    timing: LiquidityBookTiming,
    timestamp: u64,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_with_fees(
        view,
        overlay,
        direction,
        amount_in,
        timing,
        timestamp,
        BinProtocolFees::default(),
    )
}

/// Controls whether discrete-bin quoting materializes post-swap `modified_bins` overlay state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiscreteBinPostState {
    /// Materialize full `post_state.modified_bins` for overlay commit / sequential replay.
    Capture,
    /// Skip cloning and pushing `modified_bins` when the caller discards `post_state` (read-only quotes).
    Discard,
}

/// Directional Infinity fee and share of fees removed from the pool's input credits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinProtocolFees {
    /// Directional Infinity protocol fee in ppm.
    pub protocol_fee_ppm: u32,
    /// Protocol fraction of swap fees in basis points (Liquidity Book and Maverick).
    pub protocol_share_bps: u16,
    /// Raw token decimals for a Maverick v2 page containing D18 tick reserves.
    pub maverick_v2_decimals: Option<[u8; 2]>,
}

impl BinProtocolFees {
    fn reserve_credit(
        self,
        flavor: BinFlavor,
        gross_in: U256,
        fee_paid: U256,
        fee_wad: U256,
    ) -> Result<u128, ProtocolError> {
        let protocol_fee = if flavor == BinFlavor::PancakeInfinityBin {
            if self.protocol_fee_ppm == 0 {
                U256::ZERO
            } else {
                let protocol_wad =
                    U256::from(self.protocol_fee_ppm) * U256::from(1_000_000_000_000u64);
                mul_div_down(fee_paid, protocol_wad, fee_wad)?
            }
        } else if self.protocol_share_bps == 0 {
            U256::ZERO
        } else if let Ok(fee_u128) = u128::try_from(fee_paid)
            && let Some(prod) = fee_u128.checked_mul(u128::from(self.protocol_share_bps))
        {
            U256::from(prod / 10_000u128)
        } else {
            mul_div_down(
                fee_paid,
                U256::from(self.protocol_share_bps),
                U256::from(10_000u16),
            )?
        };
        let credit = gross_in
            .checked_sub(protocol_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        u128::try_from(credit).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
    }
}

#[derive(Clone, Copy)]
enum BinCurve {
    ConstantSum {
        price: U256,
        recip: Option<u128>,
    },
    Maverick {
        effective_in: U512,
        effective_out: U512,
    },
}

impl BinCurve {
    fn maverick(
        tick_spacing: u16,
        direction: SwapDirection,
        walk_direction: SwapDirection,
        (tick, a, b): (i32, u128, u128),
        prev_tick_sqrt: &mut Option<(i32, U256)>,
    ) -> Result<Self, ProtocolError> {
        let spacing = i32::from(tick_spacing);
        let lower_index = tick
            .checked_mul(spacing)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let upper_index = lower_index
            .checked_add(spacing)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let tick_sqrt = |index: i32, cached: Option<(i32, U256)>| -> Result<U256, ProtocolError> {
            if let Some((cached_index, cached_sqrt)) = cached
                && cached_index == index
            {
                return Ok(cached_sqrt);
            }
            mul_shr_u256(get_sqrt_ratio_at_tick(index)?, WAD, 96, Rounding::Down)
        };
        let cached = *prev_tick_sqrt;
        let lower = tick_sqrt(lower_index, cached)?;
        let upper = tick_sqrt(upper_index, cached)?;
        *prev_tick_sqrt = Some(match walk_direction {
            SwapDirection::OneForZero => (upper_index, upper),
            SwapDirection::ZeroForOne => (lower_index, lower),
        });
        let a = U256::from(a);
        let b = U256::from(b);
        let liquidity = maverick_tick_liquidity(a, b, lower, upper)?;
        let effective_a = u256_to_u512(a) + u256_to_u512(mul_wad_down(liquidity, lower)?);
        let effective_b = u256_to_u512(b) + u256_to_u512(mul_div_down(liquidity, WAD, upper)?);
        let (effective_in, effective_out) = match direction {
            SwapDirection::ZeroForOne => (effective_a, effective_b),
            SwapDirection::OneForZero => (effective_b, effective_a),
        };
        Ok(Self::Maverick {
            effective_in,
            effective_out,
        })
    }

    #[inline]
    fn capacity_u256(
        self,
        avail_out: u128,
        direction: SwapDirection,
    ) -> Result<Result<U256, U512>, ProtocolError> {
        match (self, direction) {
            (Self::ConstantSum { price, recip }, SwapDirection::ZeroForOne) => {
                Ok(Ok(div_u128_shl128_by_price_ceil(avail_out, price, recip)))
            }
            (Self::ConstantSum { price, .. }, SwapDirection::OneForZero) => {
                Ok(Ok(mul_u128_u256_shr128_ceil(avail_out, price)))
            }
            (
                Self::Maverick {
                    effective_in,
                    effective_out,
                },
                _,
            ) => {
                let avail_512 = U512::from(avail_out);
                let cap_512 = mul_div_u512(
                    avail_512,
                    effective_in,
                    effective_out - avail_512,
                    Rounding::Up,
                )?;
                Ok(u512_to_u256(cap_512).map_or(Err(cap_512), Ok))
            }
        }
    }

    fn output(self, net_in: U256, direction: SwapDirection) -> Result<U256, ProtocolError> {
        match (self, direction) {
            (Self::ConstantSum { price, .. }, SwapDirection::ZeroForOne) => {
                mul_shr_u256(net_in, price, 128, Rounding::Down)
            }
            (Self::ConstantSum { price, .. }, SwapDirection::OneForZero) => {
                u512_to_u256(mul_div_u512(
                    u256_to_u512(net_in),
                    Q128_U512,
                    u256_to_u512(price),
                    Rounding::Down,
                )?)
            }
            (
                Self::Maverick {
                    effective_in,
                    effective_out,
                },
                _,
            ) => {
                let net_512 = u256_to_u512(net_in);
                u512_to_u256(mul_div_u512(
                    net_512,
                    effective_out,
                    effective_in + net_512,
                    Rounding::Down,
                )?)
            }
        }
    }
}

fn maverick_tick_liquidity(
    a: U256,
    b: U256,
    lower: U256,
    upper: U256,
) -> Result<U256, ProtocolError> {
    let width = upper - lower;
    let bump: usize = if a.bit_len() <= 78 && b.bit_len() <= 78 {
        57
    } else {
        0
    };
    let a = a << bump;
    let b = b << bump;
    if b.is_zero() {
        return Ok(mul_div_down(a, WAD, width)? >> bump);
    }
    if a.is_zero() {
        return Ok(mul_div_down(mul_wad_down(b, lower)?, upper, width)? >> bump);
    }
    let half_b = (mul_div_down(a, WAD, upper)? + mul_wad_down(b, lower)?) >> 1;
    let discriminant = mul_wad_down(half_b, half_b)?
        .checked_add(mul_div_down(mul_wad_down(a, b)?, width, upper)?)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let root = isqrt_u256(discriminant) * U256::from(1_000_000_000u32);
    Ok(mul_div_down(half_b + root, upper, width)? >> bump)
}

fn maverick_scales(
    decimals: Option<[u8; 2]>,
    direction: SwapDirection,
) -> Result<(U256, U256), ProtocolError> {
    let Some([a, b]) = decimals else {
        return Ok((U256::ONE, U256::ONE));
    };
    let scale = |decimals| {
        let shift = 18u8
            .checked_sub(decimals)
            .ok_or(ProtocolError::InvalidParameters(
                "Maverick token decimals exceed native D18 precision",
            ))?;
        Ok::<_, ProtocolError>(U256::from(10u8).pow(U256::from(shift)))
    };
    match direction {
        SwapDirection::ZeroForOne => Ok((scale(a)?, scale(b)?)),
        SwapDirection::OneForZero => Ok((scale(b)?, scale(a)?)),
    }
}

/// Quotes a timed swap with the pinned protocol fee configuration.
///
/// # Errors
///
/// Returns validation, liquidity, or arithmetic errors from the bin walk.
pub fn quote_discrete_bin_with_fees(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    timing: LiquidityBookTiming,
    timestamp: u64,
    fees: BinProtocolFees,
) -> Result<DiscreteBinQuote, ProtocolError> {
    quote_discrete_bin_with_fees_mode(
        view,
        overlay,
        direction,
        amount_in,
        timing,
        timestamp,
        fees,
        DiscreteBinPostState::Capture,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "bin stepping state machine for Liquidity Book, Maverick and Infinity"
)]
pub(crate) fn quote_discrete_bin_with_fees_mode(
    view: &DiscreteBinPoolView<'_>,
    overlay: Option<&DiscreteBinOverlayState>,
    direction: SwapDirection,
    amount_in: U256,
    mut timing: LiquidityBookTiming,
    timestamp: u64,
    fees: BinProtocolFees,
    post_state_mode: DiscreteBinPostState,
) -> Result<DiscreteBinQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    validate_discrete_bin_view(view, fees)?;

    let mut active_id = overlay.map_or(view.active_id, |o| o.active_id);
    let mut vol_accum = overlay.map_or(view.vol_accum, |o| o.vol_accum);
    let reference = overlay
        .and_then(|state| state.lb_volatility)
        .or(view.lb_volatility);
    let mut lb_volatility = reference.unwrap_or(LiquidityBookVolatility {
        id_reference: active_id,
        volatility_reference: vol_accum,
        max_volatility_accumulator: u32::MAX,
    });
    let track_time = view.flavor == BinFlavor::LiquidityBook && timestamp != 0;
    if let Some(previous) = overlay.and_then(|state| state.time_of_last_update) {
        timing.time_of_last_update = previous;
    }
    if track_time {
        lb_volatility = timing.update_references(lb_volatility, active_id, vol_accum, timestamp)?;
    }
    let capture_post_state = matches!(post_state_mode, DiscreteBinPostState::Capture);
    let mut modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> = SmallVec::new();
    if capture_post_state && let Some(ov) = overlay {
        modified_bins.extend_from_slice(&ov.modified_bins);
    }
    let initial_overlay_len = modified_bins.len();
    let discard_overlay_bins: &[(i32, u128, u128)] = if capture_post_state {
        &[]
    } else {
        overlay.map_or(&[], |ov| ov.modified_bins.as_slice())
    };
    let incoming_overlay_len = if capture_post_state {
        initial_overlay_len
    } else {
        discard_overlay_bins.len()
    };
    let mut overlay_lookup = OverlayLookup::new(incoming_overlay_len);

    let native_maverick =
        view.flavor == BinFlavor::MaverickV1V2 && fees.maverick_v2_decimals.is_some();
    let (input_scale, output_scale) = maverick_scales(
        fees.maverick_v2_decimals.filter(|_| native_maverick),
        direction,
    )?;
    // Maverick's token A is the numerator of its price, so A-in moves to higher tick indices.
    let walk_direction = if native_maverick {
        match direction {
            SwapDirection::ZeroForOne => SwapDirection::OneForZero,
            SwapDirection::OneForZero => SwapDirection::ZeroForOne,
        }
    } else {
        direction
    };
    // Locate starting bin index in `view.bin_ids` relative to `active_id`.
    let mut cur_idx: Option<usize> = match walk_direction {
        SwapDirection::ZeroForOne => {
            // Selling X for Y: walk active_id and lower bins (descending).
            let pos = view.bin_ids.partition_point(|&id| id <= active_id);
            pos.checked_sub(1)
        }
        SwapDirection::OneForZero => {
            // Selling Y for X: walk active_id and higher bins (ascending).
            let pos = view.bin_ids.partition_point(|&id| id < active_id);
            if pos < view.bin_ids.len() {
                Some(pos)
            } else {
                None
            }
        }
    };

    let directional_lp_ppm = match direction {
        SwapDirection::ZeroForOne => view.fee_a_in_ppm,
        SwapDirection::OneForZero => view.fee_b_in_ppm,
    };
    let lb_fallback_ppm = if view.lb_volatility.is_some() {
        0
    } else {
        directional_lp_ppm
    };
    let (static_fee_wad, static_fee_recip) =
        resolve_static_fee(view, fees, directional_lp_ppm, lb_fallback_ppm)?;
    let mut lb_price_cache: Option<LbPriceCache> = None;
    let mut maverick_tick_sqrt_cache: Option<(i32, U256)> = None;
    let mut prev_bin_id: Option<i32> = None;

    let mut amount_remaining = amount_in
        .checked_mul(input_scale)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let mut total_out = U256::ZERO;
    let mut total_fee = U256::ZERO;
    let mut crossed_bins: u16 = 0;

    while !amount_remaining.is_zero() {
        let Some(idx) = cur_idx else {
            let boundary = match walk_direction {
                SwapDirection::ZeroForOne => view.bin_ids.first().copied().unwrap_or(active_id),
                SwapDirection::OneForZero => view.bin_ids.last().copied().unwrap_or(active_id),
            };
            return Err(ProtocolError::TickWindowExhausted {
                current_tick: active_id,
                boundary_tick: boundary,
            });
        };

        let bin_id = view
            .bin_ids
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin index out of bounds"))?;
        if let Some(prev_id) = prev_bin_id {
            let strictly_monotone = match walk_direction {
                SwapDirection::ZeroForOne => bin_id < prev_id,
                SwapDirection::OneForZero => bin_id > prev_id,
            };
            if !strictly_monotone {
                return Err(ProtocolError::InvalidParameters(
                    "DiscreteBin bin_ids must be strictly ascending",
                ));
            }
        }
        prev_bin_id = Some(bin_id);
        if bin_id != active_id {
            let steps = if native_maverick {
                u16::try_from(active_id.abs_diff(bin_id))
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
            } else {
                1
            };
            crossed_bins = crossed_bins
                .checked_add(steps)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            active_id = bin_id;
        }

        let base_res_x = view
            .reserve_x
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin reserve_x missing"))?;
        let base_res_y = view
            .reserve_y
            .get(idx)
            .copied()
            .ok_or(ProtocolError::InvalidParameters("bin reserve_y missing"))?;

        // Since `cur_idx` walks `bin_ids` strictly monotonically, a bin touched during this swap
        // is never revisited; only the incoming overlay prefix can contain a prior entry.
        let overlay_prefix = if capture_post_state {
            modified_bins.get(..initial_overlay_len).unwrap_or(&[])
        } else {
            discard_overlay_bins
        };
        let overlay_pos = overlay_lookup.find(overlay_prefix, bin_id, walk_direction);
        let (rx, ry) = overlay_pos
            .and_then(|pos| overlay_prefix.get(pos))
            .map_or((base_res_x, base_res_y), |&(_, mx, my)| (mx, my));

        let avail_out_u128 = match direction {
            SwapDirection::ZeroForOne => ry,
            SwapDirection::OneForZero => rx,
        };

        if avail_out_u128 == 0 {
            cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
            continue;
        }

        if view.flavor == BinFlavor::LiquidityBook {
            vol_accum = lb_volatility.at_bin(bin_id);
        }
        let fee_wad = if let Some(fee) = static_fee_wad {
            fee
        } else {
            let fee = lb_total_fee_wad(
                view.base_factor,
                view.bin_step,
                view.var_fee_ctl,
                vol_accum,
                lb_fallback_ppm,
            );
            if fee >= WAD {
                return Err(ProtocolError::InvalidParameters(
                    "DiscreteBin effective fee must be < 1e18",
                ));
            }
            fee
        };

        let curve = if native_maverick {
            BinCurve::maverick(
                view.bin_step,
                direction,
                walk_direction,
                (bin_id, rx, ry),
                &mut maverick_tick_sqrt_cache,
            )?
        } else if matches!(
            view.flavor,
            BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin
        ) {
            let (price, recip) = if let Some(cache) = lb_price_cache.as_mut() {
                cache.price_and_recip_x128(bin_id)?
            } else {
                let mut cache = LbPriceCache::new(view.bin_step)?;
                let pair = cache.price_and_recip_x128(bin_id)?;
                lb_price_cache = Some(cache);
                pair
            };
            BinCurve::ConstantSum { price, recip }
        } else {
            BinCurve::ConstantSum {
                price: bin_price_x128(view.flavor, bin_id, view.bin_step)?,
                recip: None,
            }
        };
        let (max_in_net, max_in_gross) =
            bin_capacity_gross(curve, avail_out_u128, direction, fee_wad, static_fee_recip)?;

        if amount_remaining >= max_in_gross {
            // Completely consume this bin's output reserve and advance to next bin.
            let bin_fee = max_in_gross.saturating_sub(max_in_net);
            let add_in_u128 = fees.reserve_credit(view.flavor, max_in_gross, bin_fee, fee_wad)?;
            let (post_x, post_y) = match direction {
                SwapDirection::ZeroForOne => (
                    rx.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    0u128,
                ),
                SwapDirection::OneForZero => (
                    0u128,
                    ry.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                ),
            };
            if capture_post_state {
                if let Some(slot) = overlay_pos.and_then(|pos| modified_bins.get_mut(pos)) {
                    slot.1 = post_x;
                    slot.2 = post_y;
                } else {
                    modified_bins.push((bin_id, post_x, post_y));
                }
            }

            amount_remaining = amount_remaining.saturating_sub(max_in_gross);
            total_out = total_out
                .checked_add(U256::from(avail_out_u128))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

            if !amount_remaining.is_zero() {
                cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
            }
        } else {
            // Partial fill inside this bin; terminates the swap loop.
            let bin_fee = mul_wad_up(amount_remaining, fee_wad)?;
            let net_in = amount_remaining
                .checked_sub(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;

            let out_u256 = curve
                .output(net_in, direction)?
                .min(U256::from(avail_out_u128));
            let add_in_u128 =
                fees.reserve_credit(view.flavor, amount_remaining, bin_fee, fee_wad)?;
            let out_u128 = u128::try_from(out_u256)
                .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

            let (post_x, post_y) = match direction {
                SwapDirection::ZeroForOne => (
                    rx.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                    ry.checked_sub(out_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
                ),
                SwapDirection::OneForZero => (
                    rx.checked_sub(out_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?,
                    ry.checked_add(add_in_u128)
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
                ),
            };
            if capture_post_state {
                if let Some(slot) = overlay_pos.and_then(|pos| modified_bins.get_mut(pos)) {
                    slot.1 = post_x;
                    slot.2 = post_y;
                } else {
                    modified_bins.push((bin_id, post_x, post_y));
                }
            }

            total_out = total_out
                .checked_add(out_u256)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            total_fee = total_fee
                .checked_add(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            amount_remaining = U256::ZERO;
        }
    }

    if view.flavor == BinFlavor::LiquidityBook && total_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Liquidity Book swap produced zero output",
        });
    }

    let estimated_gas = DISCRETE_BIN_BASE_GAS
        .saturating_add(u64::from(crossed_bins).saturating_mul(DISCRETE_BIN_PER_STEP_GAS));

    Ok(DiscreteBinQuote {
        amount_in,
        amount_out: total_out / output_scale,
        fee_paid: total_fee.div_ceil(input_scale),
        crossed_bins,
        estimated_gas,
        post_state: DiscreteBinOverlayState {
            active_id,
            vol_accum,
            lb_volatility: (reference.is_some() || track_time).then_some(lb_volatility),
            time_of_last_update: track_time.then_some(timestamp),
            modified_bins,
        },
    })
}

const fn advance_bin_idx(idx: usize, len: usize, direction: SwapDirection) -> Option<usize> {
    match direction {
        SwapDirection::ZeroForOne => idx.checked_sub(1),
        SwapDirection::OneForZero => {
            let next = idx.saturating_add(1);
            if next < len { Some(next) } else { None }
        }
    }
}

/// Read-only quote summary returned by [`PreparedDiscreteBin::quote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreparedDiscreteBinQuote {
    pub amount_in: U256,
    pub amount_out: U256,
    pub fee_paid: U256,
    pub crossed_bins: u16,
    pub estimated_gas: u64,
}

#[derive(Clone, Copy)]
struct DiscreteBinPrefixStep {
    cum_in_after: U256,
    cum_out_before: U256,
    cum_fee_before: U256,
    /// Q128.128 price for `ConstantSum` flavors (unused for native Maverick, which stores
    /// `(effective_in, effective_out)` in `PreparedDiscreteBin::maverick_curves`).
    price_x128: U256,
    avail_out_u128: u128,
    rx: u128,
    ry: u128,
    fee_wad_u64: u64,
    crossed_bins: u16,
}

#[derive(Clone, Copy)]
enum FrontierError {
    Exhausted {
        current_tick: i32,
        boundary_tick: i32,
    },
    InvalidParameters(&'static str),
    InsufficientLiquidity(&'static str),
    Math(KernelMathError),
}

impl FrontierError {
    const fn from_protocol(err: &ProtocolError) -> Self {
        match *err {
            ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick,
            } => Self::Exhausted {
                current_tick,
                boundary_tick,
            },
            ProtocolError::InvalidParameters(msg) => Self::InvalidParameters(msg),
            ProtocolError::InsufficientLiquidity { detail, .. } => {
                Self::InsufficientLiquidity(detail)
            }
            ProtocolError::Math(kerr) => Self::Math(kerr),
            _ => Self::InvalidParameters("discrete-bin frontier error"),
        }
    }

    const fn into_protocol(self) -> ProtocolError {
        match self {
            Self::Exhausted {
                current_tick,
                boundary_tick,
            } => ProtocolError::TickWindowExhausted {
                current_tick,
                boundary_tick,
            },
            Self::InvalidParameters(msg) => ProtocolError::InvalidParameters(msg),
            Self::InsufficientLiquidity(detail) => ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail,
            },
            Self::Math(kerr) => ProtocolError::Math(kerr),
        }
    }
}

#[derive(Clone, Copy)]
enum FrontierStop {
    Open,
    FullFillError(KernelMathError),
    OverflowsU256,
}

/// Lazily populated monotonic prefix-sum cache for read-only discrete-bin quotes
/// (`LiquidityBook`, `MaverickV1V2`, and `PancakeInfinityBin`), reducing `Q` repeated probes
/// across `K` bins from `O(Q * K)` to `O(K + Q log K)` with 0-wei bit-exact parity against
/// [`quote_discrete_bin_with_fees_mode`].
pub(crate) struct PreparedDiscreteBin<'a> {
    flavor: BinFlavor,
    bin_step: u16,
    base_factor: u16,
    var_fee_ctl: u32,
    lb_fallback_ppm: u32,
    direction: SwapDirection,
    walk_direction: SwapDirection,
    native_maverick: bool,
    input_scale: U256,
    output_scale: U256,
    fees: BinProtocolFees,
    static_fee_wad: Option<U256>,
    static_fee_recip: Option<Recip64>,
    lb_volatility: LiquidityBookVolatility,
    bin_ids: &'a [i32],
    reserve_x: &'a [u128],
    reserve_y: &'a [u128],
    overlay_bins: &'a [(i32, u128, u128)],
    overlay_lookup: OverlayLookup,
    lb_price_cache: Option<LbPriceCache>,
    maverick_tick_sqrt_cache: Option<(i32, U256)>,
    cur_idx: Option<usize>,
    active_id: i32,
    vol_accum: u32,
    prev_bin_id: Option<i32>,
    crossed_bins: u16,
    cum_in: U256,
    cum_out: U256,
    cum_fee: U256,
    steps: Vec<DiscreteBinPrefixStep>,
    maverick_curves: Vec<(U512, U512)>,
    frontier_err: Option<FrontierError>,
    stop: FrontierStop,
}

impl core::fmt::Debug for PreparedDiscreteBin<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedDiscreteBin")
            .field("flavor", &self.flavor)
            .field("active_id", &self.active_id)
            .field("cached_steps", &self.steps.len())
            .finish()
    }
}

impl<'a> PreparedDiscreteBin<'a> {
    pub(crate) fn prepare(
        view: &DiscreteBinPoolView<'a>,
        overlay: Option<&'a DiscreteBinOverlayState>,
        direction: SwapDirection,
        mut timing: LiquidityBookTiming,
        timestamp: u64,
        fees: BinProtocolFees,
    ) -> Result<Self, ProtocolError> {
        validate_discrete_bin_view(view, fees)?;
        let active_id = overlay.map_or(view.active_id, |o| o.active_id);
        let vol_accum = overlay.map_or(view.vol_accum, |o| o.vol_accum);
        let mut lb_volatility = overlay
            .and_then(|state| state.lb_volatility)
            .or(view.lb_volatility)
            .unwrap_or(LiquidityBookVolatility {
                id_reference: active_id,
                volatility_reference: vol_accum,
                max_volatility_accumulator: u32::MAX,
            });
        if let Some(previous) = overlay.and_then(|state| state.time_of_last_update) {
            timing.time_of_last_update = previous;
        }
        if view.flavor == BinFlavor::LiquidityBook && timestamp != 0 {
            lb_volatility =
                timing.update_references(lb_volatility, active_id, vol_accum, timestamp)?;
        }

        let overlay_bins: &'a [(i32, u128, u128)] =
            overlay.map_or(&[], |ov| ov.modified_bins.as_slice());
        let native_maverick =
            view.flavor == BinFlavor::MaverickV1V2 && fees.maverick_v2_decimals.is_some();
        let (input_scale, output_scale) = maverick_scales(
            fees.maverick_v2_decimals.filter(|_| native_maverick),
            direction,
        )?;
        let walk_direction = if native_maverick {
            match direction {
                SwapDirection::ZeroForOne => SwapDirection::OneForZero,
                SwapDirection::OneForZero => SwapDirection::ZeroForOne,
            }
        } else {
            direction
        };
        let cur_idx = match walk_direction {
            SwapDirection::ZeroForOne => view
                .bin_ids
                .partition_point(|&id| id <= active_id)
                .checked_sub(1),
            SwapDirection::OneForZero => {
                let pos = view.bin_ids.partition_point(|&id| id < active_id);
                (pos < view.bin_ids.len()).then_some(pos)
            }
        };

        let directional_lp_ppm = match direction {
            SwapDirection::ZeroForOne => view.fee_a_in_ppm,
            SwapDirection::OneForZero => view.fee_b_in_ppm,
        };
        let lb_fallback_ppm = if view.lb_volatility.is_some() {
            0
        } else {
            directional_lp_ppm
        };
        let (static_fee_wad, static_fee_recip) =
            resolve_static_fee(view, fees, directional_lp_ppm, lb_fallback_ppm)?;

        Ok(Self {
            flavor: view.flavor,
            bin_step: view.bin_step,
            base_factor: view.base_factor,
            var_fee_ctl: view.var_fee_ctl,
            lb_fallback_ppm,
            direction,
            walk_direction,
            native_maverick,
            input_scale,
            output_scale,
            fees,
            static_fee_wad,
            static_fee_recip,
            lb_volatility,
            bin_ids: view.bin_ids,
            reserve_x: view.reserve_x,
            reserve_y: view.reserve_y,
            overlay_bins,
            overlay_lookup: OverlayLookup::new(overlay_bins.len()),
            lb_price_cache: None,
            maverick_tick_sqrt_cache: None,
            cur_idx,
            active_id,
            vol_accum,
            prev_bin_id: None,
            crossed_bins: 0,
            cum_in: U256::ZERO,
            cum_out: U256::ZERO,
            cum_fee: U256::ZERO,
            steps: Vec::new(),
            maverick_curves: Vec::new(),
            frontier_err: None,
            stop: FrontierStop::Open,
        })
    }

    const fn record_err(&mut self, err: ProtocolError) -> ProtocolError {
        self.frontier_err = Some(FrontierError::from_protocol(&err));
        err
    }

    fn bin_fee_and_curve(
        &mut self,
        bin_id: i32,
        rx: u128,
        ry: u128,
    ) -> Result<(U256, BinCurve), ProtocolError> {
        if self.flavor == BinFlavor::LiquidityBook {
            self.vol_accum = self.lb_volatility.at_bin(bin_id);
        }
        let fee_wad = if let Some(fee) = self.static_fee_wad {
            fee
        } else {
            let fee = lb_total_fee_wad(
                self.base_factor,
                self.bin_step,
                self.var_fee_ctl,
                self.vol_accum,
                self.lb_fallback_ppm,
            );
            if fee >= WAD {
                return Err(ProtocolError::InvalidParameters(
                    "DiscreteBin effective fee must be < 1e18",
                ));
            }
            fee
        };
        let curve = if self.native_maverick {
            BinCurve::maverick(
                self.bin_step,
                self.direction,
                self.walk_direction,
                (bin_id, rx, ry),
                &mut self.maverick_tick_sqrt_cache,
            )?
        } else if matches!(
            self.flavor,
            BinFlavor::LiquidityBook | BinFlavor::PancakeInfinityBin
        ) {
            let (price, recip) = if let Some(cache) = self.lb_price_cache.as_mut() {
                cache.price_and_recip_x128(bin_id)?
            } else {
                let mut cache = LbPriceCache::new(self.bin_step)?;
                let pair = cache.price_and_recip_x128(bin_id)?;
                self.lb_price_cache = Some(cache);
                pair
            };
            BinCurve::ConstantSum { price, recip }
        } else {
            BinCurve::ConstantSum {
                price: bin_price_x128(self.flavor, bin_id, self.bin_step)?,
                recip: None,
            }
        };
        Ok((fee_wad, curve))
    }

    fn next_nonempty_bin(&mut self) -> Result<(usize, i32, u128, u128, u128), ProtocolError> {
        loop {
            let Some(idx) = self.cur_idx else {
                let boundary = match self.walk_direction {
                    SwapDirection::ZeroForOne => {
                        self.bin_ids.first().copied().unwrap_or(self.active_id)
                    }
                    SwapDirection::OneForZero => {
                        self.bin_ids.last().copied().unwrap_or(self.active_id)
                    }
                };
                return Err(self.record_err(ProtocolError::TickWindowExhausted {
                    current_tick: self.active_id,
                    boundary_tick: boundary,
                }));
            };
            let Some(&bin_id) = self.bin_ids.get(idx) else {
                return Err(
                    self.record_err(ProtocolError::InvalidParameters("bin index out of bounds"))
                );
            };
            if let Some(prev_id) = self.prev_bin_id {
                let strictly_monotone = match self.walk_direction {
                    SwapDirection::ZeroForOne => bin_id < prev_id,
                    SwapDirection::OneForZero => bin_id > prev_id,
                };
                if !strictly_monotone {
                    return Err(self.record_err(ProtocolError::InvalidParameters(
                        "DiscreteBin bin_ids must be strictly ascending",
                    )));
                }
            }
            self.prev_bin_id = Some(bin_id);
            if bin_id != self.active_id {
                let steps = if self.native_maverick {
                    match u16::try_from(self.active_id.abs_diff(bin_id)) {
                        Ok(s) => s,
                        Err(_) => {
                            return Err(
                                self.record_err(ProtocolError::Math(KernelMathError::Overflow))
                            );
                        }
                    }
                } else {
                    1
                };
                let Some(next_crossed) = self.crossed_bins.checked_add(steps) else {
                    return Err(self.record_err(ProtocolError::Math(KernelMathError::Overflow)));
                };
                self.crossed_bins = next_crossed;
                self.active_id = bin_id;
            }

            let (Some(&base_res_x), Some(&base_res_y)) =
                (self.reserve_x.get(idx), self.reserve_y.get(idx))
            else {
                return Err(
                    self.record_err(ProtocolError::InvalidParameters("bin reserve missing"))
                );
            };
            let overlay_pos =
                self.overlay_lookup
                    .find(self.overlay_bins, bin_id, self.walk_direction);
            let (rx, ry) = overlay_pos
                .and_then(|pos| self.overlay_bins.get(pos))
                .map_or((base_res_x, base_res_y), |&(_, mx, my)| (mx, my));
            let avail_out_u128 = match self.direction {
                SwapDirection::ZeroForOne => ry,
                SwapDirection::OneForZero => rx,
            };
            if avail_out_u128 == 0 {
                self.cur_idx = advance_bin_idx(idx, self.bin_ids.len(), self.walk_direction);
                continue;
            }
            return Ok((idx, bin_id, rx, ry, avail_out_u128));
        }
    }

    fn advance_one_bin(&mut self) -> Result<(), ProtocolError> {
        if let Some(err) = self.frontier_err {
            return Err(err.into_protocol());
        }
        let (idx, bin_id, rx, ry, avail_out_u128) = self.next_nonempty_bin()?;
        let (fee_wad, curve) = match self.bin_fee_and_curve(bin_id, rx, ry) {
            Ok(pair) => pair,
            Err(err) => return Err(self.record_err(err)),
        };
        let (max_in_net, max_in_gross) = match bin_capacity_gross(
            curve,
            avail_out_u128,
            self.direction,
            fee_wad,
            self.static_fee_recip,
        ) {
            Ok(pair) => pair,
            Err(err) => return Err(self.record_err(err)),
        };
        let bin_fee = max_in_gross.saturating_sub(max_in_net);
        let full_fill = self
            .fees
            .reserve_credit(self.flavor, max_in_gross, bin_fee, fee_wad)
            .map_err(|err| match err {
                ProtocolError::Math(kerr) => kerr,
                _ => KernelMathError::Overflow,
            })
            .and_then(|add_in_u128| {
                let ok = match self.direction {
                    SwapDirection::ZeroForOne => rx.checked_add(add_in_u128),
                    SwapDirection::OneForZero => ry.checked_add(add_in_u128),
                };
                if ok.is_none() {
                    return Err(KernelMathError::Overflow);
                }
                let next_out = self
                    .cum_out
                    .checked_add(U256::from(avail_out_u128))
                    .ok_or(KernelMathError::Overflow)?;
                let next_fee = self
                    .cum_fee
                    .checked_add(bin_fee)
                    .ok_or(KernelMathError::Overflow)?;
                Ok((next_out, next_fee))
            });

        let price_x128 = match curve {
            BinCurve::ConstantSum { price, .. } => price,
            BinCurve::Maverick {
                effective_in,
                effective_out,
            } => {
                self.maverick_curves.push((effective_in, effective_out));
                U256::ZERO
            }
        };
        let fee_wad_u64 = u64::try_from(fee_wad).unwrap_or(WAD_U64);
        let next_in_opt = self.cum_in.checked_add(max_in_gross);
        self.steps.push(DiscreteBinPrefixStep {
            cum_in_after: next_in_opt.unwrap_or(U256::MAX),
            cum_out_before: self.cum_out,
            cum_fee_before: self.cum_fee,
            price_x128,
            avail_out_u128,
            rx,
            ry,
            fee_wad_u64,
            crossed_bins: self.crossed_bins,
        });
        match (next_in_opt, full_fill) {
            (Some(next_in), Ok((next_out, next_fee))) => {
                self.cum_in = next_in;
                self.cum_out = next_out;
                self.cum_fee = next_fee;
                self.cur_idx = advance_bin_idx(idx, self.bin_ids.len(), self.walk_direction);
            }
            (None, _) => {
                self.stop = FrontierStop::OverflowsU256;
            }
            (Some(_), Err(kerr)) => {
                self.stop = FrontierStop::FullFillError(kerr);
            }
        }
        Ok(())
    }

    fn eval_partial_step(
        &self,
        pos: usize,
        step: &DiscreteBinPrefixStep,
        rem: U256,
    ) -> Result<(U256, U256), ProtocolError> {
        let fee_wad = U256::from(step.fee_wad_u64);
        let bin_fee = mul_wad_up(rem, fee_wad)?;
        let net_in = rem
            .checked_sub(bin_fee)
            .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
        let curve = if self.native_maverick {
            let &(effective_in, effective_out) =
                self.maverick_curves
                    .get(pos)
                    .ok_or(ProtocolError::InvalidParameters(
                        "missing Maverick bin curve",
                    ))?;
            BinCurve::Maverick {
                effective_in,
                effective_out,
            }
        } else {
            BinCurve::ConstantSum {
                price: step.price_x128,
                recip: None,
            }
        };
        let out_u256 = curve
            .output(net_in, self.direction)?
            .min(U256::from(step.avail_out_u128));
        let add_in_u128 = self
            .fees
            .reserve_credit(self.flavor, rem, bin_fee, fee_wad)?;
        let out_u128 =
            u128::try_from(out_u256).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
        match self.direction {
            SwapDirection::ZeroForOne => {
                let _ = step
                    .rx
                    .checked_add(add_in_u128)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                let _ = step
                    .ry
                    .checked_sub(out_u128)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            }
            SwapDirection::OneForZero => {
                let _ = step
                    .rx
                    .checked_sub(out_u128)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                let _ = step
                    .ry
                    .checked_add(add_in_u128)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            }
        }
        Ok((
            step.cum_out_before
                .checked_add(out_u256)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
            step.cum_fee_before
                .checked_add(bin_fee)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?,
        ))
    }

    pub(crate) fn quote(
        &mut self,
        amount_in: U256,
    ) -> Result<PreparedDiscreteBinQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let scaled_in = if self.input_scale == U256::ONE {
            amount_in
        } else {
            amount_in
                .checked_mul(self.input_scale)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?
        };
        while matches!(self.stop, FrontierStop::Open)
            && self.steps.last().is_none_or(|s| scaled_in > s.cum_in_after)
        {
            self.advance_one_bin()?;
        }

        let last_idx = self.steps.len().saturating_sub(1);
        let pos = if !matches!(self.stop, FrontierStop::Open)
            && self
                .steps
                .last()
                .is_some_and(|s| scaled_in >= s.cum_in_after)
        {
            last_idx
        } else {
            self.steps.partition_point(|s| s.cum_in_after < scaled_in)
        };
        let step = self.steps.get(pos).ok_or(ProtocolError::InvalidParameters(
            "missing discrete-bin step",
        ))?;
        let is_full_fill = scaled_in >= step.cum_in_after
            && !(pos == last_idx && matches!(self.stop, FrontierStop::OverflowsU256));
        let (total_out, total_fee) = if is_full_fill {
            if let Some(next_step) = self.steps.get(pos.saturating_add(1)) {
                (next_step.cum_out_before, next_step.cum_fee_before)
            } else if let FrontierStop::FullFillError(kerr) = self.stop {
                return Err(ProtocolError::Math(kerr));
            } else {
                (self.cum_out, self.cum_fee)
            }
        } else {
            let cum_in_before = pos
                .checked_sub(1)
                .and_then(|p| self.steps.get(p))
                .map_or(U256::ZERO, |s| s.cum_in_after);
            self.eval_partial_step(pos, step, scaled_in.saturating_sub(cum_in_before))?
        };

        if self.flavor == BinFlavor::LiquidityBook && total_out.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Liquidity Book swap produced zero output",
            });
        }
        let estimated_gas = DISCRETE_BIN_BASE_GAS
            .saturating_add(u64::from(step.crossed_bins).saturating_mul(DISCRETE_BIN_PER_STEP_GAS));
        Ok(PreparedDiscreteBinQuote {
            amount_in,
            amount_out: if self.output_scale == U256::ONE {
                total_out
            } else {
                total_out / self.output_scale
            },
            fee_paid: if self.input_scale == U256::ONE {
                total_fee
            } else {
                total_fee.div_ceil(self.input_scale)
            },
            crossed_bins: step.crossed_bins,
            estimated_gas,
        })
    }
}

fn bin_capacity_gross(
    curve: BinCurve,
    avail_out_u128: u128,
    direction: SwapDirection,
    fee_wad: U256,
    static_fee_recip: Option<Recip64>,
) -> Result<(U256, U256), ProtocolError> {
    match curve.capacity_u256(avail_out_u128, direction)? {
        Ok(net_u256) => {
            let gross = if let Some(recip) = static_fee_recip {
                recip.mul_wad_div_ceil(net_u256)?
            } else {
                let fee_comp_u64 =
                    WAD_U64.saturating_sub(u64::try_from(fee_wad).unwrap_or(WAD_U64));
                mul_wad_div_ceil_dynamic(net_u256, fee_comp_u64)?
            };
            Ok((net_u256, gross))
        }
        Err(net_512) => {
            let fee_complement = WAD_U512.saturating_sub(u256_to_u512(fee_wad));
            let gross_512 = mul_div_u512(net_512, WAD_U512, fee_complement, Rounding::Up)?;
            Ok((u512_to_u256(net_512)?, u512_to_u256(gross_512)?))
        }
    }
}

const fn validate_discrete_bin_view(
    view: &DiscreteBinPoolView<'_>,
    fees: BinProtocolFees,
) -> Result<(), ProtocolError> {
    if view.bin_ids.len() != view.reserve_x.len() || view.bin_ids.len() != view.reserve_y.len() {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin page slice lengths disagree",
        ));
    }
    if view.bin_ids.is_empty() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "discrete-bin pool has no hydrated bins",
        });
    }
    if view.fee_a_in_ppm >= 1_000_000 || view.fee_b_in_ppm >= 1_000_000 {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin directional fee_ppm must be < 1_000_000",
        ));
    }
    if fees.protocol_share_bps > 10_000 {
        return Err(ProtocolError::InvalidParameters(
            "bin protocol share exceeds 10_000 bps",
        ));
    }
    Ok(())
}

fn resolve_static_fee(
    view: &DiscreteBinPoolView<'_>,
    fees: BinProtocolFees,
    directional_lp_ppm: u32,
    lb_fallback_ppm: u32,
) -> Result<(Option<U256>, Option<Recip64>), ProtocolError> {
    let static_fee_wad = match view.flavor {
        BinFlavor::LiquidityBook if view.var_fee_ctl == 0 => Some(lb_total_fee_wad(
            view.base_factor,
            view.bin_step,
            0,
            0,
            lb_fallback_ppm,
        )),
        BinFlavor::LiquidityBook => None,
        BinFlavor::MaverickV1V2 => {
            Some(U256::from(directional_lp_ppm) * U256::from(1_000_000_000_000u64))
        }
        BinFlavor::PancakeInfinityBin => {
            let ppm = composite_swap_fee_ppm(fees.protocol_fee_ppm, directional_lp_ppm)?;
            Some(U256::from(ppm) * U256::from(1_000_000_000_000u64))
        }
    };
    if let Some(fee_wad) = static_fee_wad
        && fee_wad >= WAD
    {
        return Err(ProtocolError::InvalidParameters(
            "DiscreteBin effective fee must be < 1e18",
        ));
    }
    let static_fee_recip = static_fee_wad.and_then(|fee_wad| {
        let fee_u64 = u64::try_from(fee_wad).ok()?;
        Some(Recip64::new(WAD_U64.checked_sub(fee_u64)?))
    });
    Ok((static_fee_wad, static_fee_recip))
}

#[cfg(test)]
mod fee_tests {
    use super::*;

    #[test]
    fn liquidity_book_protocol_share_reduces_reserve_credit_for_both_fills() {
        let ids = [LB_ID_OFFSET - 1, LB_ID_OFFSET];
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 1,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 10_000,
            fee_b_in_ppm: 10_000,
            bin_ids: &ids,
            reserve_x: &[0, 0],
            reserve_y: &[20_000, 10_000],
        };
        let input = U256::from(20_000u32);
        let quote = |share| {
            quote_discrete_bin_with_fees(
                &view,
                None,
                SwapDirection::ZeroForOne,
                input,
                LiquidityBookTiming::default(),
                0,
                BinProtocolFees {
                    protocol_share_bps: share,
                    ..BinProtocolFees::default()
                },
            )
            .unwrap()
        };
        let gross = quote(0);
        let split = quote(2_000);
        assert_eq!(gross.amount_out, split.amount_out);
        assert_eq!(gross.fee_paid, split.fee_paid);
        assert_eq!(split.crossed_bins, 1);
        assert_eq!(gross.post_state.modified_bins.len(), 2);
        let credits: Vec<_> = split
            .post_state
            .modified_bins
            .iter()
            .map(|&(id, reserve, _)| (id, reserve))
            .collect();
        assert!(credits.contains(&(LB_ID_OFFSET, 10_082)));
        assert!(credits.contains(&(LB_ID_OFFSET - 1, 9_879)));
    }

    #[test]
    fn maverick_v2_prices_within_the_tick_and_counts_empty_ticks() {
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::MaverickV1V2,
            active_id: 0,
            bin_step: 100,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &[0, 1, 2],
            reserve_x: &[0, 0, 0],
            reserve_y: &[0, 0, 1_000_000_000_000_000_000],
        };
        let q = quote_discrete_bin_with_fees(
            &view,
            None,
            SwapDirection::ZeroForOne,
            U256::from(100_000_000_000_000_000u64),
            LiquidityBookTiming::default(),
            0,
            BinProtocolFees {
                maverick_v2_decimals: Some([18, 18]),
                ..BinProtocolFees::default()
            },
        )
        .unwrap();
        assert_eq!(q.crossed_bins, 2);
        assert_eq!(q.post_state.active_id, 2);
        assert!(q.amount_out < q.amount_in);
        assert!(q.amount_out > U256::from(97_000_000_000_000_000u64));
    }

    fn ref_lb_price_from_id_x128(bin_id: i32, bin_step: u16) -> U256 {
        let exponent = bin_id - LB_ID_OFFSET;
        let q128 = U256::ONE << 128usize;
        if exponent == 0 {
            return q128;
        }
        let mut remaining = exponent.unsigned_abs();
        let base = q128 + ((U256::from(bin_step) << 128usize) / U256::from(10_000u64));
        let mut squared = U256::MAX / base;
        let mut result = q128;
        while remaining > 0 {
            if remaining & 1 != 0 {
                result = (result * squared) >> 128usize;
            }
            squared = (squared * squared) >> 128usize;
            remaining >>= 1;
        }
        if exponent > 0 {
            U256::MAX / result
        } else {
            result
        }
    }

    fn ref_lb_total_fee_wad_u512(
        base_factor: u16,
        bin_step: u16,
        var_fee_ctl: u32,
        vol_accum: u32,
        fallback_fee_ppm: u32,
    ) -> U256 {
        let base_fee = u128::from(base_factor)
            .saturating_mul(u128::from(bin_step))
            .saturating_mul(10_000_000_000u128);
        let prod = u128::from(vol_accum).saturating_mul(u128::from(bin_step));
        let var_fee = if var_fee_ctl > 0 && prod > 0 {
            let prod_sq = U512::from(prod).saturating_mul(U512::from(prod));
            let raw = prod_sq.saturating_mul(U512::from(var_fee_ctl));
            let q = crate::math::fixed::div_ceil_u512(raw, U512::from(100u64))
                .unwrap_or_else(|_| U512::from(LB_MAX_FEE_WAD));
            u512_to_u256(q).unwrap_or_else(|_| U256::from(LB_MAX_FEE_WAD))
        } else {
            U256::ZERO
        };
        let lb_sum = U256::from(base_fee).saturating_add(var_fee);
        let fallback_wad =
            U256::from(u128::from(fallback_fee_ppm).saturating_mul(1_000_000_000_000));
        lb_sum.max(fallback_wad).min(U256::from(LB_MAX_FEE_WAD))
    }

    #[test]
    fn lb_price_cache_and_u128_fee_match_reference_bit_for_bit() {
        for bin_step in [1u16, 10, 15, 25, 100, 1_000, 10_000] {
            let mut cache = LbPriceCache::new(bin_step).unwrap();
            for offset in [-100i32, -37, -15, -2, -1, 0, 1, 2, 15, 37, 100] {
                let id = LB_ID_OFFSET + offset;
                let expected = ref_lb_price_from_id_x128(id, bin_step);
                assert_eq!(
                    lb_price_from_id_x128(id, bin_step).unwrap(),
                    expected,
                    "lb_price_from_id_x128 mismatch for step={bin_step} offset={offset}"
                );
                assert_eq!(
                    cache.price_x128(id).unwrap(),
                    expected,
                    "LbPriceCache mismatch for step={bin_step} offset={offset}"
                );
            }
        }
        // Extreme u128 overflow case in lb_total_fee_wad must saturate to LB_MAX_FEE_WAD identically.
        assert_eq!(
            lb_total_fee_wad(5_000, 100, u32::MAX, u32::MAX, 0),
            ref_lb_total_fee_wad_u512(5_000, 100, u32::MAX, u32::MAX, 0)
        );
    }

    /// Uncached reference implementation (full linear scan on `modified_bins` + uncached Maverick
    /// tick square-root boundary math) proving 0-wei bit-exact parity.
    #[expect(
        clippy::too_many_lines,
        reason = "self-contained uncached reference implementation mirroring bin-stepping math"
    )]
    fn ref_quote_discrete_bin_uncached(
        view: &DiscreteBinPoolView<'_>,
        overlay: Option<&DiscreteBinOverlayState>,
        direction: SwapDirection,
        amount_in: U256,
        fees: BinProtocolFees,
    ) -> Result<DiscreteBinQuote, ProtocolError> {
        let mut active_id = overlay.map_or(view.active_id, |o| o.active_id);
        let mut vol_accum = overlay.map_or(view.vol_accum, |o| o.vol_accum);
        let reference = overlay
            .and_then(|state| state.lb_volatility)
            .or(view.lb_volatility);
        let lb_volatility = reference.unwrap_or(LiquidityBookVolatility {
            id_reference: active_id,
            volatility_reference: vol_accum,
            max_volatility_accumulator: u32::MAX,
        });
        let mut modified_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> =
            SmallVec::new();
        if let Some(ov) = overlay {
            modified_bins.extend_from_slice(&ov.modified_bins);
        }
        let native_maverick =
            view.flavor == BinFlavor::MaverickV1V2 && fees.maverick_v2_decimals.is_some();
        let (input_scale, output_scale) = maverick_scales(
            fees.maverick_v2_decimals.filter(|_| native_maverick),
            direction,
        )?;
        let walk_direction = if native_maverick {
            match direction {
                SwapDirection::ZeroForOne => SwapDirection::OneForZero,
                SwapDirection::OneForZero => SwapDirection::ZeroForOne,
            }
        } else {
            direction
        };
        let mut cur_idx: Option<usize> = match walk_direction {
            SwapDirection::ZeroForOne => view
                .bin_ids
                .partition_point(|&id| id <= active_id)
                .checked_sub(1),
            SwapDirection::OneForZero => {
                let pos = view.bin_ids.partition_point(|&id| id < active_id);
                (pos < view.bin_ids.len()).then_some(pos)
            }
        };
        let directional_lp_ppm = match direction {
            SwapDirection::ZeroForOne => view.fee_a_in_ppm,
            SwapDirection::OneForZero => view.fee_b_in_ppm,
        };
        let lb_fallback_ppm = if view.lb_volatility.is_some() {
            0
        } else {
            directional_lp_ppm
        };
        let mut amount_remaining = amount_in
            .checked_mul(input_scale)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let mut total_out = U256::ZERO;
        let mut total_fee = U256::ZERO;
        let mut crossed_bins: u16 = 0;

        while !amount_remaining.is_zero() {
            let idx = cur_idx.ok_or(ProtocolError::TickWindowExhausted {
                current_tick: active_id,
                boundary_tick: active_id,
            })?;
            let bin_id = view
                .bin_ids
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("bin index out of bounds"))?;
            if bin_id != active_id {
                let steps = if native_maverick {
                    u16::try_from(active_id.abs_diff(bin_id))
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?
                } else {
                    1
                };
                crossed_bins += steps;
                active_id = bin_id;
            }
            let base_x = view
                .reserve_x
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("reserve_x out of bounds"))?;
            let base_y = view
                .reserve_y
                .get(idx)
                .copied()
                .ok_or(ProtocolError::InvalidParameters("reserve_y out of bounds"))?;
            let (rx, ry) = modified_bins
                .iter()
                .find(|&&(id, _, _)| id == bin_id)
                .map_or((base_x, base_y), |&(_, x, y)| (x, y));
            let avail_out_u128 = match direction {
                SwapDirection::ZeroForOne => ry,
                SwapDirection::OneForZero => rx,
            };
            if avail_out_u128 == 0 {
                cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
                continue;
            }
            if view.flavor == BinFlavor::LiquidityBook {
                vol_accum = lb_volatility.at_bin(bin_id);
            }
            let fee_wad = match view.flavor {
                BinFlavor::LiquidityBook => lb_total_fee_wad(
                    view.base_factor,
                    view.bin_step,
                    view.var_fee_ctl,
                    vol_accum,
                    lb_fallback_ppm,
                ),
                BinFlavor::MaverickV1V2 => {
                    U256::from(directional_lp_ppm) * U256::from(1_000_000_000_000u64)
                }
                BinFlavor::PancakeInfinityBin => {
                    let ppm = composite_swap_fee_ppm(fees.protocol_fee_ppm, directional_lp_ppm)?;
                    U256::from(ppm) * U256::from(1_000_000_000_000u64)
                }
            };
            let (maverick_curve, cs_price_512) = if native_maverick {
                let mut no_cache = None;
                (
                    Some(BinCurve::maverick(
                        view.bin_step,
                        direction,
                        walk_direction,
                        (bin_id, rx, ry),
                        &mut no_cache,
                    )?),
                    U512::ZERO,
                )
            } else {
                (
                    None,
                    u256_to_u512(bin_price_x128(view.flavor, bin_id, view.bin_step)?),
                )
            };
            let max_in_net_512 = if let Some(curve) = maverick_curve {
                match curve.capacity_u256(avail_out_u128, direction)? {
                    Ok(u) => u256_to_u512(u),
                    Err(u512) => u512,
                }
            } else {
                match direction {
                    SwapDirection::ZeroForOne => mul_div_u512(
                        U512::from(avail_out_u128),
                        Q128_U512,
                        cs_price_512,
                        Rounding::Up,
                    )?,
                    SwapDirection::OneForZero => mul_div_u512(
                        U512::from(avail_out_u128),
                        cs_price_512,
                        Q128_U512,
                        Rounding::Up,
                    )?,
                }
            };
            let fee_complement = WAD_U512.saturating_sub(u256_to_u512(fee_wad));
            let max_in_gross_512 =
                mul_div_u512(max_in_net_512, WAD_U512, fee_complement, Rounding::Up)?;
            let max_in_gross = u512_to_u256(max_in_gross_512)?;
            let upsert = |bins: &mut SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]>,
                          id: i32,
                          px: u128,
                          py: u128| {
                if let Some(slot) = bins.iter_mut().find(|(k, _, _)| *k == id) {
                    slot.1 = px;
                    slot.2 = py;
                } else {
                    bins.push((id, px, py));
                }
            };
            if amount_remaining >= max_in_gross {
                let max_in_net = u512_to_u256(max_in_net_512)?;
                let bin_fee = max_in_gross.saturating_sub(max_in_net);
                let add_in = fees.reserve_credit(view.flavor, max_in_gross, bin_fee, fee_wad)?;
                let (px, py) = match direction {
                    SwapDirection::ZeroForOne => (rx + add_in, 0),
                    SwapDirection::OneForZero => (0, ry + add_in),
                };
                upsert(&mut modified_bins, bin_id, px, py);
                amount_remaining -= max_in_gross;
                total_out += U256::from(avail_out_u128);
                total_fee += bin_fee;
                if !amount_remaining.is_zero() {
                    cur_idx = advance_bin_idx(idx, view.bin_ids.len(), walk_direction);
                }
            } else {
                let bin_fee = mul_wad_up(amount_remaining, fee_wad)?;
                let net_in = amount_remaining - bin_fee;
                let out_raw = if let Some(curve) = maverick_curve {
                    curve.output(net_in, direction)?
                } else {
                    let out_512 = match direction {
                        SwapDirection::ZeroForOne => crate::math::fixed::mul_shr_u512(
                            u256_to_u512(net_in),
                            cs_price_512,
                            128,
                            Rounding::Down,
                        )?,
                        SwapDirection::OneForZero => mul_div_u512(
                            u256_to_u512(net_in),
                            Q128_U512,
                            cs_price_512,
                            Rounding::Down,
                        )?,
                    };
                    u512_to_u256(out_512)?
                };
                let out_u256 = out_raw.min(U256::from(avail_out_u128));
                let add_in =
                    fees.reserve_credit(view.flavor, amount_remaining, bin_fee, fee_wad)?;
                let out_u128 = u128::try_from(out_u256)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                let (px, py) = match direction {
                    SwapDirection::ZeroForOne => (rx + add_in, ry - out_u128),
                    SwapDirection::OneForZero => (rx - out_u128, ry + add_in),
                };
                upsert(&mut modified_bins, bin_id, px, py);
                total_out += out_u256;
                total_fee += bin_fee;
                amount_remaining = U256::ZERO;
            }
        }
        Ok(DiscreteBinQuote {
            amount_in,
            amount_out: total_out / output_scale,
            fee_paid: total_fee.div_ceil(input_scale),
            crossed_bins,
            estimated_gas: DISCRETE_BIN_BASE_GAS
                + u64::from(crossed_bins) * DISCRETE_BIN_PER_STEP_GAS,
            post_state: DiscreteBinOverlayState {
                active_id,
                vol_accum,
                lb_volatility: reference.map(|_| lb_volatility),
                time_of_last_update: None,
                modified_bins,
            },
        })
    }

    fn assert_capture_and_discard_match_ref(
        label: &str,
        view: &DiscreteBinPoolView<'_>,
        overlay: Option<&DiscreteBinOverlayState>,
        direction: SwapDirection,
        amount_in: U256,
        fees: BinProtocolFees,
    ) -> DiscreteBinQuote {
        let cap = quote_discrete_bin_with_fees(
            view,
            overlay,
            direction,
            amount_in,
            LiquidityBookTiming::default(),
            0,
            fees,
        )
        .unwrap();
        let expected =
            ref_quote_discrete_bin_uncached(view, overlay, direction, amount_in, fees).unwrap();
        assert_eq!(cap, expected, "{label}: Capture must match reference");
        let dis = quote_discrete_bin_with_fees_mode(
            view,
            overlay,
            direction,
            amount_in,
            LiquidityBookTiming::default(),
            0,
            fees,
            DiscreteBinPostState::Discard,
        )
        .unwrap();
        assert_eq!(
            dis.amount_out, cap.amount_out,
            "{label}: Discard amount_out"
        );
        assert_eq!(dis.fee_paid, cap.fee_paid, "{label}: Discard fee_paid");
        assert_eq!(
            dis.crossed_bins, cap.crossed_bins,
            "{label}: Discard crossed_bins"
        );
        assert_eq!(
            dis.post_state.active_id, cap.post_state.active_id,
            "{label}: Discard active_id"
        );
        assert!(
            dis.post_state.modified_bins.is_empty(),
            "{label}: Discard must not populate modified_bins"
        );
        cap
    }

    #[test]
    fn discrete_bin_prefix_scan_and_discard_match_reference_fresh_and_multi_swap() {
        let ids: Vec<i32> = (0..120usize)
            .map(|i| LB_ID_OFFSET - 60 + i32::try_from(i).unwrap())
            .collect();
        let rx: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id >= LB_ID_OFFSET {
                    10u128.pow(18)
                } else {
                    0
                }
            })
            .collect();
        let ry: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id <= LB_ID_OFFSET {
                    10u128.pow(18)
                } else {
                    0
                }
            })
            .collect();
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 1,
            base_factor: 2_000,
            var_fee_ctl: 10_000,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &ids,
            reserve_x: &rx,
            reserve_y: &ry,
        };
        let fees = BinProtocolFees::default();

        // Leg 1 (fresh) -> Leg 2 (reverse over all modified + new base bins) -> Leg 3 (re-cross).
        let q1 = assert_capture_and_discard_match_ref(
            "lb leg 1",
            &view,
            None,
            SwapDirection::ZeroForOne,
            U256::from(25_500_000_000_000_000_000u128),
            fees,
        );
        let q2 = assert_capture_and_discard_match_ref(
            "lb leg 2",
            &view,
            Some(&q1.post_state),
            SwapDirection::OneForZero,
            U256::from(45_700_000_000_000_000_000u128),
            fees,
        );
        let _q3 = assert_capture_and_discard_match_ref(
            "lb leg 3",
            &view,
            Some(&q2.post_state),
            SwapDirection::ZeroForOne,
            U256::from(30_100_000_000_000_000_000u128),
            fees,
        );

        // Duplicate bin IDs must fail closed rather than double-spending a bin.
        let dup_view = DiscreteBinPoolView {
            bin_ids: &[LB_ID_OFFSET - 1, LB_ID_OFFSET, LB_ID_OFFSET],
            reserve_x: &[0, 0, 0],
            reserve_y: &[1_000_000, 1_000_000, 1_000_000],
            ..view
        };
        assert!(
            quote_discrete_bin_with_fees(
                &dup_view,
                None,
                SwapDirection::ZeroForOne,
                U256::from(2_500_000u64),
                LiquidityBookTiming::default(),
                0,
                fees,
            )
            .is_err(),
            "duplicate bin_ids must fail closed"
        );
    }

    #[test]
    fn maverick_shared_boundary_tick_cache_matches_uncached_across_directions_gaps_and_overlays() {
        for &(bin_step, decimals) in &[(1u16, [18u8, 18]), (10, [18, 18]), (60, [6, 18])] {
            let ids: Vec<i32> = (-25..=25).collect();
            let rx: Vec<u128> = ids
                .iter()
                .map(|&t| {
                    if t <= 0 && t % 7 != 0 {
                        500_000_000_000_000_000
                    } else {
                        0
                    }
                })
                .collect();
            let ry: Vec<u128> = ids
                .iter()
                .map(|&t| {
                    if t >= 0 && t % 6 != 0 {
                        500_000_000_000_000_000
                    } else {
                        0
                    }
                })
                .collect();
            let view = DiscreteBinPoolView {
                flavor: BinFlavor::MaverickV1V2,
                active_id: 0,
                bin_step,
                base_factor: 0,
                var_fee_ctl: 0,
                vol_accum: 0,
                lb_volatility: None,
                fee_a_in_ppm: 1_500,
                fee_b_in_ppm: 2_000,
                bin_ids: &ids,
                reserve_x: &rx,
                reserve_y: &ry,
            };
            let fees = BinProtocolFees {
                protocol_share_bps: 500,
                maverick_v2_decimals: Some(decimals),
                ..BinProtocolFees::default()
            };
            let scale_a = U256::from(10u8).pow(U256::from(decimals[0]));
            let scale_b = U256::from(10u8).pow(U256::from(decimals[1]));

            let q_zfo = assert_capture_and_discard_match_ref(
                "maverick zfo",
                &view,
                None,
                SwapDirection::ZeroForOne,
                U256::from(6u64) * scale_a,
                fees,
            );
            assert!(
                q_zfo.crossed_bins >= 10,
                "must cross multiple contiguous + gapped ticks"
            );

            let q_ofz = assert_capture_and_discard_match_ref(
                "maverick ofz overlay",
                &view,
                Some(&q_zfo.post_state),
                SwapDirection::OneForZero,
                U256::from(10u64) * scale_b,
                fees,
            );
            assert!(
                q_ofz.crossed_bins >= 15,
                "must cross overlay + negative base ticks"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises ascending, descending, and unsorted-with-duplicates overlay modes in both walk directions"
    )]
    fn overlay_lookup_all_modes_match_reference_including_duplicates_and_desc() {
        let ids: Vec<i32> = (0..120usize)
            .map(|i| LB_ID_OFFSET - 60 + i32::try_from(i).unwrap())
            .collect();
        let rx: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id >= LB_ID_OFFSET {
                    10u128.pow(17)
                } else {
                    0
                }
            })
            .collect();
        let ry: Vec<u128> = ids
            .iter()
            .map(|&id| {
                if id <= LB_ID_OFFSET {
                    10u128.pow(17)
                } else {
                    0
                }
            })
            .collect();
        let view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 25,
            base_factor: 1_000,
            var_fee_ctl: 5_000,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 2_500,
            fee_b_in_ppm: 2_500,
            bin_ids: &ids,
            reserve_x: &rx,
            reserve_y: &ry,
        };
        let fees = BinProtocolFees {
            protocol_share_bps: 1_000,
            ..BinProtocolFees::default()
        };

        // 1. Ascending monotone overlay (>8 entries) walked in both directions.
        let asc_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> = ids
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 3 == 0)
            .map(|(_, &id)| {
                (
                    id,
                    if id >= LB_ID_OFFSET {
                        2 * 10u128.pow(17)
                    } else {
                        0
                    },
                    if id <= LB_ID_OFFSET {
                        2 * 10u128.pow(17)
                    } else {
                        0
                    },
                )
            })
            .collect();
        assert!(asc_bins.len() > OVERLAY_LINEAR_THRESHOLD);
        let asc_overlay = DiscreteBinOverlayState {
            active_id: LB_ID_OFFSET,
            vol_accum: 0,
            lb_volatility: None,
            time_of_last_update: None,
            modified_bins: asc_bins.clone(),
        };
        assert_capture_and_discard_match_ref(
            "asc overlay zfo",
            &view,
            Some(&asc_overlay),
            SwapDirection::ZeroForOne,
            U256::from(5u64) * WAD,
            fees,
        );
        assert_capture_and_discard_match_ref(
            "asc overlay ofz",
            &view,
            Some(&asc_overlay),
            SwapDirection::OneForZero,
            U256::from(5u64) * WAD,
            fees,
        );

        // 2. Descending monotone overlay (>8 entries) walked in both directions.
        let mut desc_bins = asc_bins.clone();
        desc_bins.reverse();
        let desc_overlay = DiscreteBinOverlayState {
            active_id: LB_ID_OFFSET,
            vol_accum: 0,
            lb_volatility: None,
            time_of_last_update: None,
            modified_bins: desc_bins,
        };
        assert_capture_and_discard_match_ref(
            "desc overlay zfo",
            &view,
            Some(&desc_overlay),
            SwapDirection::ZeroForOne,
            U256::from(5u64) * WAD,
            fees,
        );
        assert_capture_and_discard_match_ref(
            "desc overlay ofz",
            &view,
            Some(&desc_overlay),
            SwapDirection::OneForZero,
            U256::from(5u64) * WAD,
            fees,
        );

        // 3. Unsorted overlay with duplicate bin IDs (must preserve first-match semantics).
        let mut unsorted_bins: SmallVec<[(i32, u128, u128); MAX_INLINE_TOUCHED_BINS]> =
            SmallVec::new();
        for i in (0..asc_bins.len())
            .step_by(2)
            .chain((1..asc_bins.len()).step_by(2))
        {
            if let Some(&entry) = asc_bins.get(i) {
                unsorted_bins.push(entry);
            }
        }
        // Append conflicting duplicate entries at the end; first entry MUST win!
        for &(id, _, _) in asc_bins.iter().take(5) {
            unsorted_bins.push((id, 999_999, 888_888));
        }
        let unsorted_overlay = DiscreteBinOverlayState {
            active_id: LB_ID_OFFSET,
            vol_accum: 0,
            lb_volatility: None,
            time_of_last_update: None,
            modified_bins: unsorted_bins,
        };
        assert_capture_and_discard_match_ref(
            "unsorted dup overlay zfo",
            &view,
            Some(&unsorted_overlay),
            SwapDirection::ZeroForOne,
            U256::from(5u64) * WAD,
            fees,
        );
        assert_capture_and_discard_match_ref(
            "unsorted dup overlay ofz",
            &view,
            Some(&unsorted_overlay),
            SwapDirection::OneForZero,
            U256::from(5u64) * WAD,
            fees,
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        #[test]
        fn mul_u128_shr128_matches_u256_shift(a in 0u128..u128::MAX, b in 0u128..u128::MAX) {
            let expected = u128::try_from((U256::from(a) * U256::from(b)) >> 128usize).unwrap();
            proptest::prop_assert_eq!(mul_u128_shr128(a, b), expected);
        }

        #[test]
        fn mul_wad_div_ceil_dynamic_matches_u512_reference(
            limbs in [0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX],
            denom in 1u64..=WAD_U64,
        ) {
            let x = U256::from_limbs(limbs);
            let expected = mul_div_u512(
                u256_to_u512(x),
                WAD_U512,
                U512::from(denom),
                Rounding::Up,
            )
            .and_then(u512_to_u256)
            .ok();
            let got = mul_wad_div_ceil_dynamic(x, denom).ok();
            proptest::prop_assert_eq!(got, expected);
        }

        #[test]
        fn div_u128_shl128_by_price_ceil_matches_u512_reference_with_and_without_recip(
            avail in 0u128..=u128::MAX,
            r in 1u128..=u128::MAX,
        ) {
            let price = U256::MAX / U256::from(r);
            let expected = mul_div_u512(
                U512::from(avail),
                Q128_U512,
                u256_to_u512(price),
                Rounding::Up,
            )
            .and_then(u512_to_u256)
            .unwrap();
            proptest::prop_assert_eq!(div_u128_shl128_by_price_ceil(avail, price, Some(r)), expected);
            proptest::prop_assert_eq!(div_u128_shl128_by_price_ceil(avail, price, None), expected);
        }

        #[test]
        fn div_u128_shl128_by_u256_ceil_matches_u512_reference(
            avail in 0u128..=u128::MAX,
            limbs in [0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX],
            limb_cap in 1usize..=4usize,
        ) {
            let mut masked = limbs;
            for l in masked.iter_mut().skip(limb_cap) {
                *l = 0;
            }
            let mut price = U256::from_limbs(masked);
            if price.is_zero() {
                price = U256::from(1u64);
            }
            let expected = mul_div_u512(
                U512::from(avail),
                Q128_U512,
                u256_to_u512(price),
                Rounding::Up,
            )
            .and_then(u512_to_u256)
            .unwrap();
            let got = div_u128_shl128_by_price_ceil(avail, price, None);
            proptest::prop_assert_eq!(got, expected);
        }

        #[test]
        fn mul_u128_u256_shr128_ceil_matches_u512_reference(
            avail in 0u128..=u128::MAX,
            limbs in [0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX],
        ) {
            let price = U256::from_limbs(limbs);
            let expected = mul_div_u512(
                U512::from(avail),
                u256_to_u512(price),
                Q128_U512,
                Rounding::Up,
            )
            .and_then(u512_to_u256)
            .unwrap();
            let got = mul_u128_u256_shr128_ceil(avail, price);
            proptest::prop_assert_eq!(got, expected);
        }

        #[test]
        fn recip64_mul_wad_div_ceil_matches_u512_reference(
            limbs in [0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX, 0u64..=u64::MAX],
            denom in 1u64..=WAD_U64,
        ) {
            let x = U256::from_limbs(limbs);
            let expected = mul_div_u512(
                u256_to_u512(x),
                WAD_U512,
                U512::from(denom),
                Rounding::Up,
            )
            .and_then(u512_to_u256)
            .ok();
            let recip = Recip64::new(denom);
            let got = recip.mul_wad_div_ceil(x).ok();
            proptest::prop_assert_eq!(got, expected);
        }

        #[test]
        fn lb_total_fee_wad_u128_matches_u512_reference(
            base_factor in 0u16..=u16::MAX,
            bin_step in 1u16..=10_000u16,
            var_fee_ctl in 0u32..=u32::MAX,
            vol_accum in 0u32..=u32::MAX,
            fallback_fee_ppm in 0u32..=1_000_000u32,
        ) {
            proptest::prop_assert_eq!(
                lb_total_fee_wad(base_factor, bin_step, var_fee_ctl, vol_accum, fallback_fee_ppm),
                ref_lb_total_fee_wad_u512(
                    base_factor,
                    bin_step,
                    var_fee_ctl,
                    vol_accum,
                    fallback_fee_ppm
                )
            );
        }
    }

    fn assert_prepared_matches_ref(
        label: &str,
        view: &DiscreteBinPoolView<'_>,
        overlay: Option<&DiscreteBinOverlayState>,
        direction: SwapDirection,
        timing_and_ts: (LiquidityBookTiming, u64),
        fees: BinProtocolFees,
        probes: &[U256],
    ) {
        let (timing, timestamp) = timing_and_ts;
        let mut prep =
            PreparedDiscreteBin::prepare(view, overlay, direction, timing, timestamp, fees)
                .unwrap();
        for &amt in probes {
            let got = prep.quote(amt);
            let expected = quote_discrete_bin_with_fees_mode(
                view,
                overlay,
                direction,
                amt,
                timing,
                timestamp,
                fees,
                DiscreteBinPostState::Discard,
            );
            assert_eq!(
                got.is_ok(),
                expected.is_ok(),
                "{label} ok/err mismatch amt={amt}: got={got:?} expected={expected:?}"
            );
            if let (Ok(p), Ok(r)) = (&got, &expected) {
                assert_eq!(p.amount_in, r.amount_in, "{label} amount_in amt={amt}");
                assert_eq!(p.amount_out, r.amount_out, "{label} amount_out amt={amt}");
                assert_eq!(p.fee_paid, r.fee_paid, "{label} fee_paid amt={amt}");
                assert_eq!(p.crossed_bins, r.crossed_bins, "{label} crossed amt={amt}");
                assert_eq!(p.estimated_gas, r.estimated_gas, "{label} gas amt={amt}");
            } else if let (Err(e1), Err(e2)) = (&got, &expected) {
                assert_eq!(
                    core::mem::discriminant(e1),
                    core::mem::discriminant(e2),
                    "{label} err mismatch amt={amt}: got={e1:?} expected={e2:?}"
                );
            }
        }
    }

    fn make_lb_test_pool() -> (Vec<i32>, Vec<u128>, Vec<u128>) {
        let ids: Vec<i32> = (-20..=20).map(|d| LB_ID_OFFSET + d).collect();
        let mut res_x = Vec::with_capacity(ids.len());
        let mut res_y = Vec::with_capacity(ids.len());
        let qty = 30_000_000_000_000_000_000u128;
        for &id in &ids {
            if id == LB_ID_OFFSET - 3 || id == LB_ID_OFFSET + 4 {
                res_x.push(0u128);
                res_y.push(0u128);
                continue;
            }
            match id.cmp(&LB_ID_OFFSET) {
                Ordering::Less => {
                    res_x.push(0);
                    res_y.push(qty);
                }
                Ordering::Equal => {
                    res_x.push(qty / 2);
                    res_y.push(qty / 2);
                }
                Ordering::Greater => {
                    res_x.push(qty);
                    res_y.push(0);
                }
            }
        }
        (ids, res_x, res_y)
    }

    #[test]
    fn prepared_discrete_bin_lb_and_infinity_exact_parity() {
        let (ids, res_x, res_y) = make_lb_test_pool();
        let lb_view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 20,
            base_factor: 5_000,
            var_fee_ctl: 40_000,
            vol_accum: 10_000,
            lb_volatility: Some(LiquidityBookVolatility {
                id_reference: LB_ID_OFFSET,
                volatility_reference: 10_000,
                max_volatility_accumulator: 350_000,
            }),
            fee_a_in_ppm: 0,
            fee_b_in_ppm: 0,
            bin_ids: &ids,
            reserve_x: &res_x,
            reserve_y: &res_y,
        };
        let timing = LiquidityBookTiming {
            filter_period: 30,
            decay_period: 600,
            reduction_factor: 5_000,
            time_of_last_update: 1_750_000_000,
        };
        let fees_lb = BinProtocolFees {
            protocol_fee_ppm: 0,
            protocol_share_bps: 1_500,
            maverick_v2_decimals: None,
        };
        let mut prep_boundary = PreparedDiscreteBin::prepare(
            &lb_view,
            None,
            SwapDirection::ZeroForOne,
            timing,
            1_750_000_120,
            fees_lb,
        )
        .unwrap();
        let _ = prep_boundary.quote(U256::from(250u64) * WAD).unwrap();
        let exact_b0 = prep_boundary.steps.first().unwrap().cum_in_after;
        let exact_b2 = prep_boundary.steps.get(2).unwrap().cum_in_after;
        let probes = [
            U256::ZERO,
            U256::ONE,
            U256::from(100u64) * WAD,
            exact_b0.saturating_sub(U256::ONE),
            exact_b0,
            exact_b0 + U256::ONE,
            exact_b2,
            U256::from(10_000u64) * WAD,
            U256::from(5u64) * WAD,
            U256::from(10_000u64) * WAD,
            U256::from(350u64) * WAD,
        ];
        let mut ov_bins = SmallVec::new();
        ov_bins.push((LB_ID_OFFSET - 2, 100u128, 7_000_000_000_000_000_000u128));
        ov_bins.push((
            LB_ID_OFFSET,
            12_000_000_000_000_000_000u128,
            5_000_000_000_000_000_000u128,
        ));
        ov_bins.push((LB_ID_OFFSET - 2, 999u128, 999u128));
        ov_bins.push((LB_ID_OFFSET + 2, 8_000_000_000_000_000_000u128, 0u128));
        let ov = DiscreteBinOverlayState {
            active_id: LB_ID_OFFSET,
            vol_accum: 20_000,
            lb_volatility: lb_view.lb_volatility,
            time_of_last_update: Some(1_750_000_050),
            modified_bins: ov_bins,
        };
        for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            assert_prepared_matches_ref(
                "lb dynfee",
                &lb_view,
                None,
                dir,
                (timing, 1_750_000_120),
                fees_lb,
                &probes,
            );
            assert_prepared_matches_ref(
                "lb unsorted overlay",
                &lb_view,
                Some(&ov),
                dir,
                (timing, 1_750_000_120),
                fees_lb,
                &probes,
            );
        }
    }

    #[test]
    fn prepared_discrete_bin_infinity_exact_parity() {
        let (ids, res_x, res_y) = make_lb_test_pool();
        let inf_view = DiscreteBinPoolView {
            flavor: BinFlavor::PancakeInfinityBin,
            active_id: LB_ID_OFFSET,
            bin_step: 20,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 2_500,
            fee_b_in_ppm: 3_000,
            bin_ids: &ids,
            reserve_x: &res_x,
            reserve_y: &res_y,
        };
        let inf_fees = BinProtocolFees {
            protocol_fee_ppm: 500,
            protocol_share_bps: 2_000,
            maverick_v2_decimals: None,
        };
        let probes = [
            U256::ZERO,
            U256::ONE,
            U256::from(100u64) * WAD,
            U256::from(10_000u64) * WAD,
            U256::from(5u64) * WAD,
            U256::from(350u64) * WAD,
        ];
        for dir in [SwapDirection::ZeroForOne, SwapDirection::OneForZero] {
            assert_prepared_matches_ref(
                "infinity bin",
                &inf_view,
                None,
                dir,
                (LiquidityBookTiming::default(), 0),
                inf_fees,
                &probes,
            );
        }
    }

    #[test]
    fn prepared_discrete_bin_maverick_exact_parity() {
        let mav_ids: Vec<i32> = (-12..=12).collect();
        let mut mav_res_a = Vec::with_capacity(mav_ids.len());
        let mut mav_res_b = Vec::with_capacity(mav_ids.len());
        let qty = 1_500_000_000_000_000_000_000u128;
        for &t in &mav_ids {
            match t.cmp(&0) {
                Ordering::Greater => {
                    mav_res_a.push(0);
                    mav_res_b.push(qty);
                }
                Ordering::Equal => {
                    mav_res_a.push(qty / 2);
                    mav_res_b.push(qty / 2);
                }
                Ordering::Less => {
                    mav_res_a.push(qty);
                    mav_res_b.push(0);
                }
            }
        }
        let mav_view = DiscreteBinPoolView {
            flavor: BinFlavor::MaverickV1V2,
            active_id: 0,
            bin_step: 10,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 2_000,
            fee_b_in_ppm: 1_500,
            bin_ids: &mav_ids,
            reserve_x: &mav_res_a,
            reserve_y: &mav_res_b,
        };
        let mav_fees = BinProtocolFees {
            protocol_fee_ppm: 0,
            protocol_share_bps: 0,
            maverick_v2_decimals: Some([6, 18]),
        };
        assert_prepared_matches_ref(
            "maverick v2 zfo",
            &mav_view,
            None,
            SwapDirection::ZeroForOne,
            (LiquidityBookTiming::default(), 0),
            mav_fees,
            &[
                U256::ZERO,
                U256::from(100_000u64),
                U256::from(4_000_000_000u64),
                U256::from(100_000_000_000u64),
                U256::from(2_500_000_000u64),
            ],
        );
        assert_prepared_matches_ref(
            "maverick v2 ofz",
            &mav_view,
            None,
            SwapDirection::OneForZero,
            (LiquidityBookTiming::default(), 0),
            mav_fees,
            &[
                U256::ZERO,
                U256::from(10u64) * WAD,
                U256::from(3_500u64) * WAD,
                U256::from(90_000u64) * WAD,
                U256::from(800u64) * WAD,
            ],
        );
    }

    #[test]
    fn prepared_discrete_bin_edge_errors_exact_parity() {
        let ovf_ids = [LB_ID_OFFSET - 1, LB_ID_OFFSET];
        let ovf_res_x = [0u128, u128::MAX - 500u128];
        let ovf_res_y = [10_000u128, 10_000u128];
        let ovf_view = DiscreteBinPoolView {
            flavor: BinFlavor::LiquidityBook,
            active_id: LB_ID_OFFSET,
            bin_step: 10,
            base_factor: 0,
            var_fee_ctl: 0,
            vol_accum: 0,
            lb_volatility: None,
            fee_a_in_ppm: 1_000,
            fee_b_in_ppm: 1_000,
            bin_ids: &ovf_ids,
            reserve_x: &ovf_res_x,
            reserve_y: &ovf_res_y,
        };
        assert_prepared_matches_ref(
            "full-fill rx overflow partial succeeds",
            &ovf_view,
            None,
            SwapDirection::ZeroForOne,
            (LiquidityBookTiming::default(), 0),
            BinProtocolFees::default(),
            &[
                U256::from(100u64),
                U256::from(15_000u64),
                U256::from(200u64),
                U256::from(20_000u64),
            ],
        );
        let bad_ids = [LB_ID_OFFSET + 1, LB_ID_OFFSET];
        let bad_view = DiscreteBinPoolView {
            bin_ids: &bad_ids,
            reserve_x: &[0, 0],
            reserve_y: &[1_000_000, 1_000_000],
            ..ovf_view
        };
        assert_prepared_matches_ref(
            "non-monotone bin_ids",
            &bad_view,
            None,
            SwapDirection::ZeroForOne,
            (LiquidityBookTiming::default(), 0),
            BinProtocolFees::default(),
            &[
                U256::from(500u64),
                U256::from(1_500_000u64),
                U256::from(500u64),
            ],
        );
    }
}

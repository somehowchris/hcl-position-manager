//! Exact `U256`/`I256` Pendle v3/v4 integer logit AMM math matching `MarketMathCore.sol`.
//!
//! Zero floating point, strict maturity guard, exact integer binary-search inversion for
//! `SyForPt`, and tight offchain `ApproxParams` bracket generation.

use alloy_primitives::{I256, U256};
use hpm_kernel::{KernelMathError, Rounding};

use crate::error::ProtocolError;
use crate::math::fixed::{
    WAD, WAD_U128, div_5pow18_u128, div_wad_down, div_wad_u128, div_wad_up, exp_wad, ln_wad,
    mul_div_down, mul_div_up, mul_wad_down, mul_wad_up, u128_to_u256, u256_to_u128_opt,
    wide_mul_u128,
};

const WAD_U64: u64 = 1_000_000_000_000_000_000;
const WAD_I128: i128 = 1_000_000_000_000_000_000;
const MAX_MARKET_PROPORTION_U64: u64 = 960_000_000_000_000_000;
const MIN_MARKET_PROPORTION_U64: u64 = 1_000_000_000_000_000;
const MIN_MARKET_PROPORTION_PLUS_ONE_U128: u128 = 1_000_000_000_000_001;
const MAX_MARKET_PROPORTION_U128: u128 = 960_000_000_000_000_000;
const RECIP_WAD_64: Recip64 = Recip64 {
    divisor: WAD_U64,
    shift: 4,
    d_norm: 0xde0b_6b3a_7640_0000,
    v: 0x2725_dd1d_243a_ba0e,
};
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

#[expect(
    clippy::inline_always,
    reason = "zero-cost limb split avoiding as casts on hot u128 arithmetic"
)]
#[inline(always)]
fn split_u128(v: u128) -> (u64, u64) {
    (
        u64::try_from(v & u128::from(u64::MAX)).unwrap_or(0),
        u64::try_from(v >> 64).unwrap_or(0),
    )
}

#[expect(
    clippy::inline_always,
    reason = "zero-cost limb join avoiding as casts on hot u128 arithmetic"
)]
#[inline(always)]
fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    (u128::from(hi) << 64) | u128::from(lo)
}

#[expect(
    clippy::inline_always,
    reason = "zero-cost i128-to-I256 sign extension for derived logit anchor"
)]
#[inline(always)]
fn i128_to_i256(v: i128) -> I256 {
    let (lo, hi) = split_u128(v.cast_unsigned());
    let ext = if v < 0 { u64::MAX } else { 0 };
    I256::from_raw(U256::from_limbs([lo, hi, ext, ext]))
}

#[expect(
    clippy::inline_always,
    reason = "2-mulq u128*u64 widening product for WAD scaling and reciprocal division"
)]
#[inline(always)]
fn mul_u128_by_u64_wide(a: u128, b: u64) -> (u128, u128) {
    let (a0, a1) = split_u128(a);
    let b128 = u128::from(b);
    let (p0_lo, p0_hi) = split_u128(u128::from(a0).wrapping_mul(b128));
    let (p1_lo, p1_hi) = split_u128(
        u128::from(a1)
            .wrapping_mul(b128)
            .wrapping_add(u128::from(p0_hi)),
    );
    (u128::from(p1_hi), u128_from_limbs(p0_lo, p1_lo))
}

#[expect(
    clippy::inline_always,
    reason = "2-ns single-mulq WAD multiply for bounded <2^64 Householder intermediates"
)]
#[inline(always)]
const fn mul_wad_small(a: u128, b: u128) -> u128 {
    div_wad_u128(a.wrapping_mul(b))
}

#[inline(always)]
const fn mul_wad_u128(a: u128, b: u128, rounding: Rounding) -> Option<u128> {
    const FIVE_POW_18: u128 = 3_814_697_265_625;
    const Q_2_128: u128 = 89_202_980_794_122_492_566_142_873;
    const R_2_128: u128 = 345_586_570_831;
    let (hi, lo) = wide_mul_u128(a, b);
    let hi_n = hi >> 18;
    let lo_n = (lo >> 18) | (hi << 110);
    if hi_n >= (1u128 << 40) {
        return None;
    }
    let (q_hi, rem) = if hi_n == 0 {
        (0, lo_n)
    } else {
        let (s, carry) = lo_n.overflowing_add(hi_n.wrapping_mul(R_2_128));
        if carry {
            (
                hi_n.wrapping_add(1).wrapping_mul(Q_2_128),
                s.wrapping_add(R_2_128),
            )
        } else {
            (hi_n.wrapping_mul(Q_2_128), s)
        }
    };
    let q_rem = div_5pow18_u128(rem);
    let q = q_hi.wrapping_add(q_rem);
    match rounding {
        Rounding::Down => Some(q),
        Rounding::Up => {
            if (lo & ((1u128 << 18) - 1)) == 0 && q_rem.wrapping_mul(FIVE_POW_18) == rem {
                Some(q)
            } else {
                q.checked_add(1)
            }
        }
    }
}

/// Möller–Granlund normalized 2-by-1 reciprocal for non-zero `u64` divisors (zero `divq`/`__udivti3`).
#[derive(Clone, Copy, Debug)]
struct Recip64 {
    divisor: u64,
    shift: u32,
    d_norm: u64,
    v: u64,
}

#[expect(
    clippy::inline_always,
    reason = "division-free Möller-Granlund Algorithm 3 reciprocal kernel"
)]
#[inline(always)]
fn reciprocal_2by1(d: u64) -> u64 {
    let d0 = d & 1;
    let idx = usize::from(u8::try_from((d >> 55) & 0xff).unwrap_or(0));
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
    reason = "hot division-free 2-by-1 limb kernel for invariant u64 divisors"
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

impl Recip64 {
    #[expect(
        clippy::inline_always,
        reason = "hot reciprocal constructor inlined into Pendle solver loops"
    )]
    #[inline(always)]
    fn new(divisor: u64) -> Self {
        let shift = divisor.leading_zeros();
        let d_norm = divisor << shift;
        Self {
            divisor,
            shift,
            d_norm,
            v: reciprocal_2by1(d_norm),
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "division-free u192/u64 quotient+remainder kernel kept in registers"
    )]
    #[inline(always)]
    fn div_rem_u256(self, hi: u128, lo: u128) -> Option<(u128, u64)> {
        if hi >= u128::from(self.divisor) {
            return None;
        }
        let (h0, _) = split_u128(hi);
        let (l0, l1) = split_u128(lo);
        let (u2, u1, u0) = if self.shift == 0 {
            (h0, l1, l0)
        } else {
            let inv = 64u32.wrapping_sub(self.shift);
            (
                (h0 << self.shift) | (l1 >> inv),
                (l1 << self.shift) | (l0 >> inv),
                l0 << self.shift,
            )
        };
        if u2 == 0 && u1 < self.d_norm {
            let (q0, rem0) = udiv_2by1_norm(u1, u0, self.d_norm, self.v);
            return Some((u128::from(q0), rem0 >> self.shift));
        }
        let (q1, rem1) = udiv_2by1_norm(u2, u1, self.d_norm, self.v);
        let (q0, rem0) = udiv_2by1_norm(rem1, u0, self.d_norm, self.v);
        Some((u128_from_limbs(q0, q1), rem0 >> self.shift))
    }

    #[expect(
        clippy::inline_always,
        reason = "division-free a*WAD/d kernel kept in registers"
    )]
    #[inline(always)]
    fn div_wad(self, a: u128, rounding: Rounding) -> Option<u128> {
        let (hi, lo) = mul_u128_by_u64_wide(a, WAD_U64);
        let (q, rem) = self.div_rem_u256(hi, lo)?;
        match rounding {
            Rounding::Down => Some(q),
            Rounding::Up if rem == 0 => Some(q),
            Rounding::Up => q.checked_add(1),
        }
    }
}

#[expect(
    clippy::inline_always,
    reason = "fast u64-divisor path avoiding out-of-line Recip128::new on rates near WAD"
)]
#[inline(always)]
fn div_wad_by_u128_fast(a: u128, d: u128, rounding: Rounding) -> Option<u128> {
    let (d0, d1) = split_u128(d);
    if d1 == 0 {
        Recip64::new(d0).div_wad(a, rounding)
    } else {
        Some(Recip128::new(d).div_wad(a, rounding)?.0)
    }
}

/// Möller–Granlund normalized 3-by-2 reciprocal for non-zero `u128` divisors (zero `__udivti3`).
#[derive(Clone, Copy, Debug)]
enum Recip128 {
    Small(Recip64),
    Wide {
        divisor: u128,
        shift: u32,
        d1: u64,
        d0: u64,
        v: u64,
    },
}

#[expect(
    clippy::inline_always,
    reason = "hot division-free 3-by-2 limb kernel (Möller-Granlund Algorithm 5)"
)]
#[inline(always)]
fn udiv_3by2_norm(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, v: u64) -> (u64, u128) {
    let (p_lo, p_hi) = split_u128(u128::from(v).wrapping_mul(u128::from(u2)));
    let (q0, c0) = p_lo.overflowing_add(u1);
    let mut q1 = p_hi.wrapping_add(u2).wrapping_add(u64::from(c0));
    let r1 = u1.wrapping_sub(q1.wrapping_mul(d1));
    let t = u128::from(d0).wrapping_mul(u128::from(q1));
    let d128 = u128_from_limbs(d0, d1);
    let mut r = u128_from_limbs(u0, r1).wrapping_sub(t).wrapping_sub(d128);
    q1 = q1.wrapping_add(1);
    if split_u128(r).1 >= q0 {
        q1 = q1.wrapping_sub(1);
        r = r.wrapping_add(d128);
    }
    if r >= d128 {
        q1 = q1.wrapping_add(1);
        r = r.wrapping_sub(d128);
    }
    (q1, r)
}

impl Recip128 {
    #[inline]
    fn new(divisor: u128) -> Self {
        let (d0_raw, d1_raw) = split_u128(divisor);
        if d1_raw == 0 {
            return Self::Small(Recip64::new(d0_raw));
        }
        let shift = d1_raw.leading_zeros();
        let (d1, d0) = if shift == 0 {
            (d1_raw, d0_raw)
        } else {
            let inv = 64u32.wrapping_sub(shift);
            ((d1_raw << shift) | (d0_raw >> inv), d0_raw << shift)
        };
        let mut v = reciprocal_2by1(d1);
        let mut p = d1.wrapping_mul(v).wrapping_add(d0);
        if p < d0 {
            v = v.wrapping_sub(1);
            if p >= d1 {
                v = v.wrapping_sub(1);
                p = p.wrapping_sub(d1);
            }
            p = p.wrapping_sub(d1);
        }
        let (t0, t1) = split_u128(u128::from(v).wrapping_mul(u128::from(d0)));
        p = p.wrapping_add(t1);
        if p < t1 {
            v = v.wrapping_sub(1);
            if p > d1 || (p == d1 && t0 >= d0) {
                v = v.wrapping_sub(1);
            }
        }
        Self::Wide {
            divisor,
            shift,
            d1,
            d0,
            v,
        }
    }

    #[inline]
    fn div_rem_u256(&self, hi: u128, lo: u128) -> Option<(u128, u128)> {
        match *self {
            Self::Small(r64) => r64.div_rem_u256(hi, lo).map(|(q, r)| (q, u128::from(r))),
            Self::Wide {
                divisor,
                shift,
                d1,
                d0,
                v,
            } => {
                if hi >= divisor {
                    return None;
                }
                let (h0, h1) = split_u128(hi);
                let (l0, l1) = split_u128(lo);
                let (u3, u2, u1, u0) = if shift == 0 {
                    (h1, h0, l1, l0)
                } else {
                    let inv = 64u32.wrapping_sub(shift);
                    (
                        (h1 << shift) | (h0 >> inv),
                        (h0 << shift) | (l1 >> inv),
                        (l1 << shift) | (l0 >> inv),
                        l0 << shift,
                    )
                };
                if u3 == 0 && (u2 < d1 || (u2 == d1 && u1 < d0)) {
                    let (q0, rem0) = udiv_3by2_norm(u2, u1, u0, d1, d0, v);
                    return Some((u128::from(q0), rem0 >> shift));
                }
                let (q1, rem1) = udiv_3by2_norm(u3, u2, u1, d1, d0, v);
                let (r1_lo, r1_hi) = split_u128(rem1);
                let (q0, rem0) = udiv_3by2_norm(r1_hi, r1_lo, u0, d1, d0, v);
                Some((u128_from_limbs(q0, q1), rem0 >> shift))
            }
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "division-free a*WAD/d kernel avoiding 40-byte stack copies"
    )]
    #[inline(always)]
    fn div_wad(&self, a: u128, rounding: Rounding) -> Option<(u128, u128)> {
        let (hi, lo) = mul_u128_by_u64_wide(a, WAD_U64);
        let (q, rem) = self.div_rem_u256(hi, lo)?;
        match rounding {
            Rounding::Down => Some((q, rem)),
            Rounding::Up if rem == 0 => Some((q, 0)),
            Rounding::Up => Some((q.checked_add(1)?, rem)),
        }
    }
}

#[expect(
    clippy::inline_always,
    reason = "hot logit ratio p*WAD/(1-p) computed without __udivti3"
)]
#[inline(always)]
fn div_wad_u64_by_u64_down(p: u64, one_minus_p: u64) -> u128 {
    let prod = u128::from(p).wrapping_mul(WAD_U128);
    Recip64::new(one_minus_p)
        .div_rem_u256(0, prod)
        .map_or(0, |(q, _)| q)
}

#[derive(Clone, Copy, Debug)]
struct FastSyHint {
    amount_in: u128,
    pt_out: u128,
    proportion: u64,
    post_fee_rate: u128,
}

#[derive(Clone, Copy, Debug)]
struct FastSySolution {
    pt_out: u128,
    fee_sy: u128,
    treasury_fee_sy: u128,
    new_total_pt: u128,
    new_total_sy: u128,
    proportion: u64,
    post_fee_rate: u128,
}

#[derive(Clone, Copy, Debug)]
struct FastPtSolution {
    net_sy_out: u128,
    fee_sy: u128,
    treasury_fee_sy: u128,
    new_total_pt: u128,
    new_total_sy: u128,
}

/// Precomputed invariant Möller–Granlund reciprocals and `u128` Pendle logit parameters for
/// zero-`__udivti3` 5th-order Householder `SyForPt` plateau inversion and `PtForSy` quotes.
#[derive(Clone, Copy, Debug)]
struct PendleFastCtx {
    time_to_expiry_recip: Recip64,
    total_pt: u128,
    total_sy: u128,
    max_pt_out: u128,
    rate_anchor: i128,
    initial_proportion: u64,
    spot_post_rate: u128,
    fee_rate: u128,
    py_index: u128,
    py_index_is_wad: bool,
    reserve_pct: u64,
    sum_reserves_recip: Recip128,
    rate_scalar_recip: Recip128,
    denom_fsr_recip: Option<Recip128>,
    fee_rate_recip: Recip64,
    py_index_recip: Recip64,
}

impl PendleFastCtx {
    #[expect(
        clippy::inline_always,
        reason = "hot py_index fast-path avoiding call frame on WAD bypass"
    )]
    #[inline(always)]
    const fn sy_to_asset_down(&self, sy: u128) -> Option<u128> {
        if self.py_index_is_wad {
            Some(sy)
        } else {
            mul_wad_u128(sy, self.py_index, Rounding::Down)
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "hot py_index fast-path avoiding call frame on WAD bypass"
    )]
    #[inline(always)]
    fn asset_to_sy(&self, asset: u128, rounding: Rounding) -> Option<u128> {
        if self.py_index_is_wad {
            Some(asset)
        } else {
            self.py_index_recip.div_wad(asset, rounding)
        }
    }

    /// Division-free exact check matching [`post_trade_proportion_ok`] to 0 wei.
    #[expect(
        clippy::inline_always,
        reason = "2-multiply division-free proportion check inlined into quote fast path"
    )]
    #[inline(always)]
    fn post_trade_proportion_ok(&self, new_total_pt: u128, new_total_sy: u128) -> Option<bool> {
        let new_sum = new_total_pt.checked_add(self.sy_to_asset_down(new_total_sy)?)?;
        let lhs = wide_mul_u128(new_total_pt, WAD_U128);
        Some(
            lhs >= wide_mul_u128(new_sum, MIN_MARKET_PROPORTION_PLUS_ONE_U128)
                && lhs < wide_mul_u128(new_sum, MAX_MARKET_PROPORTION_U128),
        )
    }

    #[expect(
        clippy::inline_always,
        reason = "single-level logit rate helper avoiding nested call frames"
    )]
    #[inline(always)]
    fn rate_from_proportion(&self, p: u64) -> Option<i128> {
        let ratio = div_wad_u64_by_u64_down(p, WAD_U64.wrapping_sub(p));
        let ln_p = ln_wad(u128_to_u256(ratio)).ok()?;
        let ln_mag = u256_to_u128_opt(ln_p.unsigned_abs())?;
        let (shift_mag, _) = self.rate_scalar_recip.div_wad(ln_mag, Rounding::Down)?;
        let shift_i = i128::try_from(shift_mag).ok()?;
        if ln_p.is_negative() {
            self.rate_anchor.checked_sub(shift_i)
        } else {
            self.rate_anchor.checked_add(shift_i)
        }
    }

    #[inline]
    fn eval_pre_fee_rate_at_total_pt(&self, new_total_pt: u128) -> Option<(u64, u128)> {
        let (p_u128, _) = self
            .sum_reserves_recip
            .div_wad(new_total_pt, Rounding::Down)?;
        let p = u64::try_from(p_u128).ok()?;
        if p <= MIN_MARKET_PROPORTION_U64 || p >= MAX_MARKET_PROPORTION_U64 {
            return None;
        }
        let rate_i = self.rate_from_proportion(p)?;
        (rate_i >= WAD_I128).then_some((p, rate_i.cast_unsigned()))
    }

    #[inline]
    fn eval_rates_at_pt_out(&self, pt_out: u128) -> Option<(u64, u128, u128)> {
        let (p, pre_fee_rate) =
            self.eval_pre_fee_rate_at_total_pt(self.total_pt.checked_sub(pt_out)?)?;
        let post_fee_rate = self.fee_rate_recip.div_wad(pre_fee_rate, Rounding::Down)?;
        (post_fee_rate >= WAD_U128).then_some((p, pre_fee_rate, post_fee_rate))
    }

    /// 5th-order series inversion step for `h(x) = x - C * r(x) = 0` using closed-form
    /// derivatives of `ln((p-t)/(1-p+t))` (zero `ln_wad`, zero `__udivti3`).
    #[inline]
    fn householder_step(&self, x: u128, p: u64, cand_pt: u128, c_over_sr: u128) -> Option<u128> {
        let h_neg = cand_pt >= x;
        let h_abs = if h_neg {
            cand_pt.wrapping_sub(x)
        } else {
            x.wrapping_sub(cand_pt)
        };
        if h_abs == 0 {
            return Some(x);
        }
        let u_wad = u64::try_from(div_wad_u128(
            u128::from(p).wrapping_mul(u128::from(WAD_U64.wrapping_sub(p))),
        ))
        .ok()?;
        if u_wad == 0 {
            return None;
        }
        let u_recip = Recip64::new(u_wad);
        let k_wad = u_recip.div_wad(c_over_sr, Rounding::Down)?;
        if k_wad == 0 {
            return Some(cand_pt);
        }
        let hp_wad = WAD_U128.checked_add(k_wad)?;
        let (hp0, hp1) = split_u128(hp_wad);
        let (dx_newton, k_frac) = if hp1 == 0 {
            let hp_r64 = Recip64::new(hp0);
            let dx = hp_r64.div_wad(h_abs, Rounding::Down)?.max(1);
            let kf = hp_r64.div_wad(k_wad, Rounding::Down)?;
            (dx, kf)
        } else {
            let hp_r128 = Recip128::new(hp_wad);
            let dx = hp_r128.div_wad(h_abs, Rounding::Down)?.0.max(1);
            let kf = hp_r128.div_wad(k_wad, Rounding::Down)?.0;
            (dx, kf)
        };
        let dx_step = if x > 0 && h_abs <= (x >> 18) {
            dx_newton
        } else {
            let (dx_over_s, _) = self.sum_reserves_recip.div_wad(dx_newton, Rounding::Down)?;
            let t_over_u = u_recip.div_wad(dx_over_s, Rounding::Down)?;
            if t_over_u >= (WAD_U128 >> 1) {
                dx_newton
            } else {
                let two_p = p.wrapping_mul(2);
                let one_m_2p_neg = two_p > WAD_U64;
                let abs_1m2p = if one_m_2p_neg {
                    two_p.wrapping_sub(WAD_U64)
                } else {
                    WAD_U64.wrapping_sub(two_p)
                };
                let u_128 = u128::from(u_wad);
                let t_sq = mul_wad_small(t_over_u, t_over_u);
                let q2_raw = mul_wad_small(t_over_u, u128::from(abs_1m2p)) >> 1;
                let q3_raw = mul_wad_small(
                    t_sq,
                    u128::from(WAD_U64.wrapping_sub(u_wad.wrapping_mul(3))) / 3,
                );
                let q4_raw = mul_wad_small(
                    mul_wad_small(q2_raw, t_sq),
                    u128::from(WAD_U64.wrapping_sub(u_wad.wrapping_mul(2))) >> 1,
                );
                let coeff5 = WAD_U128
                    .wrapping_add(mul_wad_small(u_128, u_128).wrapping_mul(5))
                    .wrapping_sub(u_128.wrapping_mul(5));
                let q5_raw = mul_wad_small(mul_wad_small(t_sq, t_sq), coeff5 / 5);
                let q24 = mul_wad_small(q2_raw.wrapping_add(q4_raw), k_frac);
                let q35 = mul_wad_small(q3_raw.wrapping_add(q5_raw), k_frac);
                let lagrange_sq = mul_wad_small(q24, q24);
                let q24_i = i128::try_from(q24).ok()?;
                let base_d = i128::try_from(q35)
                    .ok()?
                    .checked_sub(i128::try_from(lagrange_sq).ok()?)?;
                let d_signed = if h_neg == one_m_2p_neg {
                    base_d.checked_sub(q24_i)?
                } else {
                    base_d.checked_add(q24_i)?
                };
                let d_abs = d_signed.unsigned_abs();
                if d_abs < 1_000_000_000_000 {
                    let d_sq = mul_wad_small(d_abs, d_abs);
                    let inv_i = WAD_I128
                        .checked_sub(d_signed)?
                        .checked_add(i128::try_from(d_sq).ok()?)?;
                    mul_wad_u128(dx_newton, inv_i.cast_unsigned(), Rounding::Down)?.max(1)
                } else {
                    let denom_i = WAD_I128.checked_add(d_signed)?;
                    if (WAD_I128 / 2..=WAD_I128.wrapping_mul(2)).contains(&denom_i) {
                        Recip64::new(u64::try_from(denom_i).ok()?)
                            .div_wad(dx_newton, Rounding::Down)?
                            .max(1)
                    } else {
                        dx_newton
                    }
                }
            }
        };
        if h_neg {
            x.checked_add(dx_step)
        } else {
            x.checked_sub(dx_step)
        }
    }

    /// Solves `SyForPt` to 0-wei exactness in 1–2 `ln_wad` calls via pure-`u128` 5th-order
    /// Householder iteration + 0-division plateau certification (`net_asset_in == max_asset_in`
    /// identically for every `post_fee_rate >= WAD`).
    #[inline]
    fn solve_sy_for_pt_fast(
        &self,
        amount_in: u128,
        warm_hint: Option<FastSyHint>,
    ) -> Option<FastSySolution> {
        if amount_in == 0 || self.max_pt_out == 0 {
            return None;
        }
        let max_asset_in = self.sy_to_asset_down(amount_in)?;
        if max_asset_in == 0 {
            return None;
        }
        let c_over_sr = if let Some(ref fsr) = self.denom_fsr_recip {
            fsr.div_wad(max_asset_in, Rounding::Down)?.0
        } else {
            let c_wad = self.fee_rate_recip.div_wad(max_asset_in, Rounding::Down)?;
            let (c_over_s, _) = self.sum_reserves_recip.div_wad(c_wad, Rounding::Down)?;
            self.rate_scalar_recip.div_wad(c_over_s, Rounding::Down)?.0
        };

        let mut x = if let Some(h) = warm_hint
            && amount_in >= (h.amount_in >> 1)
            && h.pt_out <= self.max_pt_out
        {
            let cand_w = mul_wad_u128(max_asset_in, h.post_fee_rate, Rounding::Down)?;
            self.householder_step(h.pt_out, h.proportion, cand_w, c_over_sr)?
        } else {
            let cand_0 = mul_wad_u128(max_asset_in, self.spot_post_rate, Rounding::Down)?;
            self.householder_step(0, self.initial_proportion, cand_0, c_over_sr)?
        }
        .clamp(1, self.max_pt_out);

        for _ in 0..5u8 {
            let (p, pre_fee_rate, post_fee_rate) = self.eval_rates_at_pt_out(x)?;
            let cand_pt = mul_wad_u128(max_asset_in, post_fee_rate, Rounding::Down)?;
            if cand_pt >= 1 && cand_pt <= self.max_pt_out {
                let new_total_pt = self.total_pt.checked_sub(cand_pt)?;
                let (p_cand, rem_cand) = self
                    .sum_reserves_recip
                    .div_wad(new_total_pt, Rounding::Down)?;
                if p_cand == u128::from(p) {
                    let next_pt = cand_pt.checked_add(1)?;
                    if next_pt > self.max_pt_out {
                        return None;
                    }
                    if rem_cand < WAD_U128
                        && self
                            .eval_rates_at_pt_out(next_pt)
                            .is_none_or(|(_, _, np)| np > post_fee_rate)
                    {
                        return None;
                    }
                    // Exact identity for `cand_pt = floor(max_asset_in * post_fee_rate / WAD)`
                    // and `post_fee_rate >= WAD`: `ceil(cand_pt * WAD / post_fee_rate) == max_asset_in`.
                    let pre_fee_asset_in =
                        div_wad_by_u128_fast(cand_pt, pre_fee_rate, Rounding::Down)?;
                    let fee_asset = max_asset_in.saturating_sub(pre_fee_asset_in);
                    let treasury_fee_asset =
                        fee_asset.checked_mul(u128::from(self.reserve_pct))? / 100;
                    let treasury_fee_sy = self
                        .asset_to_sy(treasury_fee_asset, Rounding::Down)?
                        .min(amount_in);
                    let fee_sy = self.asset_to_sy(fee_asset, Rounding::Up)?;
                    let new_total_sy = self
                        .total_sy
                        .checked_add(amount_in.checked_sub(treasury_fee_sy)?)?;
                    let _ = i128::try_from(new_total_pt).ok()?;
                    let _ = i128::try_from(new_total_sy).ok()?;
                    if !self.post_trade_proportion_ok(new_total_pt, new_total_sy)? {
                        return None;
                    }
                    return Some(FastSySolution {
                        pt_out: cand_pt,
                        fee_sy,
                        treasury_fee_sy,
                        new_total_pt,
                        new_total_sy,
                        proportion: p,
                        post_fee_rate,
                    });
                }
            }
            let next_x = self
                .householder_step(x, p, cand_pt, c_over_sr)?
                .clamp(1, self.max_pt_out);
            if next_x == x {
                return None;
            }
            x = next_x;
        }
        None
    }

    #[inline]
    fn quote_pt_for_sy_fast(&self, amount_in: u128) -> Option<FastPtSolution> {
        let new_total_pt = self.total_pt.checked_add(amount_in)?;
        let (_, pre_fee_rate) = self.eval_pre_fee_rate_at_total_pt(new_total_pt)?;
        let post_fee_rate = mul_wad_u128(pre_fee_rate, self.fee_rate, Rounding::Up)?;
        let pre_fee_asset_out = div_wad_by_u128_fast(amount_in, pre_fee_rate, Rounding::Down)?;
        let net_asset_out = div_wad_by_u128_fast(amount_in, post_fee_rate, Rounding::Down)?;
        let fee_asset = pre_fee_asset_out.saturating_sub(net_asset_out);
        let treasury_fee_asset = fee_asset.checked_mul(u128::from(self.reserve_pct))? / 100;
        let net_sy_out = self.asset_to_sy(net_asset_out, Rounding::Down)?;
        let fee_sy = self.asset_to_sy(fee_asset, Rounding::Up)?;
        let treasury_fee_sy = self.asset_to_sy(treasury_fee_asset, Rounding::Down)?;
        let total_sy_removed = net_sy_out.checked_add(treasury_fee_sy)?;
        if total_sy_removed >= self.total_sy {
            return None;
        }
        let new_total_sy = self.total_sy.checked_sub(total_sy_removed)?;
        let _ = i128::try_from(new_total_pt).ok()?;
        let _ = i128::try_from(new_total_sy).ok()?;
        Some(FastPtSolution {
            net_sy_out,
            fee_sy,
            treasury_fee_sy,
            new_total_pt,
            new_total_sy,
        })
    }

    #[inline]
    fn post_trade_exchange_rate_and_ln_rate(
        &self,
        new_total_pt: u128,
        new_total_sy: u128,
    ) -> Option<u64> {
        let new_sum = new_total_pt.checked_add(self.sy_to_asset_down(new_total_sy)?)?;
        let (p_u128, _) = Recip128::new(new_sum).div_wad(new_total_pt, Rounding::Down)?;
        let p = u64::try_from(p_u128).ok()?;
        if p <= MIN_MARKET_PROPORTION_U64 || p >= MAX_MARKET_PROPORTION_U64 {
            return None;
        }
        let rate_i = self.rate_from_proportion(p)?;
        if rate_i <= WAD_I128 {
            return Some(0);
        }
        let ln_rate = ln_wad(u128_to_u256(rate_i.cast_unsigned())).ok()?;
        if ln_rate.is_negative() {
            return Some(0);
        }
        let (hi, lo) =
            mul_u128_by_u64_wide(u256_to_u128_opt(ln_rate.into_raw())?, IMPLIED_RATE_TIME);
        u64::try_from(self.time_to_expiry_recip.div_rem_u256(hi, lo)?.0).ok()
    }
}

/// Pendle `IMPLIED_RATE_TIME` = 365 days in seconds (`31_536_000`).
pub const IMPLIED_RATE_TIME: u64 = 31_536_000;
/// Pendle `MAX_MARKET_PROPORTION` = `0.96 * 1e18`.
pub const MAX_MARKET_PROPORTION: U256 = U256::from_limbs([960_000_000_000_000_000u64, 0, 0, 0]);
/// Minimum safe market proportion = `0.001 * 1e18` preventing logit singularity.
pub const MIN_MARKET_PROPORTION: U256 = U256::from_limbs([1_000_000_000_000_000u64, 0, 0, 0]);
/// Estimated gas for a Pendle market swap leg.
pub const PENDLE_SWAP_GAS: u64 = 185_000;
/// Canonical Pendle `MarketFactoryV3` treasury reserve fee share (`80%` of swap fees go to
/// Pendle vePENDLE treasury reserve per `MarketMathCore.sol:203-244`; `20%` remain with LPs).
pub const DEFAULT_RESERVE_FEE_PERCENT: u8 = 80;

/// Explicit swap direction on a Pendle `PT <-> SY` market (zero bool params).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-direction Pendle PT/SY swap orientation"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PendleSwapDirection {
    /// Selling Principal Token (`PT`) for Standardized Yield (`SY`).
    PtForSy,
    /// Selling Standardized Yield (`SY`) for Principal Token (`PT`).
    SyForPt,
}

/// Pendle market state snapshot mirroring `hpm_pool_state::PendleLogitSoA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendleMarketState {
    /// Total PT reserves in the market (`> 0`).
    pub total_pt: i128,
    /// Total SY reserves in the market (`> 0`).
    pub total_sy: i128,
    /// Total LP token supply.
    pub total_lp: i128,
    /// Market maturity Unix timestamp in seconds.
    pub expiry: u64,
    /// Logit `scalarRoot` parameter (`1e18` WAD).
    pub scalar_root: i128,
    /// Logit `initialAnchor` parameter (`1e18` WAD).
    pub initial_anchor: i128,
    /// Logit `lnFeeRateRoot` parameter (`1e18` WAD).
    pub ln_fee_rate_root: u64,
    /// Last observed log implied rate (`1e18` WAD).
    pub last_ln_implied_rate: u64,
    /// Stored SY -> underlying accounting asset index (`1e18` WAD).
    pub py_index_stored: U256,
}

/// Exact Pendle logit swap quote and updated market state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendleSwapQuote {
    /// Exact input amount consumed (`PT` or `SY`).
    pub amount_in: U256,
    /// Exact output amount produced (`SY` or `PT`, strictly rounded down).
    pub amount_out: U256,
    /// Total swap fee charged in SY units.
    pub fee_sy: U256,
    /// Treasury reserve share of `fee_sy` transferred out of market SY reserves
    /// (`MarketMathCore.sol:203-244`).
    pub treasury_fee_sy: U256,
    /// Updated post-swap market state (with `treasury_fee_sy` deducted from `total_sy` and
    /// `last_ln_implied_rate` evaluated at post-trade `(total_pt, total_sy)`).
    pub post_state: PendleMarketState,
}

/// Derived market rate-scalar, rate-anchor, and time-scaled fee multiplier at `now_timestamp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DerivedLogitParams {
    time_to_expiry: u64,
    rate_scalar: U256,
    rate_anchor: I256,
    initial_exchange_rate: U256,
    fee_rate: U256,
    total_pt: U256,
    total_sy: U256,
    total_asset: U256,
    sum_reserves: U256,
}

/// Read-only Pendle swap quote returned by [`PreparedPendle::quote`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendleReadonlyQuote {
    /// Exact input amount consumed (`PT` or `SY`).
    pub(crate) amount_in: U256,
    /// Exact output amount produced (`SY` or `PT`, strictly rounded down).
    pub(crate) amount_out: U256,
    /// Total swap fee charged in SY units.
    pub(crate) fee_sy: U256,
}

/// Prepared immutable read-only Pendle v3/v4 logit AMM quote context.
///
/// Precomputes input-independent logit parameters (`rate_scalar`, `rate_anchor`, `fee_rate`,
/// `initial_exchange_rate`, `sum_reserves`, `max_pt_out`, invariant Möller–Granlund reciprocals,
/// and post-rate overflow safety bounds) once per pool state, caching the latest fast `SyForPt`
/// solution hint for 1-`ln_wad` warm convergence with 0-wei bit-exact parity against
/// [`quote_pendle_exact_in_with_reserve_fee`].
#[derive(Debug)]
pub(crate) struct PreparedPendle {
    direction: PendleSwapDirection,
    py_index_stored: U256,
    reserve_pct: U256,
    params: DerivedLogitParams,
    fast_ctx: Option<PendleFastCtx>,
    max_pt_out: U256,
    post_rate_guaranteed_safe: bool,
    last_fast_sy: Option<FastSyHint>,
}

fn derive_logit_params(
    state: &PendleMarketState,
    now_timestamp: u64,
) -> Result<DerivedLogitParams, ProtocolError> {
    if now_timestamp >= state.expiry {
        return Err(ProtocolError::MarketExpired {
            expiry: state.expiry,
            now: now_timestamp,
        });
    }
    if state.total_pt <= 0 || state.total_sy <= 0 || state.scalar_root <= 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Pendle market reserves or scalarRoot must be strictly positive",
        });
    }
    if state.py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }

    let time_to_expiry = state.expiry.saturating_sub(now_timestamp);
    let total_pt = U256::from(state.total_pt.unsigned_abs());
    let total_sy = U256::from(state.total_sy.unsigned_abs());
    let scalar_root = U256::from(state.scalar_root.unsigned_abs());

    // rateScalar = scalarRoot * IMPLIED_RATE_TIME / timeToExpiry
    let rate_scalar = mul_div_down(
        scalar_root,
        U256::from(IMPLIED_RATE_TIME),
        U256::from(time_to_expiry),
    )?;
    if rate_scalar.is_zero() {
        return Err(ProtocolError::PendleDomainError {
            detail: "computed rateScalar == 0",
        });
    }

    let total_asset = mul_wad_down(total_sy, state.py_index_stored)?;
    let sum_reserves = total_pt
        .checked_add(total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let proportion = div_wad_down(total_pt, sum_reserves)?;
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "initial Pendle market proportion outside (0.001, 0.96)",
        });
    }

    // ln_p = ln(proportion / (1 - proportion))
    let one_minus_p = WAD
        .checked_sub(proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;

    // exchange_rate_0 = exp(last_ln_implied_rate * time_to_expiry / IMPLIED_RATE_TIME)
    let rate_exp_arg = mul_div_down(
        U256::from(state.last_ln_implied_rate),
        U256::from(time_to_expiry),
        U256::from(IMPLIED_RATE_TIME),
    )?;
    let rate_exp_i =
        I256::try_from(rate_exp_arg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let initial_exchange_rate = exp_wad(rate_exp_i, Rounding::Down)?.max(WAD);
    let initial_rate_i = I256::try_from(initial_exchange_rate)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;

    // rateAnchor = initial_exchange_rate - ln_p * WAD / rate_scalar
    let logit_shift = div_signed_by_u256(ln_p, rate_scalar)?;
    let rate_anchor = initial_rate_i
        .checked_sub(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;

    // feeRate = exp(lnFeeRateRoot * time_to_expiry / IMPLIED_RATE_TIME) >= WAD (rounded UP)
    let fee_arg = mul_div_up(
        U256::from(state.ln_fee_rate_root),
        U256::from(time_to_expiry),
        U256::from(IMPLIED_RATE_TIME),
    )?;
    let fee_arg_i =
        I256::try_from(fee_arg).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let fee_rate = exp_wad(fee_arg_i, Rounding::Up)?.max(WAD);

    Ok(DerivedLogitParams {
        time_to_expiry,
        rate_scalar,
        rate_anchor,
        initial_exchange_rate,
        fee_rate,
        total_pt,
        total_sy,
        total_asset,
        sum_reserves,
    })
}

struct FastBuiltCtx {
    ctx: PendleFastCtx,
    time_to_expiry: u64,
    rate_scalar: u128,
    initial_rate: u128,
    total_asset: u128,
    sum_reserves: u128,
}

impl FastBuiltCtx {
    fn into_prepared(mut self) -> (DerivedLogitParams, PendleFastCtx) {
        self.ctx.denom_fsr_recip =
            mul_wad_u128(self.sum_reserves, self.ctx.fee_rate, Rounding::Down)
                .and_then(|sf| mul_wad_u128(sf, self.rate_scalar, Rounding::Down))
                .filter(|&d| d > 0)
                .map(Recip128::new);
        let params = DerivedLogitParams {
            time_to_expiry: self.time_to_expiry,
            rate_scalar: u128_to_u256(self.rate_scalar),
            rate_anchor: i128_to_i256(self.ctx.rate_anchor),
            initial_exchange_rate: u128_to_u256(self.initial_rate),
            fee_rate: u128_to_u256(self.ctx.fee_rate),
            total_pt: u128_to_u256(self.ctx.total_pt),
            total_sy: u128_to_u256(self.ctx.total_sy),
            total_asset: u128_to_u256(self.total_asset),
            sum_reserves: u128_to_u256(self.sum_reserves),
        };
        (params, self.ctx)
    }
}

/// Lightweight fast-context builder shared by [`PreparedPendle::prepare`] and single-shot
/// [`quote_pendle_exact_in_with_reserve_fee`], avoiding `DerivedLogitParams`/`I256` construction
/// on the 99.99% `u128` path.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass pure-u128 fast context derivation shared by prepared and single-shot quotes"
)]
fn try_build_fast_ctx_only(
    state: &PendleMarketState,
    direction: PendleSwapDirection,
    now_timestamp: u64,
    reserve_fee_percent: u8,
) -> Result<Option<FastBuiltCtx>, ProtocolError> {
    if now_timestamp >= state.expiry {
        return Err(ProtocolError::MarketExpired {
            expiry: state.expiry,
            now: now_timestamp,
        });
    }
    if state.total_pt <= 0 || state.total_sy <= 0 || state.scalar_root <= 0 {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Pendle market reserves or scalarRoot must be strictly positive",
        });
    }
    if state.py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }
    let Some(py_index) = u256_to_u128_opt(state.py_index_stored) else {
        return Ok(None);
    };
    let Ok(py_index_u64) = u64::try_from(py_index) else {
        return Ok(None);
    };
    let time_to_expiry = state.expiry.saturating_sub(now_timestamp);
    let total_pt = state.total_pt.unsigned_abs();
    let total_sy = state.total_sy.unsigned_abs();
    let scalar_root = state.scalar_root.unsigned_abs();
    let time_to_expiry_recip = Recip64::new(time_to_expiry);
    let (rs_hi, rs_lo) = mul_u128_by_u64_wide(scalar_root, IMPLIED_RATE_TIME);
    let Some((rate_scalar, _)) = time_to_expiry_recip.div_rem_u256(rs_hi, rs_lo) else {
        return Ok(None);
    };
    if rate_scalar == 0 {
        return Err(ProtocolError::PendleDomainError {
            detail: "computed rateScalar == 0",
        });
    }
    let py_index_is_wad = py_index == WAD_U128;
    let Some(total_asset) = (if py_index_is_wad {
        Some(total_sy)
    } else {
        mul_wad_u128(total_sy, py_index, Rounding::Down)
    }) else {
        return Ok(None);
    };
    let Some(sum_reserves) = total_pt.checked_add(total_asset) else {
        return Ok(None);
    };
    let sum_reserves_recip = Recip128::new(sum_reserves);
    let Some((p_u128, _)) = sum_reserves_recip.div_wad(total_pt, Rounding::Down) else {
        return Ok(None);
    };
    let Ok(initial_proportion) = u64::try_from(p_u128) else {
        return Err(ProtocolError::PendleDomainError {
            detail: "initial Pendle market proportion outside (0.001, 0.96)",
        });
    };
    if initial_proportion <= MIN_MARKET_PROPORTION_U64
        || initial_proportion >= MAX_MARKET_PROPORTION_U64
    {
        return Err(ProtocolError::PendleDomainError {
            detail: "initial Pendle market proportion outside (0.001, 0.96)",
        });
    }
    let ratio =
        div_wad_u64_by_u64_down(initial_proportion, WAD_U64.wrapping_sub(initial_proportion));
    let ln_p = ln_wad(u128_to_u256(ratio))?;
    let rate_exp_arg = u128::from(state.last_ln_implied_rate)
        .wrapping_mul(u128::from(time_to_expiry))
        / u128::from(IMPLIED_RATE_TIME);
    let Ok(rate_exp_i128) = i128::try_from(rate_exp_arg) else {
        return Ok(None);
    };
    let initial_exchange_rate_u256 = exp_wad(i128_to_i256(rate_exp_i128), Rounding::Down)?.max(WAD);
    let Some(initial_rate) = u256_to_u128_opt(initial_exchange_rate_u256) else {
        return Ok(None);
    };
    let Ok(initial_rate_i) = i128::try_from(initial_rate) else {
        return Ok(None);
    };
    let rate_scalar_recip = Recip128::new(rate_scalar);
    let Some(ln_mag) = u256_to_u128_opt(ln_p.unsigned_abs()) else {
        return Ok(None);
    };
    let Some((shift_mag, _)) = rate_scalar_recip.div_wad(ln_mag, Rounding::Down) else {
        return Ok(None);
    };
    let Ok(shift_i) = i128::try_from(shift_mag) else {
        return Ok(None);
    };
    let Some(rate_anchor) = (if ln_p.is_negative() {
        initial_rate_i.checked_add(shift_i)
    } else {
        initial_rate_i.checked_sub(shift_i)
    }) else {
        return Ok(None);
    };
    let fee_arg = u128::from(state.ln_fee_rate_root)
        .wrapping_mul(u128::from(time_to_expiry))
        .div_ceil(u128::from(IMPLIED_RATE_TIME));
    let Ok(fee_arg_i128) = i128::try_from(fee_arg) else {
        return Ok(None);
    };
    let fee_rate_u256 = exp_wad(i128_to_i256(fee_arg_i128), Rounding::Up)?.max(WAD);
    let Some(fee_rate) = u256_to_u128_opt(fee_rate_u256) else {
        return Ok(None);
    };
    let Ok(fee_rate_u64) = u64::try_from(fee_rate) else {
        return Ok(None);
    };
    let fee_rate_recip = Recip64::new(fee_rate_u64);
    let (max_pt_out, spot_post_rate) = match direction {
        PendleSwapDirection::PtForSy => (0, 0),
        PendleSwapDirection::SyForPt => {
            let Some(spot) = fee_rate_recip.div_wad(initial_rate, Rounding::Down) else {
                return Ok(None);
            };
            let Some(min_pt_raw) = mul_wad_u128(
                sum_reserves,
                u128::from(MIN_MARKET_PROPORTION_U64),
                Rounding::Up,
            ) else {
                return Ok(None);
            };
            let Some(min_pt) = min_pt_raw.checked_add(1) else {
                return Ok(None);
            };
            (total_pt.saturating_sub(min_pt), spot)
        }
    };
    let py_index_recip = if py_index_is_wad {
        RECIP_WAD_64
    } else {
        Recip64::new(py_index_u64)
    };
    Ok(Some(FastBuiltCtx {
        ctx: PendleFastCtx {
            time_to_expiry_recip,
            total_pt,
            total_sy,
            max_pt_out,
            rate_anchor,
            initial_proportion,
            spot_post_rate,
            fee_rate,
            py_index,
            py_index_is_wad,
            reserve_pct: u64::from(reserve_fee_percent),
            sum_reserves_recip,
            rate_scalar_recip,
            denom_fsr_recip: None,
            fee_rate_recip,
            py_index_recip,
        },
        time_to_expiry,
        rate_scalar,
        initial_rate,
        total_asset,
        sum_reserves,
    }))
}

/// Evaluates Pendle's pre-fee exchange rate (`PT per 1 underlying asset`, `>= WAD`) at target
/// post-trade `new_total_pt`.
fn pre_fee_exchange_rate(
    params: &DerivedLogitParams,
    new_total_pt: U256,
) -> Result<U256, ProtocolError> {
    let proportion = div_wad_down(new_total_pt, params.sum_reserves)?;
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-trade Pendle market proportion outside (0.001, 0.96)",
        });
    }
    let one_minus_p = WAD
        .checked_sub(proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;
    let logit_shift = div_signed_by_u256(ln_p, params.rate_scalar)?;
    let rate_i = params
        .rate_anchor
        .checked_add(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if rate_i < wad_i {
        return Err(ProtocolError::PendleDomainError {
            detail: "Pendle implied exchange rate fell below 1.0 (negative implied yield)",
        });
    }
    Ok(rate_i.into_raw())
}

/// Computes exact required SY input (rounded UP) to buy `net_pt_out` PT from the market.
fn required_sy_for_exact_pt_out(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    net_pt_out: U256,
) -> Result<(U256, U256), ProtocolError> {
    if net_pt_out.is_zero() {
        return Ok((U256::ZERO, U256::ZERO));
    }
    let new_total_pt =
        params
            .total_pt
            .checked_sub(net_pt_out)
            .ok_or(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "requested PT exceeds Pendle market total_pt",
            })?;
    let pre_fee_rate = pre_fee_exchange_rate(params, new_total_pt)?;
    // Buying PT: fee reduces effective PT-per-asset rate -> effective_rate = floor(pre_fee_rate * WAD / fee_rate).
    let post_fee_rate = div_wad_down(pre_fee_rate, params.fee_rate)?;
    if post_fee_rate < WAD {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-fee exchange rate below 1.0",
        });
    }
    // net_asset_in = ceil(net_pt_out * WAD / post_fee_rate)
    let net_asset_in = div_wad_up(net_pt_out, post_fee_rate)?;
    let pre_fee_asset_in = div_wad_down(net_pt_out, pre_fee_rate)?;
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let net_sy_in = div_wad_up(net_asset_in, py_index_stored)?;
    Ok((net_sy_in, fee_asset))
}

/// Fast proportion-bounds check matching lines 1..10 of [`post_trade_exchange_rate`] without `ln_wad`.
fn post_trade_proportion_ok(py_index_stored: U256, new_total_pt: U256, new_total_sy: U256) -> bool {
    let Ok(new_total_asset) = mul_wad_down(new_total_sy, py_index_stored) else {
        return false;
    };
    let Some(new_sum_reserves) = new_total_pt.checked_add(new_total_asset) else {
        return false;
    };
    let Ok(post_proportion) = div_wad_down(new_total_pt, new_sum_reserves) else {
        return false;
    };
    post_proportion > MIN_MARKET_PROPORTION && post_proportion < MAX_MARKET_PROPORTION
}

#[derive(Clone, Copy)]
enum SyForPtEval {
    Feasible { req_sy: U256 },
    OverBudget { req_sy: U256 },
    Infeasible,
}

fn eval_sy_for_pt_candidate(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    cand_pt: U256,
) -> Result<SyForPtEval, ProtocolError> {
    let hundred = U256::from(100u64);
    match required_sy_for_exact_pt_out(params, py_index_stored, cand_pt) {
        Ok((req_sy, cand_fee_asset)) => {
            if req_sy > amount_in {
                return Ok(SyForPtEval::OverBudget { req_sy });
            }
            let cand_treasury_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred)?;
            let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)?.min(amount_in);
            let cand_net_sy = amount_in.saturating_sub(cand_treasury);
            let cand_ok = params
                .total_pt
                .checked_sub(cand_pt)
                .zip(params.total_sy.checked_add(cand_net_sy))
                .is_some_and(|(pt_after, sy_after)| {
                    post_trade_proportion_ok(py_index_stored, pt_after, sy_after)
                });
            if cand_ok {
                Ok(SyForPtEval::Feasible { req_sy })
            } else {
                Ok(SyForPtEval::Infeasible)
            }
        }
        Err(_) => Ok(SyForPtEval::Infeasible),
    }
}

/// Exact proportion-bounds validation matching the prefix of [`post_trade_exchange_rate`].
fn check_post_trade_proportion_exact(
    py_index_stored: U256,
    new_total_pt: U256,
    new_total_sy: U256,
) -> Result<(), ProtocolError> {
    let new_total_asset = mul_wad_down(new_total_sy, py_index_stored)?;
    let new_sum_reserves = new_total_pt
        .checked_add(new_total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let post_proportion = div_wad_down(new_total_pt, new_sum_reserves)?;
    if post_proportion <= MIN_MARKET_PROPORTION || post_proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-trade Pendle market proportion outside (0.001, 0.96)",
        });
    }
    Ok(())
}

/// Proves conservatively that for every valid `post_proportion in (0.001, 0.96)`,
/// `post_trade_exchange_rate` and `updated_ln_implied_rate` cannot overflow.
fn prove_post_rate_safe(params: &DerivedLogitParams) -> bool {
    // For p in (0.001, 0.96), ratio = p / (1 - p) in (0.001001, 24.0), so |ln(ratio)| < 6.91 < 7.
    let Some(max_abs_ln_p) = U256::from(7u64).checked_mul(WAD) else {
        return false;
    };
    let Ok(max_shift_u) = mul_div_up(max_abs_ln_p, WAD, params.rate_scalar) else {
        return false;
    };
    let Ok(max_shift_i) = I256::try_from(max_shift_u) else {
        return false;
    };
    if max_shift_i.checked_neg().is_none() || params.rate_anchor.checked_sub(max_shift_i).is_none()
    {
        return false;
    }
    let Some(max_rate_i) = params.rate_anchor.checked_add(max_shift_i) else {
        return false;
    };
    let Ok(wad_i) = I256::try_from(WAD) else {
        return false;
    };
    let max_rate_u = if max_rate_i < wad_i {
        WAD
    } else {
        max_rate_i.into_raw()
    };
    updated_ln_implied_rate(max_rate_u, params.time_to_expiry).is_ok()
}

impl PreparedPendle {
    /// Prepares a reusable read-only Pendle logit AMM quote handle matching
    /// [`quote_pendle_exact_in_with_reserve_fee`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidParameters`], [`ProtocolError::MarketExpired`],
    /// [`ProtocolError::InsufficientLiquidity`], [`ProtocolError::PendleDomainError`], or
    /// [`ProtocolError::Math`] if the market state is expired or invalid.
    pub(crate) fn prepare(
        state: &PendleMarketState,
        direction: PendleSwapDirection,
        now_timestamp: u64,
        reserve_fee_percent: u8,
    ) -> Result<Self, ProtocolError> {
        if reserve_fee_percent > 100 {
            return Err(ProtocolError::InvalidParameters(
                "Pendle reserve_fee_percent must be <= 100",
            ));
        }
        let (params, fast_ctx) = if let Some(built) =
            try_build_fast_ctx_only(state, direction, now_timestamp, reserve_fee_percent)?
        {
            let (p, ctx) = built.into_prepared();
            (p, Some(ctx))
        } else {
            (derive_logit_params(state, now_timestamp)?, None)
        };
        let max_pt_out = match direction {
            PendleSwapDirection::PtForSy => U256::ZERO,
            PendleSwapDirection::SyForPt => {
                if let Some(ref ctx) = fast_ctx {
                    u128_to_u256(ctx.max_pt_out)
                } else {
                    let min_pt = mul_wad_up(params.sum_reserves, MIN_MARKET_PROPORTION)?
                        .checked_add(U256::from(1u64))
                        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                    params.total_pt.saturating_sub(min_pt)
                }
            }
        };
        let post_rate_guaranteed_safe = prove_post_rate_safe(&params);
        Ok(Self {
            direction,
            py_index_stored: state.py_index_stored,
            reserve_pct: U256::from(reserve_fee_percent),
            params,
            fast_ctx,
            max_pt_out,
            post_rate_guaranteed_safe,
            last_fast_sy: None,
        })
    }

    /// Quotes an exact-input read-only Pendle swap matching
    /// [`quote_pendle_exact_in_with_reserve_fee`] to 0 wei.
    ///
    /// # Errors
    ///
    /// Returns the exact same [`ProtocolError`] variants as
    /// [`quote_pendle_exact_in_with_reserve_fee`].
    #[expect(
        clippy::too_many_lines,
        reason = "closed 2-direction prepared Pendle logit quote preserving 0-wei bit-exact parity"
    )]
    pub(crate) fn quote(&mut self, amount_in: U256) -> Result<PendleReadonlyQuote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        let hundred = U256::from(100u64);

        match self.direction {
            PendleSwapDirection::PtForSy => {
                if self.post_rate_guaranteed_safe
                    && let Some(ref ctx) = self.fast_ctx
                    && let Some(amt_u128) = u256_to_u128_opt(amount_in)
                    && let Some(sol) = ctx.quote_pt_for_sy_fast(amt_u128)
                    && ctx.post_trade_proportion_ok(sol.new_total_pt, sol.new_total_sy)
                        == Some(true)
                {
                    return Ok(PendleReadonlyQuote {
                        amount_in,
                        amount_out: u128_to_u256(sol.net_sy_out),
                        fee_sy: u128_to_u256(sol.fee_sy),
                    });
                }
                let new_total_pt = self
                    .params
                    .total_pt
                    .checked_add(amount_in)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                let pre_fee_rate = pre_fee_exchange_rate(&self.params, new_total_pt)?;
                let post_fee_rate = mul_wad_up(pre_fee_rate, self.params.fee_rate)?;
                let pre_fee_asset_out = div_wad_down(amount_in, pre_fee_rate)?;
                let net_asset_out = div_wad_down(amount_in, post_fee_rate)?;
                let fee_asset = pre_fee_asset_out.saturating_sub(net_asset_out);

                let treasury_fee_asset = mul_div_down(fee_asset, self.reserve_pct, hundred)?;
                let net_sy_out = div_wad_down(net_asset_out, self.py_index_stored)?;
                let fee_sy = div_wad_up(fee_asset, self.py_index_stored)?;
                let treasury_fee_sy = div_wad_down(treasury_fee_asset, self.py_index_stored)?;
                let total_sy_removed = net_sy_out
                    .checked_add(treasury_fee_sy)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                if total_sy_removed >= self.params.total_sy {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "Pendle PT->SY swap cannot drain SY reserve",
                    });
                }
                let new_total_sy = self
                    .params
                    .total_sy
                    .checked_sub(total_sy_removed)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                if self.post_rate_guaranteed_safe {
                    check_post_trade_proportion_exact(
                        self.py_index_stored,
                        new_total_pt,
                        new_total_sy,
                    )?;
                } else {
                    let post_rate = post_trade_exchange_rate(
                        &self.params,
                        self.py_index_stored,
                        new_total_pt,
                        new_total_sy,
                    )?;
                    let _ = updated_ln_implied_rate(post_rate, self.params.time_to_expiry)?;
                }
                let _ = i128::try_from(new_total_pt)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                let _ = i128::try_from(new_total_sy)
                    .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
                Ok(PendleReadonlyQuote {
                    amount_in,
                    amount_out: net_sy_out,
                    fee_sy,
                })
            }
            PendleSwapDirection::SyForPt => {
                if self.post_rate_guaranteed_safe
                    && let Some(ref ctx) = self.fast_ctx
                    && let Some(amt_u128) = u256_to_u128_opt(amount_in)
                    && let Some(sol) = ctx.solve_sy_for_pt_fast(amt_u128, self.last_fast_sy)
                {
                    self.last_fast_sy = Some(FastSyHint {
                        amount_in: amt_u128,
                        pt_out: sol.pt_out,
                        proportion: sol.proportion,
                        post_fee_rate: sol.post_fee_rate,
                    });
                    return Ok(PendleReadonlyQuote {
                        amount_in,
                        amount_out: u128_to_u256(sol.pt_out),
                        fee_sy: u128_to_u256(sol.fee_sy),
                    });
                }
                let mode = if self.post_rate_guaranteed_safe {
                    PostRateMode::CheckProportionOnly
                } else {
                    PostRateMode::ComputeLnRate
                };
                let sol = solve_sy_for_pt_u256(
                    &self.params,
                    self.py_index_stored,
                    amount_in,
                    self.reserve_pct,
                    self.max_pt_out,
                    mode,
                )?;
                Ok(PendleReadonlyQuote {
                    amount_in,
                    amount_out: sol.net_pt_out,
                    fee_sy: sol.fee_sy,
                })
            }
        }
    }
}

/// Evaluates Pendle's post-trade spot exchange rate (`PT per 1 underlying asset`, `>= WAD`) using
/// **post-trade** `(new_total_pt, new_total_sy)` per `MarketMathCore.sol:224-244`.
fn post_trade_exchange_rate(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    new_total_pt: U256,
    new_total_sy: U256,
) -> Result<U256, ProtocolError> {
    let new_total_asset = mul_wad_down(new_total_sy, py_index_stored)?;
    let new_sum_reserves = new_total_pt
        .checked_add(new_total_asset)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let post_proportion = div_wad_down(new_total_pt, new_sum_reserves)?;
    if post_proportion <= MIN_MARKET_PROPORTION || post_proportion >= MAX_MARKET_PROPORTION {
        return Err(ProtocolError::PendleDomainError {
            detail: "post-trade Pendle market proportion outside (0.001, 0.96)",
        });
    }
    let one_minus_p = WAD
        .checked_sub(post_proportion)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let ratio = div_wad_down(post_proportion, one_minus_p)?;
    let ln_p = ln_wad(ratio)?;
    let logit_shift = div_signed_by_u256(ln_p, params.rate_scalar)?;
    let rate_i = params
        .rate_anchor
        .checked_add(logit_shift)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let wad_i = I256::try_from(WAD).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if rate_i < wad_i {
        return Ok(WAD);
    }
    Ok(rate_i.into_raw())
}

/// Quotes an exact-input swap on a Pendle v3/v4 logit AMM market (`PT -> SY` or `SY -> PT`) using
/// the canonical [`DEFAULT_RESERVE_FEE_PERCENT`] (`80%` treasury share per `MarketMathCore.sol`).
///
/// Strictly enforces:
/// - `now_timestamp < expiry` (otherwise [`ProtocolError::MarketExpired`])
/// - Convex logit proportion domain `(0.001, 0.96)`
/// - Directional rounding strictly against the trader
/// - Treasury fee deduction from post-state `total_sy` and post-trade `last_ln_implied_rate`
///   computed from `(total_pt_after, total_sy_after)` (`MarketMathCore.sol:203-244`).
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::MarketExpired`],
/// [`ProtocolError::PendleDomainError`], [`ProtocolError::InsufficientLiquidity`], or
/// [`ProtocolError::Math`].
pub fn quote_pendle_exact_in(
    state: &PendleMarketState,
    direction: PendleSwapDirection,
    amount_in: U256,
    now_timestamp: u64,
) -> Result<PendleSwapQuote, ProtocolError> {
    quote_pendle_exact_in_with_reserve_fee(
        state,
        direction,
        amount_in,
        now_timestamp,
        DEFAULT_RESERVE_FEE_PERCENT,
    )
}

/// Quotes an exact-input Pendle v3/v4 logit AMM swap with an explicit `reserve_fee_percent`.
///
/// `reserve_fee_percent` (`0..=100`) specifies the percentage of swap fees routed out of market
/// SY reserves to the Pendle treasury per `MarketMathCore.sol:203-244`.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::MarketExpired`], [`ProtocolError::PendleDomainError`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
#[expect(
    clippy::too_many_lines,
    reason = "closed 2-direction Pendle logit AMM swap quote with treasury fee deduction and post-trade implied rate"
)]
pub fn quote_pendle_exact_in_with_reserve_fee(
    state: &PendleMarketState,
    direction: PendleSwapDirection,
    amount_in: U256,
    now_timestamp: u64,
    reserve_fee_percent: u8,
) -> Result<PendleSwapQuote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if reserve_fee_percent > 100 {
        return Err(ProtocolError::InvalidParameters(
            "Pendle reserve_fee_percent must be <= 100",
        ));
    }
    if let Some(amt_u128) = u256_to_u128_opt(amount_in)
        && let Some(built) =
            try_build_fast_ctx_only(state, direction, now_timestamp, reserve_fee_percent)?
    {
        let ctx = &built.ctx;
        match direction {
            PendleSwapDirection::PtForSy => {
                if let Some(sol) = ctx.quote_pt_for_sy_fast(amt_u128)
                    && let Some(new_ln_rate) =
                        ctx.post_trade_exchange_rate_and_ln_rate(sol.new_total_pt, sol.new_total_sy)
                    && let Ok(new_total_pt_i128) = i128::try_from(sol.new_total_pt)
                    && let Ok(new_total_sy_i128) = i128::try_from(sol.new_total_sy)
                {
                    return Ok(PendleSwapQuote {
                        amount_in,
                        amount_out: u128_to_u256(sol.net_sy_out),
                        fee_sy: u128_to_u256(sol.fee_sy),
                        treasury_fee_sy: u128_to_u256(sol.treasury_fee_sy),
                        post_state: PendleMarketState {
                            total_pt: new_total_pt_i128,
                            total_sy: new_total_sy_i128,
                            last_ln_implied_rate: new_ln_rate,
                            ..*state
                        },
                    });
                }
            }
            PendleSwapDirection::SyForPt => {
                if let Some(sol) = ctx.solve_sy_for_pt_fast(amt_u128, None)
                    && let Some(new_ln_rate) =
                        ctx.post_trade_exchange_rate_and_ln_rate(sol.new_total_pt, sol.new_total_sy)
                    && let Ok(new_total_pt_i128) = i128::try_from(sol.new_total_pt)
                    && let Ok(new_total_sy_i128) = i128::try_from(sol.new_total_sy)
                {
                    return Ok(PendleSwapQuote {
                        amount_in,
                        amount_out: u128_to_u256(sol.pt_out),
                        fee_sy: u128_to_u256(sol.fee_sy),
                        treasury_fee_sy: u128_to_u256(sol.treasury_fee_sy),
                        post_state: PendleMarketState {
                            total_pt: new_total_pt_i128,
                            total_sy: new_total_sy_i128,
                            last_ln_implied_rate: new_ln_rate,
                            ..*state
                        },
                    });
                }
            }
        }
    }

    let params = derive_logit_params(state, now_timestamp)?;
    let reserve_pct = U256::from(reserve_fee_percent);
    let hundred = U256::from(100u64);

    match direction {
        PendleSwapDirection::PtForSy => {
            let new_total_pt = params
                .total_pt
                .checked_add(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let pre_fee_rate = pre_fee_exchange_rate(&params, new_total_pt)?;
            // Selling PT: fee increases PT-per-asset rate (rounded UP) -> LESS SY out.
            let post_fee_rate = mul_wad_up(pre_fee_rate, params.fee_rate)?;
            let pre_fee_asset_out = div_wad_down(amount_in, pre_fee_rate)?;
            let net_asset_out = div_wad_down(amount_in, post_fee_rate)?;
            let fee_asset = pre_fee_asset_out.saturating_sub(net_asset_out);

            // Match `MarketMathCore.sol:203-244`: apply treasury split in ASSET units BEFORE
            // converting to SY via `PYIndexLib.assetToSy` (`R2-M5`).
            let treasury_fee_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
            let net_sy_out = div_wad_down(net_asset_out, state.py_index_stored)?;
            let fee_sy = div_wad_up(fee_asset, state.py_index_stored)?;
            let treasury_fee_sy = div_wad_down(treasury_fee_asset, state.py_index_stored)?;
            let total_sy_removed = net_sy_out
                .checked_add(treasury_fee_sy)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            if total_sy_removed >= params.total_sy {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle PT->SY swap cannot drain SY reserve",
                });
            }
            let new_total_sy = params
                .total_sy
                .checked_sub(total_sy_removed)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            // Compute `last_ln_implied_rate` strictly from post-trade `(new_total_pt, new_total_sy)`.
            let post_rate = post_trade_exchange_rate(
                &params,
                state.py_index_stored,
                new_total_pt,
                new_total_sy,
            )?;
            let new_ln_rate = updated_ln_implied_rate(post_rate, params.time_to_expiry)?;
            Ok(PendleSwapQuote {
                amount_in,
                amount_out: net_sy_out,
                fee_sy,
                treasury_fee_sy,
                post_state: PendleMarketState {
                    total_pt: i128::try_from(new_total_pt)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    total_sy: i128::try_from(new_total_sy)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    last_ln_implied_rate: new_ln_rate,
                    ..*state
                },
            })
        }
        PendleSwapDirection::SyForPt => {
            let min_pt = mul_wad_up(params.sum_reserves, MIN_MARKET_PROPORTION)?
                .checked_add(U256::ONE)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            let max_pt_out = params.total_pt.saturating_sub(min_pt);
            let sol = solve_sy_for_pt_u256(
                &params,
                state.py_index_stored,
                amount_in,
                reserve_pct,
                max_pt_out,
                PostRateMode::ComputeLnRate,
            )?;
            Ok(PendleSwapQuote {
                amount_in,
                amount_out: sol.net_pt_out,
                fee_sy: sol.fee_sy,
                treasury_fee_sy: sol.treasury_fee_sy,
                post_state: PendleMarketState {
                    total_pt: i128::try_from(sol.new_total_pt)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    total_sy: i128::try_from(sol.new_total_sy)
                        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?,
                    last_ln_implied_rate: sol.new_ln_rate,
                    ..*state
                },
            })
        }
    }
}

#[derive(Clone, Copy)]
enum PostRateMode {
    CheckProportionOnly,
    ComputeLnRate,
}

struct SyForPtU256Solution {
    net_pt_out: U256,
    fee_sy: U256,
    treasury_fee_sy: U256,
    new_total_pt: U256,
    new_total_sy: U256,
    new_ln_rate: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "safeguarded U256 fallback solver for SyForPt shared by PreparedPendle and public quote"
)]
fn solve_sy_for_pt_u256(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    max_pt_out: U256,
    post_rate_mode: PostRateMode,
) -> Result<SyForPtU256Solution, ProtocolError> {
    let one = U256::ONE;
    let hundred = U256::from(100u64);
    let sum_reserves = params.sum_reserves;
    if max_pt_out.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Pendle market has no removable PT within proportion bounds",
        });
    }

    // Exact O(1) `post_fee_rate >= WAD` feasibility ceiling: for every valid
    // `x <= max_pt_out`, `required_sy(x) <= div_wad_up(x, py_index_stored)`.
    if exceeds_post_fee_floor_ceiling(max_pt_out, py_index_stored, amount_in) {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
        });
    }

    let max_net_asset_in = mul_wad_down(amount_in, py_index_stored).ok();
    let mut bracket = SyForPtBracket {
        lo: U256::ZERO,
        f_lo: U256::ZERO,
        lo_fee_asset: U256::ZERO,
        hi: max_pt_out,
        hi_eval: None,
        last_newton: None,
    };

    // Tighten initial upper bound using spot rate (verified before shrinking `hi`).
    let mut need_rate_floor_probe = true;
    if let Ok(amount_in_asset) = mul_wad_up(amount_in, py_index_stored)
        && let Ok(spot_post_rate) = div_wad_up(params.initial_exchange_rate, params.fee_rate)
        && let Ok(raw_est) = mul_wad_up(amount_in_asset, spot_post_rate)
    {
        let est_hi = raw_est.saturating_add(U256::from(16u64)).min(max_pt_out);
        if !est_hi.is_zero() && est_hi < max_pt_out {
            let eval = eval_sy_for_pt_rich(
                params,
                sum_reserves,
                py_index_stored,
                amount_in,
                reserve_pct,
                est_hi,
            )?;
            if !matches!(eval, SyForPtRichEval::Infeasible) {
                need_rate_floor_probe = false;
            }
            apply_rich_eval_to_bracket(
                &mut bracket,
                est_hi,
                eval,
                params,
                sum_reserves,
                py_index_stored,
                amount_in,
                max_net_asset_in,
                reserve_pct,
                max_pt_out,
            )?;
        }
    }

    // Closed-form `exp_wad` rate-floor probe hint (`rate_cap + 64`, always verified).
    if need_rate_floor_probe
        && bracket.lo < bracket.hi
        && let Some(rate_cap) = estimate_rate_floor_cap(params, sum_reserves)
    {
        let probe = rate_cap.saturating_add(U256::from(64u64)).min(bracket.hi);
        if probe > bracket.lo && probe < bracket.hi {
            let eval = eval_sy_for_pt_rich(
                params,
                sum_reserves,
                py_index_stored,
                amount_in,
                reserve_pct,
                probe,
            )?;
            apply_rich_eval_to_bracket(
                &mut bracket,
                probe,
                eval,
                params,
                sum_reserves,
                py_index_stored,
                amount_in,
                max_net_asset_in,
                reserve_pct,
                max_pt_out,
            )?;
        }
    }

    run_sy_for_pt_newton_loop(
        &mut bracket,
        params,
        sum_reserves,
        py_index_stored,
        amount_in,
        max_net_asset_in,
        reserve_pct,
        max_pt_out,
    )?;

    // Reuse cached `(f_lo, lo_fee_asset)` without post-loop `required_sy_for_exact_pt_out`.
    let mut cached_post_rate: Option<U256> = None;
    let mut net_pt_out = bracket.lo;
    let mut req_sy_at_lo = bracket.f_lo;
    let mut fee_asset = bracket.lo_fee_asset;

    if matches!(post_rate_mode, PostRateMode::ComputeLnRate) && !net_pt_out.is_zero() {
        let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
        let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)?.min(amount_in);
        let cand_net_sy = amount_in.saturating_sub(cand_treasury);
        let rate_check = params
            .total_pt
            .checked_sub(net_pt_out)
            .zip(params.total_sy.checked_add(cand_net_sy))
            .and_then(|(pt_after, sy_after)| {
                post_trade_exchange_rate(params, py_index_stored, pt_after, sy_after).ok()
            });
        if let Some(rate) = rate_check {
            cached_post_rate = Some(rate);
        } else {
            let (retry_lo, retry_req, retry_fee, retry_hi_eval) =
                retry_sy_for_pt_on_post_rate_overflow(
                    params,
                    py_index_stored,
                    amount_in,
                    reserve_pct,
                    net_pt_out,
                )?;
            net_pt_out = retry_lo;
            req_sy_at_lo = retry_req;
            fee_asset = retry_fee;
            bracket.hi_eval = retry_hi_eval;
        }
    }

    if req_sy_at_lo < amount_in {
        let Some(next_pt) = net_pt_out.checked_add(one) else {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
            });
        };
        if next_pt > max_pt_out {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "Pendle SY->PT swap exceeds removable PT proportion bound",
            });
        }
        let already_over_budget = matches!(
            bracket.hi_eval,
            Some((x_hi, f_hi)) if x_hi == next_pt && f_hi > amount_in
        );
        if !already_over_budget {
            match required_sy_for_exact_pt_out(params, py_index_stored, next_pt) {
                Ok((req_sy_next, _)) if req_sy_next > amount_in => {}
                _ => {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "Pendle SY->PT swap hits logit domain / proportion limit before consuming amount_in",
                    });
                }
            }
        }
    }

    let treasury_fee_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
    let treasury_fee_sy = div_wad_down(treasury_fee_asset, py_index_stored)?.min(amount_in);
    let fee_sy = div_wad_up(fee_asset, py_index_stored)?;
    let net_sy_to_market = amount_in
        .checked_sub(treasury_fee_sy)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let new_total_pt = params
        .total_pt
        .checked_sub(net_pt_out)
        .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
    let new_total_sy = params
        .total_sy
        .checked_add(net_sy_to_market)
        .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
    let new_ln_rate = match post_rate_mode {
        PostRateMode::ComputeLnRate => {
            let post_rate = match cached_post_rate {
                Some(rate) => rate,
                None => {
                    post_trade_exchange_rate(params, py_index_stored, new_total_pt, new_total_sy)?
                }
            };
            updated_ln_implied_rate(post_rate, params.time_to_expiry)?
        }
        PostRateMode::CheckProportionOnly => {
            check_post_trade_proportion_exact(py_index_stored, new_total_pt, new_total_sy)?;
            0
        }
    };
    let _ =
        i128::try_from(new_total_pt).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let _ =
        i128::try_from(new_total_sy).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    Ok(SyForPtU256Solution {
        net_pt_out,
        fee_sy,
        treasury_fee_sy,
        new_total_pt,
        new_total_sy,
        new_ln_rate,
    })
}

#[derive(Clone, Copy)]
struct SyForPtPlateauMeta {
    proportion: U256,
    pre_fee_rate: U256,
    post_fee_rate: U256,
}

#[derive(Clone, Copy)]
enum SyForPtRichEval {
    Feasible {
        req_sy: U256,
        fee_asset: U256,
        meta: SyForPtPlateauMeta,
    },
    OverBudget {
        req_sy: U256,
        meta: SyForPtPlateauMeta,
    },
    Infeasible,
}

#[derive(Clone, Copy)]
enum PlateauInversion {
    ExactConverged {
        x: U256,
        req_sy: U256,
        fee_asset: U256,
        x_next: U256,
        req_sy_next: U256,
    },
    AdvanceLo {
        x: U256,
        req_sy: U256,
        fee_asset: U256,
    },
}

fn eval_sy_for_pt_rich(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    cand_pt: U256,
) -> Result<SyForPtRichEval, ProtocolError> {
    let Some(new_total_pt) = params.total_pt.checked_sub(cand_pt) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(proportion) = div_wad_down(new_total_pt, sum_reserves) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if proportion <= MIN_MARKET_PROPORTION || proportion >= MAX_MARKET_PROPORTION {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let Some(one_minus_p) = WAD.checked_sub(proportion) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(ratio) = div_wad_down(proportion, one_minus_p) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(ln_p) = ln_wad(ratio) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(logit_shift) = div_signed_by_u256(ln_p, params.rate_scalar) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Some(rate_i) = params.rate_anchor.checked_add(logit_shift) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(wad_i) = I256::try_from(WAD) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if rate_i < wad_i {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let pre_fee_rate = rate_i.into_raw();
    let Ok(post_fee_rate) = div_wad_down(pre_fee_rate, params.fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    if post_fee_rate < WAD {
        return Ok(SyForPtRichEval::Infeasible);
    }
    let Ok(net_asset_in) = div_wad_up(cand_pt, post_fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let Ok(pre_fee_asset_in) = div_wad_down(cand_pt, pre_fee_rate) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let Ok(req_sy) = div_wad_up(net_asset_in, py_index_stored) else {
        return Ok(SyForPtRichEval::Infeasible);
    };
    let meta = SyForPtPlateauMeta {
        proportion,
        pre_fee_rate,
        post_fee_rate,
    };
    if req_sy > amount_in {
        return Ok(SyForPtRichEval::OverBudget { req_sy, meta });
    }
    let hundred = U256::from(100u64);
    let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred)?;
    let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)?.min(amount_in);
    let cand_net_sy = amount_in.saturating_sub(cand_treasury);
    let cand_ok = params
        .total_sy
        .checked_add(cand_net_sy)
        .is_some_and(|sy_after| post_trade_proportion_ok(py_index_stored, new_total_pt, sy_after));
    if cand_ok {
        Ok(SyForPtRichEval::Feasible {
            req_sy,
            fee_asset,
            meta,
        })
    } else {
        Ok(SyForPtRichEval::Infeasible)
    }
}

fn estimate_rate_floor_cap(params: &DerivedLogitParams, sum_reserves: U256) -> Option<U256> {
    let fee_rate_i = I256::try_from(params.fee_rate).ok()?;
    let delta_rate = fee_rate_i.checked_sub(params.rate_anchor)?;
    let z_mag = mul_wad_down(delta_rate.unsigned_abs(), params.rate_scalar).ok()?;
    let z_pos = I256::try_from(z_mag).ok()?;
    let z_i = if delta_rate.is_negative() {
        z_pos.checked_neg()?
    } else {
        z_pos
    };
    let r = exp_wad(z_i, Rounding::Down).ok()?;
    let denom = r.checked_add(WAD)?;
    let min_pt_rate = mul_div_down(sum_reserves, r, denom).ok()?;
    Some(params.total_pt.saturating_sub(min_pt_rate))
}

#[expect(
    clippy::too_many_arguments,
    reason = "pure integer O(1) constant-proportion plateau inversion over precomputed Pendle parameters"
)]
fn try_plateau_inversion(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: U256,
    reserve_pct: U256,
    meta: SyForPtPlateauMeta,
    lo: U256,
    hi: U256,
    max_pt_out: U256,
) -> Option<PlateauInversion> {
    let x_plateau = mul_wad_down(max_net_asset_in, meta.post_fee_rate).ok()?;
    if x_plateau.is_zero() || x_plateau < lo || x_plateau > hi {
        return None;
    }
    let pt_after = params.total_pt.checked_sub(x_plateau)?;
    if div_wad_down(pt_after, sum_reserves).ok()? != meta.proportion {
        return None;
    }
    let net_asset_in = div_wad_up(x_plateau, meta.post_fee_rate).ok()?;
    let pre_fee_asset_in = div_wad_down(x_plateau, meta.pre_fee_rate).ok()?;
    let fee_asset = net_asset_in.saturating_sub(pre_fee_asset_in);
    let req_sy = div_wad_up(net_asset_in, py_index_stored).ok()?;
    if req_sy > amount_in {
        return None;
    }
    let hundred = U256::from(100u64);
    let cand_treasury_asset = mul_div_down(fee_asset, reserve_pct, hundred).ok()?;
    let cand_treasury = div_wad_down(cand_treasury_asset, py_index_stored)
        .ok()?
        .min(amount_in);
    let cand_net_sy = amount_in.saturating_sub(cand_treasury);
    let sy_after = params.total_sy.checked_add(cand_net_sy)?;
    if !post_trade_proportion_ok(py_index_stored, pt_after, sy_after) {
        return None;
    }
    if let Some(x_next) = x_plateau.checked_add(U256::ONE)
        && x_next <= max_pt_out
        && let Some(pt_next) = params.total_pt.checked_sub(x_next)
        && div_wad_down(pt_next, sum_reserves).ok() == Some(meta.proportion)
        && let Ok(net_asset_next) = div_wad_up(x_next, meta.post_fee_rate)
        && let Ok(req_sy_next) = div_wad_up(net_asset_next, py_index_stored)
        && req_sy_next > amount_in
    {
        return Some(PlateauInversion::ExactConverged {
            x: x_plateau,
            req_sy,
            fee_asset,
            x_next,
            req_sy_next,
        });
    }
    Some(PlateauInversion::AdvanceLo {
        x: x_plateau,
        req_sy,
        fee_asset,
    })
}

fn compute_sy_for_pt_newton_step(
    params: &DerivedLogitParams,
    sum_reserves: U256,
    x: U256,
    req_sy: U256,
    amount_in: U256,
    meta: SyForPtPlateauMeta,
) -> Option<U256> {
    if x.is_zero() || req_sy.is_zero() {
        return None;
    }
    let one_minus_p = WAD.checked_sub(meta.proportion)?;
    let p_1mp = mul_wad_down(meta.proportion, one_minus_p).ok()?;
    let pre_times_scalar = mul_wad_down(meta.pre_fee_rate, params.rate_scalar).ok()?;
    let rs_p_1mp = mul_wad_down(pre_times_scalar, p_1mp).ok()?;
    let denom_x = mul_wad_down(sum_reserves, rs_p_1mp).ok()?;
    if denom_x.is_zero() {
        return None;
    }
    let elasticity_wad = WAD.checked_add(div_wad_down(x, denom_x).ok()?)?;
    let f_prime_scaled = mul_wad_down(req_sy, elasticity_wad).ok()?;
    if f_prime_scaled.is_zero() {
        return None;
    }
    match amount_in.cmp(&req_sy) {
        core::cmp::Ordering::Greater => {
            let diff = amount_in.saturating_sub(req_sy);
            let step = mul_div_down(diff, x, f_prime_scaled).ok()?.max(U256::ONE);
            x.checked_add(step)
        }
        core::cmp::Ordering::Less => {
            let diff = req_sy.saturating_sub(amount_in);
            let step = mul_div_down(diff, x, f_prime_scaled).ok()?.max(U256::ONE);
            x.checked_sub(step)
        }
        core::cmp::Ordering::Equal => Some(x),
    }
}

struct SyForPtBracket {
    lo: U256,
    f_lo: U256,
    lo_fee_asset: U256,
    hi: U256,
    hi_eval: Option<(U256, U256)>,
    last_newton: Option<(U256, U256, SyForPtPlateauMeta)>,
}

fn exceeds_post_fee_floor_ceiling(hi: U256, py_index_stored: U256, amount_in: U256) -> bool {
    div_wad_up(hi, py_index_stored).is_ok_and(|max_possible_sy| max_possible_sy < amount_in)
}

#[expect(
    clippy::too_many_arguments,
    reason = "applies a verified probe evaluation and optional O(1) plateau inversion to the bracket"
)]
fn apply_rich_eval_to_bracket(
    bracket: &mut SyForPtBracket,
    cand: U256,
    eval: SyForPtRichEval,
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: Option<U256>,
    reserve_pct: U256,
    max_pt_out: U256,
) -> Result<(), ProtocolError> {
    let one = U256::ONE;
    let meta_opt = match eval {
        SyForPtRichEval::Feasible {
            req_sy,
            fee_asset,
            meta,
        } => {
            if cand >= bracket.lo {
                bracket.lo = cand;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
            }
            bracket.last_newton = Some((cand, req_sy, meta));
            Some(meta)
        }
        SyForPtRichEval::OverBudget { req_sy, meta } => {
            bracket.hi = cand.saturating_sub(one);
            bracket.hi_eval = Some((cand, req_sy));
            bracket.last_newton = Some((cand, req_sy, meta));
            Some(meta)
        }
        SyForPtRichEval::Infeasible => {
            bracket.hi = cand.saturating_sub(one);
            bracket.hi_eval = None;
            bracket.last_newton = None;
            if exceeds_post_fee_floor_ceiling(bracket.hi, py_index_stored, amount_in) {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "Pendle SY->PT swap hits logit domain / proportion limit before consuming amount_in",
                });
            }
            None
        }
    };

    if let (Some(meta), Some(max_asset)) = (meta_opt, max_net_asset_in)
        && bracket.lo < bracket.hi
        && let Some(hit) = try_plateau_inversion(
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            max_asset,
            reserve_pct,
            meta,
            bracket.lo,
            bracket.hi,
            max_pt_out,
        )
    {
        match hit {
            PlateauInversion::ExactConverged {
                x,
                req_sy,
                fee_asset,
                x_next,
                req_sy_next,
            } => {
                bracket.lo = x;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
                bracket.hi = x;
                bracket.hi_eval = Some((x_next, req_sy_next));
                bracket.last_newton = None;
            }
            PlateauInversion::AdvanceLo {
                x,
                req_sy,
                fee_asset,
            } if x > bracket.lo => {
                bracket.lo = x;
                bracket.f_lo = req_sy;
                bracket.lo_fee_asset = fee_asset;
                bracket.last_newton = Some((x, req_sy, meta));
            }
            PlateauInversion::AdvanceLo { .. } => {}
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "safeguarded integer Newton/secant/bisection convergence loop over SyForPtBracket"
)]
fn run_sy_for_pt_newton_loop(
    bracket: &mut SyForPtBracket,
    params: &DerivedLogitParams,
    sum_reserves: U256,
    py_index_stored: U256,
    amount_in: U256,
    max_net_asset_in: Option<U256>,
    reserve_pct: U256,
    max_pt_out: U256,
) -> Result<(), ProtocolError> {
    let one = U256::ONE;
    let mut stall_count: u8 = 0;
    while bracket.lo < bracket.hi {
        let width = bracket.hi.saturating_sub(bracket.lo);
        let bisection_mid = bracket
            .lo
            .checked_add(width.saturating_add(one) >> 1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        let mut used_fast_step = false;
        let mid = if stall_count < 2 && width > U256::from(4u64) {
            let newton_cand = bracket
                .last_newton
                .and_then(|(x_n, req_n, meta_n)| {
                    compute_sy_for_pt_newton_step(
                        params,
                        sum_reserves,
                        x_n,
                        req_n,
                        amount_in,
                        meta_n,
                    )
                })
                .filter(|&c| c > bracket.lo && c <= bracket.hi);
            if let Some(cand) = newton_cand {
                used_fast_step = true;
                cand
            } else if let Some((x_hi, f_hi)) = bracket.hi_eval
                && f_hi > bracket.f_lo
                && amount_in >= bracket.f_lo
            {
                let dx = x_hi.saturating_sub(bracket.lo);
                let df = f_hi.saturating_sub(bracket.f_lo);
                let target = amount_in.saturating_sub(bracket.f_lo);
                mul_div_down(dx, target, df).map_or(bisection_mid, |step| {
                    used_fast_step = true;
                    bracket
                        .lo
                        .saturating_add(step)
                        .max(bracket.lo.saturating_add(one))
                        .min(bracket.hi)
                })
            } else {
                bisection_mid
            }
        } else {
            bisection_mid
        };

        let eval = eval_sy_for_pt_rich(
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            reserve_pct,
            mid,
        )?;
        apply_rich_eval_to_bracket(
            bracket,
            mid,
            eval,
            params,
            sum_reserves,
            py_index_stored,
            amount_in,
            max_net_asset_in,
            reserve_pct,
            max_pt_out,
        )?;

        let new_width = bracket.hi.saturating_sub(bracket.lo);
        if used_fast_step && new_width > (width >> 1) {
            stall_count = stall_count.saturating_add(1);
        } else {
            stall_count = 0;
        }
    }
    Ok(())
}

type RetrySyForPtResult = (U256, U256, U256, Option<(U256, U256)>);

fn retry_sy_for_pt_on_post_rate_overflow(
    params: &DerivedLogitParams,
    py_index_stored: U256,
    amount_in: U256,
    reserve_pct: U256,
    upper_exclusive: U256,
) -> Result<RetrySyForPtResult, ProtocolError> {
    let one = U256::ONE;
    let hundred = U256::from(100u64);
    let mut retry_lo = U256::ZERO;
    let mut retry_hi = upper_exclusive.saturating_sub(one);
    let mut retry_hi_eval: Option<(U256, U256)> = None;
    while retry_lo < retry_hi {
        let mid = retry_lo
            .checked_add(retry_hi.saturating_sub(retry_lo).saturating_add(one) >> 1)
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        match eval_sy_for_pt_candidate(params, py_index_stored, amount_in, reserve_pct, mid)? {
            SyForPtEval::Feasible { req_sy } if req_sy <= amount_in => {
                let (_, cand_fee_asset) =
                    required_sy_for_exact_pt_out(params, py_index_stored, mid)?;
                let t_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred)?;
                let t_sy = div_wad_down(t_asset, py_index_stored)?.min(amount_in);
                let net_sy = amount_in.saturating_sub(t_sy);
                let ok = params
                    .total_pt
                    .checked_sub(mid)
                    .zip(params.total_sy.checked_add(net_sy))
                    .is_some_and(|(pt_after, sy_after)| {
                        post_trade_exchange_rate(params, py_index_stored, pt_after, sy_after)
                            .is_ok()
                    });
                if ok {
                    retry_lo = mid;
                } else {
                    retry_hi = mid.saturating_sub(one);
                    retry_hi_eval = None;
                }
            }
            SyForPtEval::OverBudget { req_sy } => {
                retry_hi = mid.saturating_sub(one);
                retry_hi_eval = Some((mid, req_sy));
            }
            SyForPtEval::Feasible { .. } | SyForPtEval::Infeasible => {
                retry_hi = mid.saturating_sub(one);
                retry_hi_eval = None;
            }
        }
    }
    let (req, fee) = if retry_lo.is_zero() {
        (U256::ZERO, U256::ZERO)
    } else {
        required_sy_for_exact_pt_out(params, py_index_stored, retry_lo)?
    };
    Ok((retry_lo, req, fee, retry_hi_eval))
}

/// Computes post-maturity PT redemption into SY (`1 PT -> 1e18 / py_index_stored SY`, rounded down).
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] or [`ProtocolError::Math`] if `py_index_stored == 0`.
pub fn quote_pendle_post_maturity_redeem(
    pt_amount: U256,
    py_index_stored: U256,
) -> Result<U256, ProtocolError> {
    if pt_amount.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }
    if py_index_stored.is_zero() {
        return Err(ProtocolError::InvalidParameters(
            "Pendle py_index_stored must be non-zero",
        ));
    }
    div_wad_down(pt_amount, py_index_stored)
}

/// Computes the implied annualized fixed yield in basis points from `last_ln_implied_rate`
/// (`APY = exp(ln_implied_rate) - 1`).
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on exponential overflow.
pub fn implied_apy_bps(last_ln_implied_rate: u64) -> Result<u32, ProtocolError> {
    let rate_i = I256::try_from(last_ln_implied_rate)
        .map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    let growth = exp_wad(rate_i, Rounding::Down)?;
    let net_yield = growth.saturating_sub(WAD);
    let bps = mul_div_down(net_yield, U256::from(10_000u64), WAD)?;
    u32::try_from(bps).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn updated_ln_implied_rate(exchange_rate: U256, time_to_expiry: u64) -> Result<u64, ProtocolError> {
    if exchange_rate <= WAD || time_to_expiry == 0 {
        return Ok(0);
    }
    let ln_rate = ln_wad(exchange_rate)?;
    if ln_rate.is_negative() {
        return Ok(0);
    }
    let annualized = mul_div_down(
        ln_rate.into_raw(),
        U256::from(IMPLIED_RATE_TIME),
        U256::from(time_to_expiry),
    )?;
    u64::try_from(annualized).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))
}

fn div_signed_by_u256(signed_wad: I256, denom_wad: U256) -> Result<I256, ProtocolError> {
    let neg = signed_wad.is_negative();
    let mag = mul_div_down(signed_wad.unsigned_abs(), WAD, denom_wad)?;
    let pos = I256::try_from(mag).map_err(|_| ProtocolError::Math(KernelMathError::Overflow))?;
    if neg {
        pos.checked_neg()
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))
    } else {
        Ok(pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sy_for_pt_over_capacity_returns_insufficient_liquidity_instead_of_swallowing_sy() {
        let now = 1_750_000_000u64;
        let expiry = now + (IMPLIED_RATE_TIME / 2);
        let state = PendleMarketState {
            total_pt: 1_000_000_000_000_000_000_000_000i128,
            total_sy: 1_000_000_000_000_000_000_000_000i128,
            total_lp: 1_000_000_000_000_000_000_000_000i128,
            expiry,
            scalar_root: 50_000_000_000_000_000_000i128,
            initial_anchor: 1_050_000_000_000_000_000i128,
            ln_fee_rate_root: 10_000_000_000_000_000u64,
            last_ln_implied_rate: 100_000_000_000_000_000u64,
            py_index_stored: WAD,
        };
        let huge_sy = U256::from(10_000_000u64) * WAD;
        let err = quote_pendle_exact_in(&state, PendleSwapDirection::SyForPt, huge_sy, now)
            .expect_err(
                "10M SY into 1M/1M Pendle market MUST fail closed with InsufficientLiquidity",
            );
        assert!(
            matches!(err, ProtocolError::InsufficientLiquidity { .. }),
            "expected InsufficientLiquidity, got {err:?}"
        );
    }

    #[test]
    fn sy_for_pt_matches_reference_across_normal_near_cap_and_infeasible_regimes() {
        let now = 1_750_000_000u64;
        for (depth_start, depth_span) in [(10u64, 1_490u64), (4_000, 5_500), (12_000, 38_000)] {
            for i in 0..48u64 {
                let days_left = 14u64.saturating_add(i.saturating_mul(37) % 330);
                let pt_units =
                    200_000i128.saturating_add(i128::from(i.saturating_mul(17_389) % 4_800_000));
                let sy_units =
                    200_000i128.saturating_add(i128::from(i.saturating_mul(29_173) % 4_800_000));
                let py_bps = 9_600u64.saturating_add(i.saturating_mul(13) % 2_800);
                let state = PendleMarketState {
                    total_pt: pt_units.saturating_mul(1_000_000_000_000_000_000i128),
                    total_sy: sy_units.saturating_mul(1_000_000_000_000_000_000i128),
                    total_lp: pt_units
                        .saturating_add(sy_units)
                        .saturating_mul(500_000_000_000_000_000i128),
                    expiry: now.saturating_add(days_left.saturating_mul(86_400)),
                    scalar_root: 50_000_000_000_000_000_000i128,
                    initial_anchor: 1_050_000_000_000_000_000i128,
                    ln_fee_rate_root: 5_000_000_000_000_000u64.saturating_add(
                        (i.saturating_mul(101) % 25).saturating_mul(1_000_000_000_000_000u64),
                    ),
                    last_ln_implied_rate: 30_000_000_000_000_000u64.saturating_add(
                        (i.saturating_mul(9_973) % 200_000).saturating_mul(1_000_000_000_000u64),
                    ),
                    py_index_stored: U256::from(py_bps).saturating_mul(WAD / U256::from(10_000u64)),
                };
                let pt_u256 = U256::from(state.total_pt.unsigned_abs());
                let depth_bps = depth_start.saturating_add(i.saturating_mul(113) % depth_span);
                let amount_in = mul_div_down(pt_u256, U256::from(depth_bps), U256::from(10_000u64))
                    .unwrap_or(WAD)
                    .max(U256::ONE);
                let reserve_pct = u8::try_from(i.saturating_mul(17) % 101).unwrap_or(80);
                let fast = quote_pendle_exact_in_with_reserve_fee(
                    &state,
                    PendleSwapDirection::SyForPt,
                    amount_in,
                    now,
                    reserve_pct,
                )
                .ok()
                .map(|q| q.amount_out);
                let reference = ref_pendle_sy_for_pt_net_out(&state, amount_in, now, reserve_pct);
                assert_eq!(
                    fast, reference,
                    "0-wei parity mismatch at depth_start={depth_start}, i={i}"
                );
            }
        }
    }

    #[test]
    fn sy_for_pt_matches_reference_at_py_index_and_plateau_boundaries() {
        let now = 1_750_000_000u64;
        let expiry = now.saturating_add(IMPLIED_RATE_TIME / 2);
        let py_indices = [
            WAD / U256::from(2u64),
            U256::from(9_500u64).saturating_mul(WAD / U256::from(10_000u64)),
            WAD,
            U256::from(25_000u64).saturating_mul(WAD / U256::from(10_000u64)),
        ];
        for py_index in py_indices {
            let state = PendleMarketState {
                total_pt: 1_000_000_000_000_000_000_000_000i128,
                total_sy: 1_000_000_000_000_000_000_000_000i128,
                total_lp: 1_000_000_000_000_000_000_000_000i128,
                expiry,
                scalar_root: 50_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 10_000_000_000_000_000u64,
                last_ln_implied_rate: 60_000_000_000_000_000u64,
                py_index_stored: py_index,
            };
            let Ok(params) = derive_logit_params(&state, now) else {
                continue;
            };
            let Some(sum_reserves) = params.total_pt.checked_add(params.total_asset) else {
                continue;
            };
            // Probe dust inputs, exact proportion-bucket edge transitions, and rate-floor boundary.
            let mut probe_pts = vec![U256::from(1u64), U256::from(2u64), U256::from(17u64)];
            let bucket_step = sum_reserves / WAD;
            if !bucket_step.is_zero() {
                let edge_x = bucket_step.saturating_mul(U256::from(1_000u64));
                for delta in 0..=4u64 {
                    probe_pts.push(
                        edge_x
                            .saturating_sub(U256::from(2u64))
                            .saturating_add(U256::from(delta)),
                    );
                }
            }
            if let Some(rate_cap) = estimate_rate_floor_cap(&params, sum_reserves) {
                for delta in 0..=8u64 {
                    probe_pts.push(
                        rate_cap
                            .saturating_sub(U256::from(4u64))
                            .saturating_add(U256::from(delta)),
                    );
                }
            }
            for x in probe_pts {
                if let Ok((req_sy, _)) = required_sy_for_exact_pt_out(&params, py_index, x) {
                    for adj in [
                        req_sy.saturating_sub(U256::ONE),
                        req_sy,
                        req_sy.saturating_add(U256::ONE),
                    ] {
                        if adj.is_zero() {
                            continue;
                        }
                        let fast =
                            quote_pendle_exact_in(&state, PendleSwapDirection::SyForPt, adj, now)
                                .ok()
                                .map(|q| q.amount_out);
                        let reference = ref_pendle_sy_for_pt_net_out(
                            &state,
                            adj,
                            now,
                            DEFAULT_RESERVE_FEE_PERCENT,
                        );
                        assert_eq!(
                            fast, reference,
                            "boundary parity mismatch for py_index={py_index}, adj={adj}"
                        );
                    }
                }
            }
        }
    }

    /// Reference 128-iter binary search for Pendle `SyForPt` matching the original implementation.
    fn ref_pendle_sy_for_pt_net_out(
        state: &PendleMarketState,
        amount_in: U256,
        now_timestamp: u64,
        reserve_fee_percent: u8,
    ) -> Option<U256> {
        let params = derive_logit_params(state, now_timestamp).ok()?;
        let reserve_pct = U256::from(reserve_fee_percent);
        let hundred = U256::from(100u64);
        let sum_reserves = params.total_pt.checked_add(params.total_asset)?;
        let min_pt = mul_wad_up(sum_reserves, MIN_MARKET_PROPORTION)
            .ok()?
            .checked_add(U256::ONE)?;
        let max_pt_out = params.total_pt.saturating_sub(min_pt);
        if max_pt_out.is_zero() {
            return None;
        }
        let one = U256::from(1u64);
        let mut lo = U256::ZERO;
        let mut hi = max_pt_out;
        while lo < hi {
            let mid = lo + ((hi - lo + one) >> 1);
            match required_sy_for_exact_pt_out(&params, state.py_index_stored, mid) {
                Ok((req_sy, cand_fee_asset)) if req_sy <= amount_in => {
                    let t_asset = mul_div_down(cand_fee_asset, reserve_pct, hundred).ok()?;
                    let t_sy = div_wad_down(t_asset, state.py_index_stored)
                        .ok()?
                        .min(amount_in);
                    let net_sy = amount_in.saturating_sub(t_sy);
                    let ok = params
                        .total_pt
                        .checked_sub(mid)
                        .zip(params.total_sy.checked_add(net_sy))
                        .is_some_and(|(pt_after, sy_after)| {
                            post_trade_exchange_rate(
                                &params,
                                state.py_index_stored,
                                pt_after,
                                sy_after,
                            )
                            .is_ok()
                        });
                    if ok {
                        lo = mid;
                    } else {
                        hi = mid.saturating_sub(one);
                    }
                }
                _ => {
                    hi = mid.saturating_sub(one);
                }
            }
        }
        let (req_sy_at_lo, _) = if lo.is_zero() {
            (U256::ZERO, U256::ZERO)
        } else {
            required_sy_for_exact_pt_out(&params, state.py_index_stored, lo).ok()?
        };
        if req_sy_at_lo < amount_in {
            let next_pt = lo.checked_add(one)?;
            if next_pt > max_pt_out {
                return None;
            }
            match required_sy_for_exact_pt_out(&params, state.py_index_stored, next_pt) {
                Ok((req_sy_next, _)) if req_sy_next > amount_in => {}
                _ => return None,
            }
        }
        Some(lo)
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

        /// Secant-bisection `SyForPt` solver matches reference binary search to 0 wei.
        #[test]
        fn sy_for_pt_secant_bisection_matches_reference_zero_wei(
            pt_units in 100_000i128..5_000_000i128,
            sy_units in 100_000i128..5_000_000i128,
            days_left in 7u64..365u64,
            amount_sy_milli in 1u128..500_000_000u128,
            py_index_bps in 9_500u64..12_500u64,
            reserve_pct in 0u8..=100u8,
        ) {
            let now = 1_750_000_000u64;
            let expiry = now + days_left * 86_400;
            let state = PendleMarketState {
                total_pt: pt_units * 1_000_000_000_000_000_000i128,
                total_sy: sy_units * 1_000_000_000_000_000_000i128,
                total_lp: (pt_units + sy_units) * 500_000_000_000_000_000i128,
                expiry,
                scalar_root: 50_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 10_000_000_000_000_000u64,
                last_ln_implied_rate: 100_000_000_000_000_000u64,
                py_index_stored: U256::from(py_index_bps) * (WAD / U256::from(10_000u64)),
            };
            let amount_in = U256::from(amount_sy_milli) * (WAD / U256::from(1_000u64));
            let fast = quote_pendle_exact_in_with_reserve_fee(
                &state,
                PendleSwapDirection::SyForPt,
                amount_in,
                now,
                reserve_pct,
            )
            .ok()
            .map(|q| q.amount_out);
            let reference = ref_pendle_sy_for_pt_net_out(&state, amount_in, now, reserve_pct);
            proptest::prop_assert_eq!(fast, reference);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential parity test across 3 Pendle market configs over 1,000 randomized inputs"
    )]
    fn pendle_prepared_matches_unprepared_across_1000_randomized_inputs() {
        let now = 1_750_000_000u64;
        let configs: [(i128, i128, u64, U256, u8); 3] = [
            (
                1_000_000i128 * 1_000_000_000_000_000_000,
                1_000_000i128 * 1_000_000_000_000_000_000,
                now + IMPLIED_RATE_TIME / 2,
                WAD,
                80,
            ),
            (
                2_500_000i128 * 1_000_000_000_000_000_000,
                800_000i128 * 1_000_000_000_000_000_000,
                now + 14 * 86_400,
                U256::from(1_150_000_000_000_000_000u128),
                0,
            ),
            (
                500_000i128 * 1_000_000_000_000_000_000,
                3_000_000i128 * 1_000_000_000_000_000_000,
                now + 300 * 86_400,
                U256::from(1_042_000_000_000_000_000u128),
                100,
            ),
        ];

        let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for (cfg_idx, &(pt, sy, expiry, py_index, reserve_pct)) in configs.iter().enumerate() {
            let state = PendleMarketState {
                total_pt: pt,
                total_sy: sy,
                total_lp: i128::midpoint(pt, sy),
                expiry,
                scalar_root: 50_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 10_000_000_000_000_000u64,
                last_ln_implied_rate: 80_000_000_000_000_000u64,
                py_index_stored: py_index,
            };

            for direction in [PendleSwapDirection::PtForSy, PendleSwapDirection::SyForPt] {
                let mut prepared =
                    PreparedPendle::prepare(&state, direction, now, reserve_pct).expect("prepare");

                // Boundary + error cases first.
                let edge_amounts = [
                    U256::ZERO,
                    U256::ONE,
                    U256::from(1_000u64),
                    U256::from(10_000_000_000_000u64),
                    U256::from(10_000_000u64) * WAD,
                ];
                for amt in edge_amounts {
                    let unprep = quote_pendle_exact_in_with_reserve_fee(
                        &state,
                        direction,
                        amt,
                        now,
                        reserve_pct,
                    )
                    .map(|q| PendleReadonlyQuote {
                        amount_in: q.amount_in,
                        amount_out: q.amount_out,
                        fee_sy: q.fee_sy,
                    });
                    let prep = prepared.quote(amt);
                    assert_eq!(
                        (
                            prep.as_ref().ok(),
                            prep.as_ref().err().map(core::mem::discriminant),
                        ),
                        (
                            unprep.as_ref().ok(),
                            unprep.as_ref().err().map(core::mem::discriminant),
                        ),
                        "Pendle edge mismatch cfg={cfg_idx} dir={direction:?} amt={amt}"
                    );
                }

                // 1,000 deterministic randomized inputs across 6 decades of magnitude.
                for i in 0..1_000usize {
                    let r = next_u64();
                    let amt = match i % 5 {
                        0 => U256::from(1 + (r % 10_000)),
                        1 => U256::from(1 + (r % 1_000_000)) * U256::from(1_000_000_000_000u64),
                        2 => U256::from(1 + (r % 250_000)) * WAD,
                        3 => U256::from(1 + (r % 900_000)) * WAD,
                        _ => U256::from(1 + (r % 5_000_000)) * WAD,
                    };
                    let unprep = quote_pendle_exact_in_with_reserve_fee(
                        &state,
                        direction,
                        amt,
                        now,
                        reserve_pct,
                    )
                    .map(|q| PendleReadonlyQuote {
                        amount_in: q.amount_in,
                        amount_out: q.amount_out,
                        fee_sy: q.fee_sy,
                    });
                    let prep = prepared.quote(amt);
                    assert_eq!(
                        (
                            prep.as_ref().ok(),
                            prep.as_ref().err().map(core::mem::discriminant),
                        ),
                        (
                            unprep.as_ref().ok(),
                            unprep.as_ref().err().map(core::mem::discriminant),
                        ),
                        "Pendle randomized mismatch cfg={cfg_idx} dir={direction:?} i={i} amt={amt}"
                    );
                }
            }

            // Expired market fails identically during prepare and direct quote.
            let expired_unprep = quote_pendle_exact_in_with_reserve_fee(
                &state,
                PendleSwapDirection::PtForSy,
                WAD,
                expiry,
                reserve_pct,
            );
            let expired_prep =
                PreparedPendle::prepare(&state, PendleSwapDirection::PtForSy, expiry, reserve_pct);
            assert!(expired_unprep.is_err() && expired_prep.is_err());
        }
    }

    #[test]
    fn recip64_and_recip128_match_exact_u256_division_across_adversarial_edges() {
        let edge_d64: [u64; 10] = [
            1,
            2,
            3,
            100,
            WAD_U64,
            (1u64 << 63) - 1,
            1u64 << 63,
            (1u64 << 63) + 1,
            u64::MAX - 1,
            u64::MAX,
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for d in edge_d64 {
            let r64 = Recip64::new(d);
            let d_u256 = U256::from(d);
            for case in 0..32u32 {
                let hi = match case {
                    0 => 0u128,
                    1 => u128::from(d.saturating_sub(1)),
                    _ => u128::from(next_u64() % d),
                };
                let lo = match case {
                    0 => 0u128,
                    1 => u128::MAX,
                    2 => 1u128,
                    _ => (u128::from(next_u64()) << 64) | u128::from(next_u64()),
                };
                let (q, rem) = r64.div_rem_u256(hi, lo).expect("hi < d fits in u128");
                let num = (u128_to_u256(hi) << 128) | u128_to_u256(lo);
                assert_eq!(u128_to_u256(q), num / d_u256, "Recip64 q mismatch d={d}");
                assert_eq!(U256::from(rem), num % d_u256, "Recip64 rem mismatch d={d}");
            }
            assert!(r64.div_rem_u256(u128::from(d), 0).is_none());
        }

        let edge_d128: [u128; 10] = [
            1,
            WAD_U128,
            u128::from(u64::MAX),
            1u128 << 64,
            (1u128 << 64) + 1,
            4_000_000_000_000_000_000_000_000,
            1u128 << 127,
            (1u128 << 127) | u128::from(u64::MAX),
            u128::MAX - 1,
            u128::MAX,
        ];
        for d in edge_d128 {
            let r128 = Recip128::new(d);
            let d_u256 = u128_to_u256(d);
            for case in 0..32u32 {
                let hi = match case {
                    0 => 0u128,
                    1 => d.saturating_sub(1),
                    2 => d >> 1,
                    _ => ((u128::from(next_u64()) << 64) | u128::from(next_u64())) % d,
                };
                let lo = match case {
                    0 => 0u128,
                    1 => u128::MAX,
                    2 => 1u128,
                    _ => (u128::from(next_u64()) << 64) | u128::from(next_u64()),
                };
                let (q, rem) = r128.div_rem_u256(hi, lo).expect("hi < d fits in u128");
                let num = (u128_to_u256(hi) << 128) | u128_to_u256(lo);
                assert_eq!(u128_to_u256(q), num / d_u256, "Recip128 q mismatch d={d}");
                assert_eq!(
                    u128_to_u256(rem),
                    num % d_u256,
                    "Recip128 rem mismatch d={d}"
                );
            }
            assert!(r128.div_rem_u256(d, 0).is_none());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "multi-regime Pendle fast-path vs U256 differential parity test"
    )]
    fn pendle_fast_path_matches_u256_fallback_across_dust_huge_py_index_and_random_order() {
        let now = 1_750_000_000u64;
        let expiry = now.saturating_add(IMPLIED_RATE_TIME / 3);
        let configs = [
            // Dust reserves (sum_reserves < WAD), huge py_index > u64::MAX (U256 fallback),
            // skewed py_index != WAD, and deep balanced py_index == WAD.
            (
                500_000_000_000_000_000i128,
                500_000_000_000_000_000i128,
                WAD,
                80u8,
            ),
            (
                2_000_000_000_000_000_000_000_000i128,
                100_000_000_000_000_000_000_000i128,
                U256::from(20u64) * WAD,
                80u8,
            ),
            (
                1_200_000_000_000_000_000_000_000i128,
                2_800_000_000_000_000_000_000_000i128,
                U256::from(1_150_000_000_000_000_000u64),
                50u8,
            ),
            (
                15_000_000_000_000_000_000_000_000i128,
                12_000_000_000_000_000_000_000_000i128,
                WAD,
                0u8,
            ),
        ];

        for (cfg_idx, (pt, sy, py_index, reserve_pct)) in configs.into_iter().enumerate() {
            let state = PendleMarketState {
                total_pt: pt,
                total_sy: sy,
                total_lp: i128::midpoint(pt, sy),
                expiry,
                scalar_root: 45_000_000_000_000_000_000i128,
                initial_anchor: 1_050_000_000_000_000_000i128,
                ln_fee_rate_root: 12_000_000_000_000_000u64,
                last_ln_implied_rate: 95_000_000_000_000_000u64,
                py_index_stored: py_index,
            };
            let params = derive_logit_params(&state, now).expect("derive");
            let min_pt = mul_wad_up(params.sum_reserves, MIN_MARKET_PROPORTION)
                .expect("min_pt")
                .saturating_add(U256::ONE);
            let max_pt_out = params.total_pt.saturating_sub(min_pt);

            let mut prep_sy =
                PreparedPendle::prepare(&state, PendleSwapDirection::SyForPt, now, reserve_pct)
                    .expect("prep sy");
            let mut prep_pt =
                PreparedPendle::prepare(&state, PendleSwapDirection::PtForSy, now, reserve_pct)
                    .expect("prep pt");

            let unit = U256::from(sy.unsigned_abs()) / U256::from(1_000u64);
            // Non-monotone shuffled multipliers exercising both warm hits and cold reseeds.
            let mults: [u64; 12] = [1, 400, 3, 250, 12, 80, 79, 81, 2, 600, 15, 5000];
            for m in mults {
                let amt = unit.saturating_mul(U256::from(m)).max(U256::ONE);
                let direct_sy = quote_pendle_exact_in_with_reserve_fee(
                    &state,
                    PendleSwapDirection::SyForPt,
                    amt,
                    now,
                    reserve_pct,
                );
                let u256_sy = solve_sy_for_pt_u256(
                    &params,
                    py_index,
                    amt,
                    U256::from(reserve_pct),
                    max_pt_out,
                    PostRateMode::ComputeLnRate,
                );
                let ro_sy = prep_sy.quote(amt);
                assert_eq!(
                    direct_sy.is_ok(),
                    u256_sy.is_ok(),
                    "cfg={cfg_idx} m={m} ok/err mismatch"
                );
                if let (Ok(d), Ok(u)) = (&direct_sy, &u256_sy) {
                    assert_eq!(
                        (
                            d.amount_out,
                            d.fee_sy,
                            d.treasury_fee_sy,
                            d.post_state.last_ln_implied_rate,
                            U256::from(d.post_state.total_pt.unsigned_abs()),
                            U256::from(d.post_state.total_sy.unsigned_abs()),
                        ),
                        (
                            u.net_pt_out,
                            u.fee_sy,
                            u.treasury_fee_sy,
                            u.new_ln_rate,
                            u.new_total_pt,
                            u.new_total_sy,
                        ),
                        "cfg={cfg_idx} m={m} sy quote mismatch"
                    );
                    let ro = ro_sy.expect("prepared sy ok");
                    assert_eq!((ro.amount_out, ro.fee_sy), (d.amount_out, d.fee_sy));
                } else if let (Err(de), Err(ue)) = (&direct_sy, &u256_sy) {
                    assert_eq!(
                        core::mem::discriminant(de),
                        core::mem::discriminant(ue),
                        "cfg={cfg_idx} m={m} err mismatch"
                    );
                    assert!(ro_sy.is_err(), "cfg={cfg_idx} m={m} prep should err");
                }

                let direct_pt = quote_pendle_exact_in_with_reserve_fee(
                    &state,
                    PendleSwapDirection::PtForSy,
                    amt,
                    now,
                    reserve_pct,
                );
                let ro_pt = prep_pt.quote(amt);
                assert_eq!(
                    direct_pt.as_ref().ok().map(|q| (q.amount_out, q.fee_sy)),
                    ro_pt.as_ref().ok().map(|q| (q.amount_out, q.fee_sy)),
                    "cfg={cfg_idx} m={m} PtForSy mismatch"
                );
            }
        }
    }
}

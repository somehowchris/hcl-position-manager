//! Exact `U256` ERC-4626 tokenized vault & LST conversion-edge math (`SPEC-06 §5.2`).
//!
//! Enforces:
//! - Strict `VaultPauseState` checks (`DepositsPaused`, `RedemptionsPaused`, `FullyPaused`)
//! - Strict `maxDeposit` / `maxRedeem` capacity cap enforcement
//! - Exact ERC-4626 directional rounding (`Rounding::Down` on `previewDeposit`/`previewRedeem`,
//!   `Rounding::Up` on `previewMint`/`previewWithdraw` and fee deductions).

use alloy_primitives::U256;
use hpm_kernel::{KernelMathError, Rounding};
use hpm_pool_state::{VaultPauseState, WrapperMode};

use crate::error::ProtocolError;
use crate::math::fixed::{BPS_DENOM, mul_div, mul_div_up, wide_mul_u128};
use crate::math::univ2::u256_to_u128;

/// Basis-point denominator in `u128` (`10_000 = 2^4 * 625 = 100%`).
const BPS_DENOM_U128: u128 = 10_000;
const BPS_ODD_U64: u64 = 625;
const BPS_ODD_U128: u128 = 625;
/// Maximum `amount: u128` for which `amount * 9_999 + 9_999 <= u128::MAX`.
const MAX_BPS_FAST_U128: u128 = (u128::MAX - 9_999) / 9_999;

/// Zero-`shrd` split of `u128` into little-endian `(lo, hi)` `u64` limbs.
#[expect(
    clippy::inline_always,
    reason = "zero-cost register split without byte-swizzling or `as` casts"
)]
#[inline(always)]
fn split_u128(val: u128) -> (u64, u64) {
    let lo = u64::try_from(val & u128::from(u64::MAX)).unwrap_or(0);
    let hi = u64::try_from(val >> 64).unwrap_or(0);
    (lo, hi)
}

/// Zero-cost join of little-endian `(lo, hi)` `u64` limbs into a `u128`.
#[expect(
    clippy::inline_always,
    reason = "zero-cost register join without `as` casts"
)]
#[inline(always)]
fn join_u128(lo: u64, hi: u64) -> u128 {
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Zero-byte-swizzle widening of `u128` into `U256`.
#[expect(
    clippy::inline_always,
    reason = "zero-cost u128-to-U256 widening on hot quote paths"
)]
#[inline(always)]
fn u128_to_u256(val: u128) -> U256 {
    let (lo, hi) = split_u128(val);
    U256::from_limbs([lo, hi, 0, 0])
}

/// Branchless check `cap < amt` for arbitrary `cap: U256` (including `U256::MAX`) and `amt: u128`.
#[expect(
    clippy::inline_always,
    reason = "3-instruction 4-limb cap comparison avoiding U256::cmp"
)]
#[inline(always)]
fn u256_lt_u128(cap: U256, amt: u128) -> bool {
    let [c0, c1, c2, c3] = *cap.as_limbs();
    (c2 | c3) == 0 && join_u128(c0, c1) < amt
}

/// Exact 4-limb `cap.saturating_sub(U256::from(amt))` avoiding out-of-line `ruint::overflowing_sub`.
#[expect(
    clippy::inline_always,
    reason = "inline 4-limb cap decrement handling U256::MAX in 5 instructions"
)]
#[inline(always)]
fn u256_saturating_sub_u128(cap: U256, amt: u128) -> U256 {
    let [c0, c1, c2, c3] = *cap.as_limbs();
    let (a0, a1) = split_u128(amt);
    let (r0, b0) = c0.overflowing_sub(a0);
    let (r1_mid, b1_first) = c1.overflowing_sub(a1);
    let (r1, b1_second) = r1_mid.overflowing_sub(u64::from(b0));
    let borrow = b1_first || b1_second;
    if (c2 | c3) == 0 {
        if borrow {
            U256::ZERO
        } else {
            U256::from_limbs([r0, r1, 0, 0])
        }
    } else if !borrow {
        U256::from_limbs([r0, r1, c2, c3])
    } else if c2 != 0 {
        U256::from_limbs([r0, r1, c2.wrapping_sub(1), c3])
    } else {
        U256::from_limbs([r0, r1, u64::MAX, c3.wrapping_sub(1)])
    }
}

/// Division-free `ceil(amount * fee_bps / 10_000)` over `u128` via `10_000 = 2^4 * 625`.
#[expect(
    clippy::inline_always,
    reason = "single-mulq u64 / magic-mul u128 BPS fee computation"
)]
#[inline(always)]
fn compute_bps_fee_up_u128(amount: u128, fee_bps: u16) -> Option<u128> {
    if fee_bps == 0 || amount == 0 {
        return Some(0);
    }
    if amount <= MAX_BPS_FAST_U128 {
        let adj = amount
            .wrapping_mul(u128::from(fee_bps))
            .wrapping_add(BPS_DENOM_U128 - 1);
        let shifted = adj >> 4;
        let (sh_lo, sh_hi) = split_u128(shifted);
        return if sh_hi == 0 {
            Some(u128::from(sh_lo / BPS_ODD_U64))
        } else {
            Some(shifted / BPS_ODD_U128)
        };
    }
    let prod = amount.checked_mul(u128::from(fee_bps))?;
    let quot = prod / BPS_DENOM_U128;
    let rem = prod.wrapping_sub(quot.wrapping_mul(BPS_DENOM_U128));
    Some(if rem == 0 { quot } else { quot.wrapping_add(1) })
}

/// 256-entry initial reciprocal lookup table for Möller–Granlund (2011) Algorithm 3:
/// `RECIP_LUT[d9 - 256] = floor((2^19 - 3 * 2^8) / d9)` for `d9 in 256..=511`.
const RECIP_LUT: [u16; 256] = [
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

/// Division-free Möller–Granlund (2011) Algorithm 3 exact normalized reciprocal:
/// for any `denom >= 2^63`, returns `floor((2^128 - 1) / denom) - 2^64` with zero `divq` and
/// zero `__udivti3` calls.
#[expect(
    clippy::inline_always,
    reason = "division-free 64-bit reciprocal on hot 128/256-bit ERC-4626 division paths"
)]
#[inline(always)]
fn reciprocal_word(denom: u64) -> u64 {
    let d_lsb = denom & 1;
    let d_top40 = (denom >> 24).wrapping_add(1);
    let d_half_ceil = (denom >> 1).wrapping_add(d_lsb);
    let idx = usize::from(u8::try_from((denom >> 55) & 0xff).unwrap_or(0));
    let recip0 = u64::from(RECIP_LUT.get(idx).copied().unwrap_or(0));
    let recip1 = (recip0 << 11)
        .wrapping_sub(recip0.wrapping_mul(recip0).wrapping_mul(d_top40) >> 40)
        .wrapping_sub(1);
    let corr1 = (1u64 << 60).wrapping_sub(recip1.wrapping_mul(d_top40));
    let recip2 = (recip1 << 13).wrapping_add(recip1.wrapping_mul(corr1) >> 47);
    let half_adj = (recip2 >> 1) & 0u64.wrapping_sub(d_lsb);
    let err_term = recip2
        .wrapping_mul(d_half_ceil)
        .wrapping_neg()
        .wrapping_add(half_adj);
    let (_, err_hi) = split_u128(u128::from(recip2).wrapping_mul(u128::from(err_term)));
    let recip3 = (recip2 << 31).wrapping_add(err_hi >> 1);
    let check_prod = u128::from(recip3)
        .wrapping_mul(u128::from(denom))
        .wrapping_add(u128::from(denom));
    let (_, check_hi) = split_u128(check_prod);
    recip3.wrapping_sub(check_hi).wrapping_sub(denom)
}

/// Division-free Möller–Granlund (2011) Algorithm 4 exact 2-by-1 division:
/// computes `(quot, rem)` for `(u1 * 2^64 + u0) / denom` where `u1 < denom`, `denom >= 2^63`,
/// and `recip = reciprocal_word(denom)`.
#[expect(
    clippy::inline_always,
    reason = "2-multiply division-free 128-by-64 division replacing __udivti3 libcalls"
)]
#[inline(always)]
fn div_2by1_mg(u1: u64, u0: u64, denom: u64, recip: u64) -> (u64, u64) {
    let q_wide = u128::from(recip)
        .wrapping_mul(u128::from(u1))
        .wrapping_add(join_u128(u0, u1));
    let (q0, q1_raw) = split_u128(q_wide);
    let mut quot = q1_raw.wrapping_add(1);
    let mut rem = u0.wrapping_sub(quot.wrapping_mul(denom));
    if rem > q0 {
        quot = quot.wrapping_sub(1);
        rem = rem.wrapping_add(denom);
    }
    if rem >= denom {
        quot = quot.wrapping_add(1);
        rem = rem.wrapping_sub(denom);
    }
    (quot, rem)
}

/// Exact division-free 3-by-2 normalized division `(u2*2^128 + u1*2^64 + u0) / (d1*2^64 + d0)`
/// when `d1 >= 2^63`, `(u2, u1) < (d1, d0)`, and `recip = reciprocal_word(d1)`.
#[expect(
    clippy::inline_always,
    reason = "division-free 3-by-2 normalized division using Möller-Granlund 2-by-1 kernel"
)]
#[inline(always)]
fn div_3by2_mg(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64, recip: u64) -> (u64, u128) {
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
    let (quot, rem_hi) = div_2by1_mg(u2, u1, d1, recip);
    let lhs = join_u128(u0, rem_hi);
    let prod = u128::from(quot).wrapping_mul(u128::from(d0));
    if lhs >= prod {
        return (quot, lhs.wrapping_sub(prod));
    }
    let deficit = prod.wrapping_sub(lhs);
    if deficit <= d128 {
        (quot.wrapping_sub(1), d128.wrapping_sub(deficit))
    } else {
        (
            quot.wrapping_sub(2),
            d128.wrapping_sub(deficit.wrapping_sub(d128)),
        )
    }
}

#[expect(
    clippy::inline_always,
    reason = "preserves zero-overhead inlining into mul_div_u128_wide direct quote path"
)]
#[inline(always)]
fn div_u192_by_u64_norm(u: [u64; 3], dn: u64, recip: u64, shift: u32) -> (u128, bool) {
    let [p0, p1, h0] = u;
    let (u2, u1, u0) = if shift == 0 {
        (h0, p1, p0)
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            (h0 << shift) | (p1 >> inv),
            (p1 << shift) | (p0 >> inv),
            p0 << shift,
        )
    };
    if u2 == 0 && u1 < dn {
        let (q0, rem0) = div_2by1_mg(u1, u0, dn, recip);
        (u128::from(q0), rem0 != 0)
    } else {
        let (q1, rem1) = div_2by1_mg(u2, u1, dn, recip);
        let (q0, rem0) = div_2by1_mg(rem1, u0, dn, recip);
        (join_u128(q0, q1), rem0 != 0)
    }
}

#[expect(
    clippy::inline_always,
    reason = "preserves zero-overhead inlining into mul_div_u128_wide direct quote path"
)]
#[inline(always)]
fn div_u256_by_u128_norm(u: [u64; 4], dn1: u64, dn0: u64, recip: u64, shift: u32) -> (u128, bool) {
    let [p0, p1, h0, h1] = u;
    let (u3, u2, u1, u0) = if shift == 0 {
        (h1, h0, p1, p0)
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            (h1 << shift) | (h0 >> inv),
            (h0 << shift) | (p1 >> inv),
            (p1 << shift) | (p0 >> inv),
            p0 << shift,
        )
    };
    if u3 == 0 && (u2 < dn1 || (u2 == dn1 && u1 < dn0)) {
        let (q0, rem0) = div_3by2_mg(u2, u1, u0, dn1, dn0, recip);
        (u128::from(q0), rem0 != 0)
    } else {
        let (q1, rem1) = div_3by2_mg(u3, u2, u1, dn1, dn0, recip);
        let (r1_lo, r1_hi) = split_u128(rem1);
        let (q0, rem0) = div_3by2_mg(r1_hi, r1_lo, u0, dn1, dn0, recip);
        (join_u128(q0, q1), rem0 != 0)
    }
}

/// Exact division-free widening `lhs * rhs / denom` over `u128` (`denom > 0`) returning
/// `Some(result)` whenever the rounded quotient fits in `u128`.
///
/// Uses 1-`mulq` / 2-`mulq` fast multiplies when inputs fit in 64 bits and Möller–Granlund
/// reciprocal division (zero `__udivti3` libcalls and single-step 3-by-2 whenever `quot < 2^64`).
#[expect(
    clippy::inline_always,
    reason = "inlined division-free 256-by-128 mul_div so Rounding constant-folds with zero call overhead"
)]
#[inline(always)]
fn mul_div_u128_wide(lhs: u128, rhs: u128, denom: u128, rounding: Rounding) -> Option<u128> {
    if denom == 0 {
        return None;
    }
    let (l0, l1) = split_u128(lhs);
    let (r0, r1) = split_u128(rhs);
    let (d0, d1) = split_u128(denom);

    if (l1 | r1) == 0 {
        let prod = u128::from(l0).wrapping_mul(u128::from(r0));
        if d1 == 0 {
            let (p0, p1) = split_u128(prod);
            if p1 == 0 {
                let quot = p0 / d0;
                return match rounding {
                    Rounding::Down => Some(u128::from(quot)),
                    Rounding::Up => {
                        let rem = p0.wrapping_sub(quot.wrapping_mul(d0));
                        Some(u128::from(quot).wrapping_add(u128::from(rem != 0)))
                    }
                };
            }
            let shift = d0.leading_zeros();
            let dn = d0.wrapping_shl(shift);
            let (quot, rem_nonzero) =
                div_u192_by_u64_norm([p0, p1, 0], dn, reciprocal_word(dn), shift);
            return match rounding {
                Rounding::Down => Some(quot),
                Rounding::Up => {
                    if rem_nonzero {
                        quot.checked_add(1)
                    } else {
                        Some(quot)
                    }
                }
            };
        }
        if prod < denom {
            return match rounding {
                Rounding::Down => Some(0),
                Rounding::Up => Some(u128::from(prod != 0)),
            };
        }
        let (p0, p1) = split_u128(prod);
        let shift = d1.leading_zeros();
        let (dn0, dn1) = split_u128(denom.wrapping_shl(shift));
        let (q0, rem_nonzero) =
            div_u256_by_u128_norm([p0, p1, 0, 0], dn1, dn0, reciprocal_word(dn1), shift);
        return match rounding {
            Rounding::Down => Some(q0),
            Rounding::Up => Some(q0.wrapping_add(u128::from(rem_nonzero))),
        };
    }

    let (h1, h0, p1, p0) = if l1 == 0 {
        let (lo0, lo1) = split_u128(u128::from(l0).wrapping_mul(u128::from(r0)));
        let hi_part = u128::from(l0)
            .wrapping_mul(u128::from(r1))
            .wrapping_add(u128::from(lo1));
        let (mid1, top0) = split_u128(hi_part);
        (0u64, top0, mid1, lo0)
    } else {
        let (hi, lo) = wide_mul_u128(lhs, rhs);
        let (lo0, lo1) = split_u128(lo);
        let (hi0, hi1) = split_u128(hi);
        (hi1, hi0, lo1, lo0)
    };
    let hi = join_u128(h0, h1);
    if hi >= denom {
        return None;
    }

    let (quot, rem_nonzero) = if d1 == 0 {
        let shift = d0.leading_zeros();
        let dn = d0.wrapping_shl(shift);
        div_u192_by_u64_norm([p0, p1, h0], dn, reciprocal_word(dn), shift)
    } else {
        let shift = d1.leading_zeros();
        let (dn0, dn1) = split_u128(denom.wrapping_shl(shift));
        div_u256_by_u128_norm([p0, p1, h0, h1], dn1, dn0, reciprocal_word(dn1), shift)
    };
    match rounding {
        Rounding::Down => Some(quot),
        Rounding::Up => {
            if rem_nonzero {
                quot.checked_add(1)
            } else {
                Some(quot)
            }
        }
    }
}

/// Computes `ceil(amount * fee_bps / 10_000)` using a zero-fee / `u128` fast path with exact
/// `U256` fallback on overflow.
#[cold]
#[inline(never)]
fn compute_bps_fee_up_cold(amount: U256, fee_bps: u16) -> Result<U256, ProtocolError> {
    if fee_bps == 0 || amount.is_zero() {
        return Ok(U256::ZERO);
    }
    if let Some(amt_u128) = u256_to_u128(amount)
        && let Some(fee) = compute_bps_fee_up_u128(amt_u128, fee_bps)
    {
        return Ok(u128_to_u256(fee));
    }
    mul_div_up(amount, U256::from(fee_bps), BPS_DENOM)
}

/// Estimated gas for a standard ERC-4626 `deposit` / `redeem` edge.
pub const ERC4626_EDGE_GAS: u64 = 95_000;

/// Explicit ERC-4626 conversion direction (zero bool parameters!).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-direction ERC-4626 vault conversion enum"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VaultDirection {
    /// Converting underlying `asset -> share` (`deposit`).
    Deposit,
    /// Converting vault `share -> asset` (`redeem`).
    Redeem,
}

/// Snapshot state of an ERC-4626 / LST conversion edge mirroring `hpm_pool_state::Erc4626EdgeSoA`.
///
/// **Capacity semantics (`M17`):**
/// - `max_deposit` is the vault-wide deposit cap (`maxDeposit(receiver)` when unbounded/global).
/// - `max_redeem` is strictly the **vault-wide available redemption liquidity in share units**
///   (e.g., `convertToShares(min(underlying.balanceOf(vault), totalAssets))`, or `0` when
///   redemptions are paused — NEVER per-owner `maxRedeem(address(0))`, which returns `0` on
///   standard ERC-4626 vaults for an address holding zero shares).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erc4626EdgeState {
    /// Total underlying assets (`totalAssets()`).
    pub total_assets: U256,
    /// Total vault share supply (`totalSupply()`).
    pub total_supply: U256,
    /// Instantaneous vault-wide deposit cap (`maxDeposit()`).
    pub max_deposit: U256,
    /// Vault-wide available redeem liquidity in share units (NOT `maxRedeem(address(0))`).
    pub max_redeem: U256,
    /// Entry spread in basis points of the gross deposit (`0..10_000`).
    pub entry_fee_bps: u16,
    /// Exit spread in basis points of pre-fee redemption assets (`0..10_000`).
    pub exit_fee_bps: u16,
    /// Vault operational pause state.
    pub pause_state: VaultPauseState,
}

/// Computes vault-wide available ERC-4626 redemption liquidity in share units (`M17`), replacing
/// broken `maxRedeem(address(0))` probing with actual liquid underlying availability.
///
/// Returns `Ok(U256::ZERO)` when redemptions are paused or the vault has zero supply/assets;
/// otherwise returns `convert_to_shares(min(underlying_vault_balance, total_assets), ..., Down)`
/// clamped to `total_supply`.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on arithmetic overflow.
#[inline]
pub fn vault_wide_max_redeem_shares(
    underlying_vault_balance: U256,
    total_assets: U256,
    total_supply: U256,
    pause_state: VaultPauseState,
) -> Result<U256, ProtocolError> {
    if matches!(
        pause_state,
        VaultPauseState::FullyPaused | VaultPauseState::RedemptionsPaused
    ) {
        return Ok(U256::ZERO);
    }
    if let (Some(bal_u128), Some(ta_u128), Some(ts_u128)) = (
        u256_to_u128(underlying_vault_balance),
        u256_to_u128(total_assets),
        u256_to_u128(total_supply),
    ) {
        if ts_u128 == 0 || ta_u128 == 0 || bal_u128 == 0 {
            return Ok(U256::ZERO);
        }
        if bal_u128 >= ta_u128 {
            return Ok(u128_to_u256(ts_u128));
        }
        if ta_u128 == ts_u128 {
            return Ok(u128_to_u256(bal_u128));
        }
        if let Some(shares) = mul_div_u128_wide(bal_u128, ts_u128, ta_u128, Rounding::Down) {
            return Ok(u128_to_u256(shares.min(ts_u128)));
        }
    }
    vault_wide_max_redeem_shares_cold(underlying_vault_balance, total_assets, total_supply)
}

#[cold]
#[inline(never)]
fn vault_wide_max_redeem_shares_cold(
    underlying_vault_balance: U256,
    total_assets: U256,
    total_supply: U256,
) -> Result<U256, ProtocolError> {
    if total_supply.is_zero() || total_assets.is_zero() {
        return Ok(U256::ZERO);
    }
    let liquid_assets = underlying_vault_balance.min(total_assets);
    if liquid_assets.is_zero() {
        return Ok(U256::ZERO);
    }
    let shares = convert_to_shares(liquid_assets, total_assets, total_supply, Rounding::Down)?;
    Ok(shares.min(total_supply))
}

/// Result of quoting an ERC-4626 directed conversion edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Erc4626Quote {
    /// Exact input amount consumed (`assets` on `Deposit`, `shares` on `Redeem`).
    pub amount_in: U256,
    /// Exact output amount received (`shares` on `Deposit`, `assets` on `Redeem`, rounded down).
    pub amount_out: U256,
    /// Fee charged (in input units on `Deposit`, output units on `Redeem`).
    pub fee_paid: U256,
    /// Post-conversion vault state with updated totals and remaining cap headroom.
    pub post_state: Erc4626EdgeState,
}

#[cold]
#[inline(never)]
fn convert_to_shares_cold(
    assets: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if total_supply.is_zero() {
        if total_assets.is_zero() {
            return Ok(assets);
        }
        if let (Some(assets_u128), Some(ta_u128)) =
            (u256_to_u128(assets), u256_to_u128(total_assets))
            && let Some(denom) = ta_u128.checked_add(1)
        {
            let q = match rounding {
                Rounding::Down => assets_u128 / denom,
                Rounding::Up => assets_u128.div_ceil(denom),
            };
            return Ok(u128_to_u256(q));
        }
        let denom = total_assets
            .checked_add(U256::from(1u64))
            .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
        return mul_div(assets, U256::from(1u64), denom, rounding);
    }
    if total_assets.is_zero() {
        return Err(ProtocolError::InsufficientLiquidity {
            pool_id: None,
            detail: "ERC-4626 vault is insolvent (totalAssets == 0 with non-zero totalSupply)",
        });
    }
    if assets.is_zero() {
        return Ok(U256::ZERO);
    }
    if total_supply == total_assets {
        return Ok(assets);
    }
    mul_div(assets, total_supply, total_assets, rounding)
}

/// Standard ERC-4626 `convertToShares` with explicit [`Rounding`].
///
/// - Empty vault (`total_supply == 0 && total_assets == 0`): 1:1 bootstrap (`assets`).
/// - Drained/insolvent vault (`total_supply > 0 && total_assets == 0`): fails closed with
///   [`ProtocolError::InsufficientLiquidity`] rather than silently minting 1:1 into an insolvent vault.
/// - Donated empty vault (`total_supply == 0 && total_assets > 0`): uses `OpenZeppelin` `+1`
///   virtual offset (`assets * 1 / (total_assets + 1)`) so deposits are never quoted 1:1 on a
///   pre-seeded/inflation-attacked vault.
///
/// # Errors
///
/// Returns [`ProtocolError::InsufficientLiquidity`] on insolvent vaults or
/// [`ProtocolError::Math`] on overflow.
#[inline]
pub fn convert_to_shares(
    assets: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if let (Some(assets_u128), Some(ta_u128), Some(ts_u128)) = (
        u256_to_u128(assets),
        u256_to_u128(total_assets),
        u256_to_u128(total_supply),
    ) && ts_u128 != 0
        && ta_u128 != 0
    {
        if assets_u128 == 0 {
            return Ok(U256::ZERO);
        }
        if ts_u128 == ta_u128 {
            return Ok(assets);
        }
        if let Some(shares) = mul_div_u128_wide(assets_u128, ts_u128, ta_u128, rounding) {
            return Ok(u128_to_u256(shares));
        }
    }
    convert_to_shares_cold(assets, total_assets, total_supply, rounding)
}

#[cold]
#[inline(never)]
fn convert_to_assets_cold(
    shares: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if total_supply.is_zero() {
        return if total_assets.is_zero() {
            Ok(shares)
        } else {
            Ok(U256::ZERO)
        };
    }
    if total_assets.is_zero() || shares.is_zero() {
        return Ok(U256::ZERO);
    }
    if total_assets == total_supply {
        return Ok(shares);
    }
    mul_div(shares, total_assets, total_supply, rounding)
}

/// Standard ERC-4626 `convertToAssets` with explicit [`Rounding`].
///
/// - Drained/insolvent vault (`total_supply > 0 && total_assets == 0`): returns `Ok(U256::ZERO)`.
/// - Empty vault (`total_supply == 0 && total_assets == 0`): 1:1 bootstrap (`shares`).
/// - Donated empty vault (`total_supply == 0 && total_assets > 0`): returns `Ok(U256::ZERO)`
///   conservatively because zero shares are outstanding.
///
/// # Errors
///
/// Returns [`ProtocolError::Math`] on overflow.
#[inline]
pub fn convert_to_assets(
    shares: U256,
    total_assets: U256,
    total_supply: U256,
    rounding: Rounding,
) -> Result<U256, ProtocolError> {
    if let (Some(shares_u128), Some(ta_u128), Some(ts_u128)) = (
        u256_to_u128(shares),
        u256_to_u128(total_assets),
        u256_to_u128(total_supply),
    ) && ts_u128 != 0
        && ta_u128 != 0
    {
        if shares_u128 == 0 {
            return Ok(U256::ZERO);
        }
        if ta_u128 == ts_u128 {
            return Ok(shares);
        }
        if let Some(assets) = mul_div_u128_wide(shares_u128, ta_u128, ts_u128, rounding) {
            return Ok(u128_to_u256(assets));
        }
    }
    convert_to_assets_cold(shares, total_assets, total_supply, rounding)
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_lines,
    reason = "complete cold Deposit/Redeem error, pause, virtual-offset, and U256 overflow fallback"
)]
fn quote_erc4626_edge_cold(
    state: &Erc4626EdgeState,
    direction: VaultDirection,
    amount_in: U256,
) -> Result<Erc4626Quote, ProtocolError> {
    if amount_in.is_zero() {
        return Err(ProtocolError::ZeroInputAmount);
    }

    match (state.pause_state, direction) {
        (VaultPauseState::FullyPaused, _)
        | (VaultPauseState::DepositsPaused, VaultDirection::Deposit)
        | (VaultPauseState::RedemptionsPaused, VaultDirection::Redeem) => {
            return Err(ProtocolError::PoolPaused { pool_id: None });
        }
        _ => {}
    }

    match direction {
        VaultDirection::Deposit => {
            if u32::from(state.entry_fee_bps) >= 10_000 {
                return Err(ProtocolError::InvalidParameters(
                    "ERC-4626 entry_fee_bps must be < 10_000",
                ));
            }
            if amount_in > state.max_deposit {
                return Err(ProtocolError::CapacityCapExceeded {
                    requested: amount_in,
                    max_allowed: state.max_deposit,
                });
            }
            let fee_paid = compute_bps_fee_up_cold(amount_in, state.entry_fee_bps)?;
            let net_assets = if fee_paid.is_zero() {
                amount_in
            } else {
                amount_in
                    .checked_sub(fee_paid)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?
            };
            let shares_out = convert_to_shares(
                net_assets,
                state.total_assets,
                state.total_supply,
                Rounding::Down,
            )?;

            let mut post = *state;
            post.total_assets = post
                .total_assets
                .checked_add(net_assets)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            post.total_supply = post
                .total_supply
                .checked_add(shares_out)
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            post.max_deposit = post.max_deposit.saturating_sub(amount_in);

            Ok(Erc4626Quote {
                amount_in,
                amount_out: shares_out,
                fee_paid,
                post_state: post,
            })
        }
        VaultDirection::Redeem => {
            if u32::from(state.exit_fee_bps) >= 10_000 {
                return Err(ProtocolError::InvalidParameters(
                    "ERC-4626 exit_fee_bps must be < 10_000",
                ));
            }
            if amount_in > state.max_redeem {
                return Err(ProtocolError::CapacityCapExceeded {
                    requested: amount_in,
                    max_allowed: state.max_redeem,
                });
            }
            if amount_in > state.total_supply {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "redeem shares exceed ERC-4626 totalSupply",
                });
            }
            let gross_assets = convert_to_assets(
                amount_in,
                state.total_assets,
                state.total_supply,
                Rounding::Down,
            )?;
            let fee_paid = compute_bps_fee_up_cold(gross_assets, state.exit_fee_bps)?;
            let net_assets = if fee_paid.is_zero() {
                gross_assets
            } else {
                gross_assets.saturating_sub(fee_paid)
            };
            if gross_assets > state.total_assets {
                return Err(ProtocolError::InsufficientLiquidity {
                    pool_id: None,
                    detail: "redeem assets exceed ERC-4626 totalAssets",
                });
            }

            let mut post = *state;
            post.total_assets = post
                .total_assets
                .checked_sub(net_assets)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            post.total_supply = post
                .total_supply
                .checked_sub(amount_in)
                .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
            post.max_redeem = post.max_redeem.saturating_sub(amount_in);

            Ok(Erc4626Quote {
                amount_in,
                amount_out: net_assets,
                fee_paid,
                post_state: post,
            })
        }
    }
}

/// Quotes an exact-input ERC-4626 conversion edge (`Deposit` or `Redeem`) enforcing pause state,
/// capacity caps, entry/exit fees, and strict `Rounding::Down` on user output.
///
/// # Errors
///
/// Returns [`ProtocolError::ZeroInputAmount`], [`ProtocolError::PoolPaused`],
/// [`ProtocolError::CapacityCapExceeded`], [`ProtocolError::InvalidParameters`],
/// [`ProtocolError::InsufficientLiquidity`], or [`ProtocolError::Math`].
#[inline]
pub fn quote_erc4626_edge(
    state: &Erc4626EdgeState,
    direction: VaultDirection,
    amount_in: U256,
) -> Result<Erc4626Quote, ProtocolError> {
    if state.pause_state == VaultPauseState::Active
        && let (Some(amt), Some(ta), Some(ts)) = (
            u256_to_u128(amount_in),
            u256_to_u128(state.total_assets),
            u256_to_u128(state.total_supply),
        )
        && amt != 0
        && ta != 0
        && ts != 0
    {
        match direction {
            VaultDirection::Deposit => {
                if u32::from(state.entry_fee_bps) < 10_000 && !u256_lt_u128(state.max_deposit, amt)
                {
                    let fee_opt = if state.entry_fee_bps == 0 {
                        Some(0u128)
                    } else {
                        compute_bps_fee_up_u128(amt, state.entry_fee_bps)
                    };
                    if let Some(fee) = fee_opt
                        && let Some(net_assets) = amt.checked_sub(fee)
                    {
                        let shares_opt = if net_assets == 0 {
                            Some(0u128)
                        } else if ts == ta {
                            Some(net_assets)
                        } else {
                            mul_div_u128_wide(net_assets, ts, ta, Rounding::Down)
                        };
                        if let Some(shares_out) = shares_opt
                            && let Some(post_assets) = ta.checked_add(net_assets)
                            && let Some(post_supply) = ts.checked_add(shares_out)
                        {
                            return Ok(Erc4626Quote {
                                amount_in,
                                amount_out: u128_to_u256(shares_out),
                                fee_paid: u128_to_u256(fee),
                                post_state: Erc4626EdgeState {
                                    total_assets: u128_to_u256(post_assets),
                                    total_supply: u128_to_u256(post_supply),
                                    max_deposit: u256_saturating_sub_u128(state.max_deposit, amt),
                                    max_redeem: state.max_redeem,
                                    entry_fee_bps: state.entry_fee_bps,
                                    exit_fee_bps: state.exit_fee_bps,
                                    pause_state: state.pause_state,
                                },
                            });
                        }
                    }
                }
            }
            VaultDirection::Redeem => {
                if u32::from(state.exit_fee_bps) < 10_000
                    && !u256_lt_u128(state.max_redeem, amt)
                    && amt <= ts
                {
                    let gross_opt = if ta == ts {
                        Some(amt)
                    } else {
                        mul_div_u128_wide(amt, ta, ts, Rounding::Down)
                    };
                    if let Some(gross_assets) = gross_opt
                        && gross_assets <= ta
                    {
                        let fee_opt = if state.exit_fee_bps == 0 {
                            Some(0u128)
                        } else {
                            compute_bps_fee_up_u128(gross_assets, state.exit_fee_bps)
                        };
                        if let Some(fee) = fee_opt {
                            let net_assets = gross_assets.saturating_sub(fee);
                            let post_assets = ta.wrapping_sub(net_assets);
                            let post_supply = ts.wrapping_sub(amt);
                            return Ok(Erc4626Quote {
                                amount_in,
                                amount_out: u128_to_u256(net_assets),
                                fee_paid: u128_to_u256(fee),
                                post_state: Erc4626EdgeState {
                                    total_assets: u128_to_u256(post_assets),
                                    total_supply: u128_to_u256(post_supply),
                                    max_deposit: state.max_deposit,
                                    max_redeem: u256_saturating_sub_u128(state.max_redeem, amt),
                                    entry_fee_bps: state.entry_fee_bps,
                                    exit_fee_bps: state.exit_fee_bps,
                                    pause_state: state.pause_state,
                                },
                            });
                        }
                    }
                }
            }
        }
    }
    quote_erc4626_edge_cold(state, direction, amount_in)
}

/// Quotes an exact-input ERC-4626 / LST / Balancer buffer / Convex wrapper edge honoring its
/// [`WrapperMode`]:
/// - [`WrapperMode::Standard4626`]: standard bidirectional ERC-4626 (`deposit` / `redeem`)
/// - [`WrapperMode::OneWayMintOnly`]: permits `Deposit` only; **fails closed** on `Redeem`
///   (e.g., irreversible `CRV -> cvxCRV` via Convex `CrvDepositor`)
/// - [`WrapperMode::LinearRate`]: fixed/oracle linear exchange rate (`total_assets / total_supply`,
///   e.g., `wstETH`, `rETH`, Balancer v3 ERC-4626 buffers) preserving the oracle ratio across hops
///   while decrementing instantaneous `max_deposit`/`max_redeem` caps
/// - [`WrapperMode::ConvexCurveBooster`]: 1:1 `CurveLP <-> cvxDepositToken` wrap/unwrap enforcing
///   pause states, caps, and entry/exit fees.
///
/// # Errors
///
/// Returns [`ProtocolError::InvalidParameters`] on reverse redemption of
/// [`WrapperMode::OneWayMintOnly`], or propagates any error from [`quote_erc4626_edge`].
#[inline]
pub fn quote_erc4626_with_mode(
    state: &Erc4626EdgeState,
    mode: WrapperMode,
    direction: VaultDirection,
    amount_in: U256,
) -> Result<Erc4626Quote, ProtocolError> {
    match mode {
        WrapperMode::Standard4626 => quote_erc4626_edge(state, direction, amount_in),
        WrapperMode::OneWayMintOnly => match direction {
            VaultDirection::Deposit => {
                quote_erc4626_edge(state, VaultDirection::Deposit, amount_in)
            }
            VaultDirection::Redeem => Err(ProtocolError::InvalidParameters(
                "OneWayMintOnly wrapper does not permit reverse redemption",
            )),
        },
        WrapperMode::LinearRate => {
            // Preserve the fixed/oracle exchange rate `(total_assets, total_supply)` across
            // sequential hops while enforcing pause states, caps, fees, and Rounding::Down.
            let mut quote = quote_erc4626_edge(state, direction, amount_in)?;
            quote.post_state.total_assets = state.total_assets;
            quote.post_state.total_supply = state.total_supply;
            Ok(quote)
        }
        WrapperMode::ConvexCurveBooster => {
            // Convex Booster wraps/unwraps Curve LP tokens 1:1 (or at stored total_assets/total_supply
            // when configured as a reward wrapper) with standard pause & capacity guards.
            quote_erc4626_edge(state, direction, amount_in)
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum PreparedErc4626Denom {
    Identity,
    U64(u64, u64, u32),
    U128(u64, u64, u64, u32),
}

impl PreparedErc4626Denom {
    #[inline]
    fn new(mul_num: u128, den: u128) -> Self {
        if mul_num == den {
            return Self::Identity;
        }
        let (d0, d1) = split_u128(den);
        if d1 == 0 {
            let shift = d0.leading_zeros();
            let dn = d0.wrapping_shl(shift);
            Self::U64(dn, reciprocal_word(dn), shift)
        } else {
            let shift = d1.leading_zeros();
            let (d0, d1) = split_u128(den.wrapping_shl(shift));
            Self::U128(d1, d0, reciprocal_word(d1), shift)
        }
    }

    #[inline]
    fn mul_div_down(self, lhs: u128, rhs: u128, den: u128) -> Option<u128> {
        if lhs == 0 {
            return Some(0);
        }
        if matches!(self, Self::Identity) {
            return Some(lhs);
        }
        let (hi, lo) = wide_mul_u128(lhs, rhs);
        if hi >= den {
            return None;
        }
        let (p0, p1) = split_u128(lo);
        let (h0, h1) = split_u128(hi);
        match self {
            Self::Identity => Some(lhs),
            Self::U64(dn, recip, shift) => {
                Some(div_u192_by_u64_norm([p0, p1, h0], dn, recip, shift).0)
            }
            Self::U128(d1, d0, recip, shift) => Some(if hi == 0 && lo < den {
                0
            } else {
                div_u256_by_u128_norm([p0, p1, h0, h1], d1, d0, recip, shift).0
            }),
        }
    }
}

/// Prepared immutable read-only ERC-4626 / LST conversion quote context caching the normalized
/// Möller–Granlund reciprocal of `total_assets` (Deposit) or `total_supply` (Redeem) across
/// repeated probes with 0-wei bit-exact parity against [`quote_erc4626_with_mode`].
#[derive(Clone, Copy, Debug)]
pub(super) struct PreparedErc4626 {
    ta: u128,
    ts: u128,
    cap: U256,
    denom: PreparedErc4626Denom,
    fee_bps: u16,
    is_deposit: bool,
}

impl PreparedErc4626 {
    /// Prepares a read-only `u128` ERC-4626 context matching [`quote_erc4626_with_mode`],
    /// returning `None` for paused, one-way-redeem, invalid-fee, zero, or `> u128` states so the
    /// caller falls back directly without heap allocation.
    #[inline]
    pub(super) fn try_prepare(
        state: Erc4626EdgeState,
        mode: WrapperMode,
        direction: VaultDirection,
    ) -> Option<Self> {
        if mode == WrapperMode::OneWayMintOnly && direction == VaultDirection::Redeem {
            return None;
        }
        let (cap, fee_bps, is_deposit) = match direction {
            VaultDirection::Deposit => (state.max_deposit, state.entry_fee_bps, true),
            VaultDirection::Redeem => (state.max_redeem, state.exit_fee_bps, false),
        };
        if state.pause_state != VaultPauseState::Active || u32::from(fee_bps) >= 10_000 {
            return None;
        }
        let ta = u256_to_u128(state.total_assets)?;
        let ts = u256_to_u128(state.total_supply)?;
        if ta == 0 || ts == 0 {
            return None;
        }
        let denom = if is_deposit {
            PreparedErc4626Denom::new(ts, ta)
        } else {
            PreparedErc4626Denom::new(ta, ts)
        };
        Some(Self {
            ta,
            ts,
            cap,
            denom,
            fee_bps,
            is_deposit,
        })
    }

    /// Evaluates an exact read-only `(amount_out, fee_paid)` on the cached `u128` path, returning
    /// `None` only when `amount_in` or intermediate totals require full `U256` fallback.
    #[inline]
    pub(super) fn try_quote(&self, amount_in: U256) -> Option<Result<(U256, U256), ProtocolError>> {
        if amount_in.is_zero() {
            return Some(Err(ProtocolError::ZeroInputAmount));
        }
        let amt = u256_to_u128(amount_in)?;
        if u256_lt_u128(self.cap, amt) {
            return None;
        }
        if self.is_deposit {
            let fee = compute_bps_fee_up_u128(amt, self.fee_bps)?;
            let net_assets = amt.checked_sub(fee)?;
            let shares_out = self.denom.mul_div_down(net_assets, self.ts, self.ta)?;
            self.ta.checked_add(net_assets)?;
            self.ts.checked_add(shares_out)?;
            Some(Ok((u128_to_u256(shares_out), u128_to_u256(fee))))
        } else if amt <= self.ts {
            let gross_assets = self.denom.mul_div_down(amt, self.ta, self.ts)?;
            if gross_assets <= self.ta {
                let fee = compute_bps_fee_up_u128(gross_assets, self.fee_bps)?;
                Some(Ok((
                    u128_to_u256(gross_assets.saturating_sub(fee)),
                    u128_to_u256(fee),
                )))
            } else {
                None
            }
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deposit_and_redeem_apply_their_own_spread() {
        let state = Erc4626EdgeState {
            total_assets: U256::from(20_000u32),
            total_supply: U256::from(10_000u32),
            max_deposit: U256::MAX,
            max_redeem: U256::from(10_000u32),
            entry_fee_bps: 100,
            exit_fee_bps: 200,
            pause_state: VaultPauseState::Active,
        };
        let input = U256::from(1_000u16);
        let deposit = quote_erc4626_edge(&state, VaultDirection::Deposit, input).unwrap();
        assert_eq!(deposit.fee_paid, U256::from(10u8));
        assert_eq!(deposit.amount_out, U256::from(495u16));
        let redeem = quote_erc4626_edge(&state, VaultDirection::Redeem, input).unwrap();
        assert_eq!(redeem.fee_paid, U256::from(40u8));
        assert_eq!(redeem.amount_out, U256::from(1_960u16));
    }

    fn convert_to_shares_reference(
        assets: U256,
        total_assets: U256,
        total_supply: U256,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        if total_supply.is_zero() {
            if total_assets.is_zero() {
                return Ok(assets);
            }
            let denom = total_assets
                .checked_add(U256::from(1u64))
                .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
            return mul_div(assets, U256::from(1u64), denom, rounding);
        }
        if total_assets.is_zero() {
            return Err(ProtocolError::InsufficientLiquidity {
                pool_id: None,
                detail: "ERC-4626 vault is insolvent (totalAssets == 0 with non-zero totalSupply)",
            });
        }
        mul_div(assets, total_supply, total_assets, rounding)
    }

    fn convert_to_assets_reference(
        shares: U256,
        total_assets: U256,
        total_supply: U256,
        rounding: Rounding,
    ) -> Result<U256, ProtocolError> {
        if total_supply.is_zero() {
            return if total_assets.is_zero() {
                Ok(shares)
            } else {
                Ok(U256::ZERO)
            };
        }
        if total_assets.is_zero() {
            return Ok(U256::ZERO);
        }
        mul_div(shares, total_assets, total_supply, rounding)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact mirror of Deposit/Redeem ERC-4626 reference specification for differential testing"
    )]
    fn quote_erc4626_edge_reference(
        state: &Erc4626EdgeState,
        direction: VaultDirection,
        amount_in: U256,
    ) -> Result<Erc4626Quote, ProtocolError> {
        if amount_in.is_zero() {
            return Err(ProtocolError::ZeroInputAmount);
        }
        match (state.pause_state, direction) {
            (VaultPauseState::FullyPaused, _)
            | (VaultPauseState::DepositsPaused, VaultDirection::Deposit)
            | (VaultPauseState::RedemptionsPaused, VaultDirection::Redeem) => {
                return Err(ProtocolError::PoolPaused { pool_id: None });
            }
            _ => {}
        }
        match direction {
            VaultDirection::Deposit => {
                if u32::from(state.entry_fee_bps) >= 10_000 {
                    return Err(ProtocolError::InvalidParameters(
                        "ERC-4626 entry_fee_bps must be < 10_000",
                    ));
                }
                if amount_in > state.max_deposit {
                    return Err(ProtocolError::CapacityCapExceeded {
                        requested: amount_in,
                        max_allowed: state.max_deposit,
                    });
                }
                let fee_paid = mul_div_up(amount_in, U256::from(state.entry_fee_bps), BPS_DENOM)?;
                let net_assets = amount_in
                    .checked_sub(fee_paid)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                let shares_out = convert_to_shares_reference(
                    net_assets,
                    state.total_assets,
                    state.total_supply,
                    Rounding::Down,
                )?;
                let mut post = *state;
                post.total_assets = post
                    .total_assets
                    .checked_add(net_assets)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                post.total_supply = post
                    .total_supply
                    .checked_add(shares_out)
                    .ok_or(ProtocolError::Math(KernelMathError::Overflow))?;
                post.max_deposit = post.max_deposit.saturating_sub(amount_in);
                Ok(Erc4626Quote {
                    amount_in,
                    amount_out: shares_out,
                    fee_paid,
                    post_state: post,
                })
            }
            VaultDirection::Redeem => {
                if u32::from(state.exit_fee_bps) >= 10_000 {
                    return Err(ProtocolError::InvalidParameters(
                        "ERC-4626 exit_fee_bps must be < 10_000",
                    ));
                }
                if amount_in > state.max_redeem {
                    return Err(ProtocolError::CapacityCapExceeded {
                        requested: amount_in,
                        max_allowed: state.max_redeem,
                    });
                }
                if amount_in > state.total_supply {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "redeem shares exceed ERC-4626 totalSupply",
                    });
                }
                let gross_assets = convert_to_assets_reference(
                    amount_in,
                    state.total_assets,
                    state.total_supply,
                    Rounding::Down,
                )?;
                let fee_paid = mul_div_up(gross_assets, U256::from(state.exit_fee_bps), BPS_DENOM)?;
                let net_assets = gross_assets.saturating_sub(fee_paid);
                if gross_assets > state.total_assets {
                    return Err(ProtocolError::InsufficientLiquidity {
                        pool_id: None,
                        detail: "redeem assets exceed ERC-4626 totalAssets",
                    });
                }
                let mut post = *state;
                post.total_assets = post
                    .total_assets
                    .checked_sub(net_assets)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                post.total_supply = post
                    .total_supply
                    .checked_sub(amount_in)
                    .ok_or(ProtocolError::Math(KernelMathError::Underflow))?;
                post.max_redeem = post.max_redeem.saturating_sub(amount_in);
                Ok(Erc4626Quote {
                    amount_in,
                    amount_out: net_assets,
                    fee_paid,
                    post_state: post,
                })
            }
        }
    }

    #[test]
    fn erc4626_conversions_and_quotes_match_u256_reference_across_boundaries() {
        let vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(999u64),
            U256::from(10_000u64),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(u64::MAX),
            U256::from(u128::from(u64::MAX) + 1),
            U256::from(123_456_789_012_345_678_901_234_567u128),
            U256::from(u128::MAX - 1),
            U256::from(u128::MAX),
            U256::from(u128::MAX) + U256::from(1u64),
            U256::MAX / U256::from(2u64),
            U256::MAX,
        ];

        // Exhaustive virtual-offset, 1:1, u128 boundary, and U256 fallback conversion parity.
        for &amt in &vals {
            for &ta in &vals {
                for &ts in &vals {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        assert_eq!(
                            convert_to_shares(amt, ta, ts, rounding).map_err(|e| format!("{e:?}")),
                            convert_to_shares_reference(amt, ta, ts, rounding)
                                .map_err(|e| format!("{e:?}")),
                            "convert_to_shares parity mismatch for amt={amt}, ta={ta}, ts={ts}, rounding={rounding:?}"
                        );
                        assert_eq!(
                            convert_to_assets(amt, ta, ts, rounding).map_err(|e| format!("{e:?}")),
                            convert_to_assets_reference(amt, ta, ts, rounding)
                                .map_err(|e| format!("{e:?}")),
                            "convert_to_assets parity mismatch for amt={amt}, ta={ta}, ts={ts}, rounding={rounding:?}"
                        );
                    }
                }
            }
        }

        // Quote parity across 0-fee vs non-zero-fee, virtual offset, and U256 overflow boundaries.
        let fees = [0u16, 1, 30, 250, 9_999, 10_000];
        let vault_pairs = [
            (U256::ZERO, U256::ZERO),
            (U256::from(1_000u64), U256::ZERO),
            (U256::from(u128::MAX), U256::ZERO),
            (U256::MAX, U256::ZERO),
            (
                U256::from(1_500_000_000_000_000_000_000_000u128),
                U256::from(1_200_000_000_000_000_000_000_000u128),
            ),
            (U256::from(u128::MAX), U256::from(u128::MAX - 1_000_000)),
            (
                U256::from(u128::MAX) + U256::from(10_000u64),
                U256::from(u128::MAX) + U256::from(5_000u64),
            ),
            (U256::MAX / U256::from(2u64), U256::MAX / U256::from(3u64)),
        ];
        for &(ta, ts) in &vault_pairs {
            for &entry_fee in &fees {
                for &exit_fee in &[0u16, 15, 9_999] {
                    let state = Erc4626EdgeState {
                        total_assets: ta,
                        total_supply: ts,
                        max_deposit: U256::MAX,
                        max_redeem: U256::MAX,
                        entry_fee_bps: entry_fee,
                        exit_fee_bps: exit_fee,
                        pause_state: VaultPauseState::Active,
                    };
                    for &amt in &[
                        U256::ZERO,
                        U256::from(1u64),
                        U256::from(10_001u64),
                        U256::from(1_000_000_000_000_000_000u128),
                        U256::from(u128::MAX / 10_000 + 1),
                        U256::from(u128::MAX),
                        U256::from(u128::MAX) + U256::from(7u64),
                    ] {
                        for dir in [VaultDirection::Deposit, VaultDirection::Redeem] {
                            assert_eq!(
                                quote_erc4626_edge(&state, dir, amt).map_err(|e| format!("{e:?}")),
                                quote_erc4626_edge_reference(&state, dir, amt)
                                    .map_err(|e| format!("{e:?}")),
                                "quote_erc4626_edge parity mismatch for ta={ta}, ts={ts}, entry={entry_fee}, exit={exit_fee}, dir={dir:?}, amt={amt}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn erc4626_wide_u128_cap_borrow_bps_and_max_redeem_parity() {
        // Test 4-limb saturating cap decrement across limb-2/limb-3 borrow boundaries.
        let caps = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(u64::MAX),
            U256::from(u128::MAX),
            U256::ONE << 128usize,
            (U256::ONE << 128usize) + U256::from(5u64),
            U256::ONE << 192usize,
            (U256::ONE << 192usize) + U256::from(1u64),
            U256::MAX,
        ];
        let amts = [
            0u128,
            1,
            5,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            MAX_BPS_FAST_U128,
            MAX_BPS_FAST_U128 + 1,
            u128::MAX - 1,
            u128::MAX,
        ];
        for cap in caps {
            for amt in amts {
                assert_eq!(u256_lt_u128(cap, amt), cap < U256::from(amt));
                assert_eq!(
                    u256_saturating_sub_u128(cap, amt),
                    cap.saturating_sub(U256::from(amt))
                );
            }
        }
        // Test BPS fee fast vs U256 reference around MAX_BPS_FAST_U128 and u64/u128 shift cutover.
        let bps_amts = [
            0u128,
            1,
            9_999,
            10_000,
            10_001,
            1u128 << 54,
            1u128 << 64,
            MAX_BPS_FAST_U128 - 1,
            MAX_BPS_FAST_U128,
            MAX_BPS_FAST_U128 + 1,
            u128::MAX / 10_000,
            u128::MAX,
        ];
        for amt in bps_amts {
            for fee_bps in [0u16, 1, 10, 30, 500, 9_999] {
                let want = mul_div_up(U256::from(amt), U256::from(fee_bps), BPS_DENOM).unwrap();
                if let Some(got) = compute_bps_fee_up_u128(amt, fee_bps) {
                    assert_eq!(U256::from(got), want);
                }
            }
        }
    }

    #[test]
    fn erc4626_moller_granlund_wide_mul_div_parity() {
        // Test Möller-Granlund reciprocal_word, div_2by1_mg, div_3by2_mg, and all
        // mul_div_u128_wide tiers (1-mulq, 2-mulq, 4-mulq, d1==0, d1!=0, u2==d1, q>=2^64).
        let norm_ds = [
            1u64 << 63,
            (1u64 << 63) + 1,
            (1u64 << 63) + (1u64 << 24) - 1,
            (1u64 << 63) + (1u64 << 24),
            0xaaaa_aaaa_aaaa_aaaa_u64,
            u64::MAX - 1,
            u64::MAX,
        ];
        for d in norm_ds {
            let recip = reciprocal_word(d);
            let want_recip =
                ((U256::ONE << 128usize) - U256::ONE) / U256::from(d) - (U256::ONE << 64usize);
            assert_eq!(U256::from(recip), want_recip);
            for u1 in [0u64, 1, d / 2, d - 2, d - 1] {
                for u0 in [0u64, 1, (1u64 << 63) - 1, u64::MAX - 1, u64::MAX] {
                    let (q, r) = div_2by1_mg(u1, u0, d, recip);
                    let num = join_u128(u0, u1);
                    assert_eq!(u128::from(q), num / u128::from(d));
                    assert_eq!(u128::from(r), num % u128::from(d));
                }
            }
        }
        let d_hi = (1u128 << 127) | 0x0123_4567_89ab_cdef_u128;
        let whale_pairs = [
            // 1-mulq + d1==0 (p1==0 and p1!=0, 1-step & 2-step, maximal shift d0=1,2,3)
            (
                10_000_000u128,
                45_000_000_000_000u128,
                50_000_000_000_000u128,
            ),
            (u128::from(u64::MAX), u128::from(u64::MAX), 1u128),
            (u128::from(u64::MAX), u128::from(u64::MAX), 2u128),
            (u128::from(u64::MAX), u128::from(u64::MAX), 3u128),
            (
                u128::from(u64::MAX),
                u128::from(u64::MAX),
                u128::from(u64::MAX) - 1,
            ),
            (u128::from(u64::MAX), u128::from(u64::MAX), 1u128 << 63),
            // 1-mulq + d1!=0 (prod < denom and prod >= denom)
            (10_000u128, 20_000u128, (1u128 << 70) + 7),
            (
                u128::from(u64::MAX),
                u128::from(u64::MAX),
                (1u128 << 64) + 1,
            ),
            // 2-mulq (l1==0, r1!=0) + d1==0 and d1!=0
            (
                1_000_000_000_000_000_000u128,
                85_000_000_000_000_000_000_000u128,
                100_000_000_000_000_000_000_000u128,
            ),
            (1_000_000_000u128, (1u128 << 80) + 17, 1_000_000_007u128),
            // 4-mulq (l1!=0) + u2==d1 + q>=2^64 + d1==0
            (d_hi - 1, u128::MAX, d_hi),
            (u128::MAX, d_hi - 1, d_hi),
            (1u128 << 90, 1u128 << 85, (1u128 << 88) + 7),
            (1u128 << 80, (1u128 << 75) + 13, 1u128 << 60),
            (u128::MAX, u128::MAX, u128::MAX),
            (u128::MAX, u128::MAX - 1, u128::MAX),
        ];
        for (a, b, d) in whale_pairs {
            for rounding in [Rounding::Down, Rounding::Up] {
                let got = convert_to_shares(U256::from(a), U256::from(d), U256::from(b), rounding)
                    .unwrap();
                let want = convert_to_shares_reference(
                    U256::from(a),
                    U256::from(d),
                    U256::from(b),
                    rounding,
                )
                .unwrap();
                assert_eq!(got, want);
            }
            let max_r = vault_wide_max_redeem_shares(
                U256::from(a),
                U256::from(d),
                U256::from(b),
                VaultPauseState::Active,
            )
            .unwrap();
            let max_r_cold =
                vault_wide_max_redeem_shares_cold(U256::from(a), U256::from(d), U256::from(b))
                    .unwrap();
            assert_eq!(max_r, max_r_cold);
        }
    }
}

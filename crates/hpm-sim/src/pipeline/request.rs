//! Inputs of the simulation pipeline: the [`SimulationRequest`] and the policies, tracked
//! queries, prices and health probes it carries.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, Chain, ExecutionId, PlanId, RiskMandate};
use hpm_kernel::{Rounding, checked_mul_div_u256};
use hpm_registry::{ContractRegistry, MutableProxyPolicy, ProxyVerificationMode};
use hpm_rpc::SnapshotHeader;

use crate::chain_rules::{BaseL1FeeConfig, SimulationBlockMode};
use crate::error::SimError;
use crate::guards::{ExpectedOutputCheck, HealthReading};

/// Canonical Ethereum Mainnet USDT address (known legacy void-return ERC-20 token).
pub const MAINNET_USDT_ADDRESS: Address =
    alloy_primitives::address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");

/// Returns the default allowlist of known legacy void-returning ERC-20 tokens for `chain`
/// (currently Ethereum Mainnet USDT only; empty on Base).
#[must_use]
pub fn default_void_return_erc20_allowlist(chain: Chain) -> BTreeSet<Address> {
    let mut set = BTreeSet::new();
    if chain == Chain::EthereumMainnet {
        set.insert(MAINNET_USDT_ADDRESS);
    }
    set
}

/// Onchain lending health probe evaluated directly against post-simulation REVM state overlay
/// (`FC-10`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed onchain lending health-probe ontology (Aave v3 and Compound v2 / Moonwell)"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtocolHealthProbe {
    /// Calls Aave v3 `Pool.getUserAccountData(account)` on the post-simulation overlay and
    /// converts the returned risk-adjusted collateral, debt, and liquidation threshold into a
    /// [`HealthCheckStage::Final`] health reading.
    ///
    /// [`HealthCheckStage::Final`]: crate::guards::HealthCheckStage::Final
    AaveV3 {
        /// Protocol label (e.g., `"aave_v3"`).
        protocol: String,
        /// Aave v3 Pool contract address.
        pool: Address,
        /// Account address whose borrowing health is checked.
        account: Address,
    },
    /// Calls Compound v2 / Moonwell `Comptroller.getAccountLiquidity(account)` on the
    /// post-simulation overlay, failing closed if `error != 0` or `shortfall > 0`.
    CompoundV2 {
        /// Protocol label (e.g., `"moonwell_core"`).
        protocol: String,
        /// Comptroller / Unitroller proxy address.
        comptroller: Address,
        /// Account address whose liquidity/shortfall is checked.
        account: Address,
    },
}

/// Pre-state contract/proxy verification descriptor executed in Step 1 (`FC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractVerificationSpec {
    /// Target contract (or declared EIP-7702 EOA) address.
    pub address: Address,
    /// Expected runtime codehash at `address`.
    pub expected_codehash: B256,
    /// Proxy/EIP-7702 verification mode covering all 6 proxy kinds.
    pub mode: ProxyVerificationMode,
    /// Mutable proxy drift policy (`PinImplementationStrict` by default).
    pub proxy_policy: MutableProxyPolicy,
    /// Expected intermediate EIP-1967 Beacon address (REQUIRED when `mode` is
    /// [`ProxyVerificationMode::Eip1967Beacon`] unless supplied by `req.registry`).
    pub expected_beacon_address: Option<Address>,
    /// Expected `keccak256` of runtime bytecode at `expected_beacon_address` (REQUIRED when `mode`
    /// is [`ProxyVerificationMode::Eip1967Beacon`] unless supplied by `req.registry`).
    pub expected_beacon_codehash: Option<B256>,
}

/// Tracked `(account, token)` pair observed before and after REVM execution via `balanceOf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedBalanceQuery {
    /// Holder account address.
    pub account: Address,
    /// ERC-20 token contract address.
    pub token: Address,
}

/// Tracked `(owner, token, spender)` tuple observed before and after REVM execution via
/// `allowance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrackedAllowanceQuery {
    /// Token owner address.
    pub owner: Address,
    /// ERC-20 token contract address.
    pub token: Address,
    /// Approved spender address.
    pub spender: Address,
}

/// Rational price converting 1 unit of an asset into `base_currency` (`price_num / price_den`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetBasePrice {
    /// Numerator in smallest units of `base_currency`.
    pub num: U256,
    /// Strictly positive denominator in smallest units of the priced asset.
    pub den: U256,
}

const TEN_POW_6_U128: u128 = 1_000_000;
const TEN_POW_8_U128: u128 = 100_000_000;
const TEN_POW_18_U128: u128 = 1_000_000_000_000_000_000;
const TEN_POW_24_U128: u128 = 1_000_000_000_000_000_000_000_000;
const TEN_POW_26_U128: u128 = 100_000_000_000_000_000_000_000_000;
const TEN_POW_36_U128: u128 = 1_000_000_000_000_000_000_000_000_000_000_000_000;

const FIVE_POW_6_U128: u128 = 15_625;
const FIVE_POW_8_U128: u128 = 390_625;
const FIVE_POW_36_U128: u128 = 14_551_915_228_366_851_806_640_625;
const FIVE_POW_36_LO: u64 = 0xe7bc_9071_5b34_b9f1;
const FIVE_POW_36_HI: u64 = 0x0000_0000_000c_097c;
/// `floor(2^147 / 5^36)`: guarantees `q_est = floor((x_hi * M_5POW36_U64) / 2^83)` is within
/// `{0, 1}` of `floor(x / 5^36)` for every `x: u128` (max error `< 3e-6`).
const M_5POW36_U64: u64 = 12_259_964_326_927_110_866;

/// Precomputed Möller–Granlund normalized divisors and 2-by-1 reciprocals for `10^18`, `10^24`,
/// and `10^26`:
/// - `10^18 << 4  = 0xde0b_6b3a_7640_0000`
/// - `10^24 >> 16 = 0xd3c2_1bce_cced_a100`
/// - `10^26 >> 23 = 0xa56f_a5b9_9019_a5c8`
const DN_10POW18: u64 = 0xde0b_6b3a_7640_0000;
const RECIP_10POW18: u64 = 0x2725_dd1d_243a_ba0e;
const DN_10POW24: u64 = 0xd3c2_1bce_cced_a100;
const RECIP_10POW24: u64 = 0x357c_299a_88ea_76a5;
const DN_10POW26: u64 = 0xa56f_a5b9_9019_a5c8;
const RECIP_10POW26: u64 = 0x8c24_0c4a_ecb1_3bb5;

const Q_2_128_DIV_5POW6: u128 = 21_778_071_482_940_061_661_655_974_875_633_165;
const R_2_128_MOD_5POW6: u128 = 8_331;
const Q_2_128_DIV_5POW8: u128 = 871_122_859_317_602_466_466_238_995_025_326;
const R_2_128_MOD_5POW8: u128 = 242_706;
const Q_2_128_DIV_5POW36: u128 = 23_384_026_197_294;
const R_2_128_MOD_5POW36: u128 = 6_500_213_333_599_436_162_742_706;
/// Maximum `s_hi = hi >> 36` such that `(s_hi + 1) * R_2_128_MOD_5POW36 < 2^128`.
const MAX_S_HI_5POW36: u128 = 52_349_415_235_654;

#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
    let b = v.to_le_bytes();
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let hi = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    (lo, hi)
}

#[inline]
const fn u128_from_limbs(lo: u64, hi: u64) -> u128 {
    let lo_b = lo.to_le_bytes();
    let hi_b = hi.to_le_bytes();
    u128::from_le_bytes([
        lo_b[0], lo_b[1], lo_b[2], lo_b[3], lo_b[4], lo_b[5], lo_b[6], lo_b[7], hi_b[0], hi_b[1],
        hi_b[2], hi_b[3], hi_b[4], hi_b[5], hi_b[6], hi_b[7],
    ])
}

#[inline]
const fn u128_to_u256(v: u128) -> U256 {
    let (lo, hi) = split_u128(v);
    U256::from_limbs([lo, hi, 0, 0])
}

#[derive(Clone, Copy)]
enum DivExactness {
    Exact,
    Inexact,
}

#[inline]
const fn u128_div_nonzero(n: u128, d: u128) -> u128 {
    match n.checked_div(d) {
        Some(q) => q,
        None => 0,
    }
}

#[inline]
const fn u64_div_nonzero(n: u64, d: u64) -> u64 {
    match n.checked_div(d) {
        Some(q) => q,
        None => 0,
    }
}

#[inline]
const fn round_u128_to_u256(q: u128, exactness: DivExactness, rounding: Rounding) -> U256 {
    if matches!(rounding, Rounding::Down) || matches!(exactness, DivExactness::Exact) {
        u128_to_u256(q)
    } else if let Some(inc) = q.checked_add(1) {
        u128_to_u256(inc)
    } else {
        U256::from_limbs([0, 0, 1, 0])
    }
}

#[expect(
    clippy::inline_always,
    reason = "2-mulq division-free normalized 2-by-1 kernel for constant decimal scales"
)]
#[inline(always)]
fn udiv_2by1_norm(u1: u64, u0: u64, dn: u64, recip: u64) -> (u64, u64) {
    let (p_lo, p_hi) = split_u128(u128::from(u1).wrapping_mul(u128::from(recip)));
    let (q0, carry) = p_lo.overflowing_add(u0);
    let mut q1 = p_hi
        .wrapping_add(u1)
        .wrapping_add(u64::from(carry))
        .wrapping_add(1);
    let mut rem = u0.wrapping_sub(q1.wrapping_mul(dn));
    if rem > q0 {
        q1 = q1.wrapping_sub(1);
        rem = rem.wrapping_add(dn);
    }
    if rem >= dn {
        q1 = q1.wrapping_add(1);
        rem = rem.wrapping_sub(dn);
    }
    (q1, rem)
}

#[expect(
    clippy::inline_always,
    reason = "single merged call site in AssetBasePrice::convert; avoids sret stack spill"
)]
#[inline(always)]
fn div_3by1_norm(u2: u64, u1: u64, u0: u64, dn: u64, recip: u64) -> (u128, u64) {
    if u2 == 0 && u1 < dn {
        let (q0, r0) = udiv_2by1_norm(u1, u0, dn, recip);
        return (u128::from(q0), r0);
    }
    let (q1, r1) = udiv_2by1_norm(u2, u1, dn, recip);
    let (q0, r0) = udiv_2by1_norm(r1, u0, dn, recip);
    (u128_from_limbs(q0, q1), r0)
}

/// Exact `(floor(x / 5^36), x % 5^36)` in 2 `mulq` + 1 `imul` with zero division instructions.
#[inline]
fn div_rem_5pow36_u128(x: u128) -> (u64, u128) {
    let (_, x_hi) = split_u128(x);
    let (_, m_hi) = split_u128(u128::from(x_hi).wrapping_mul(u128::from(M_5POW36_U64)));
    let q_est = m_hi.wrapping_shr(19);
    // `q_est < 2^45`, so `q_est * FIVE_POW_36` never overflows `u128` and is always `<= x`.
    let prod = u128::from(q_est)
        .wrapping_mul(u128::from(FIVE_POW_36_LO))
        .wrapping_add(u128::from(q_est.wrapping_mul(FIVE_POW_36_HI)).wrapping_shl(64));
    let rem = x.wrapping_sub(prod);
    if rem >= FIVE_POW_36_U128 {
        (q_est.wrapping_add(1), rem.wrapping_sub(FIVE_POW_36_U128))
    } else {
        (q_est, rem)
    }
}

#[inline]
fn wide_mul_u128(a0: u64, a1: u64, b0: u64, b1: u64) -> (u128, u128) {
    let lo_lo = u128::from(a0).wrapping_mul(u128::from(b0));
    let lo_hi = u128::from(a0).wrapping_mul(u128::from(b1));
    let hi_lo = u128::from(a1).wrapping_mul(u128::from(b0));
    let hi_hi = u128::from(a1).wrapping_mul(u128::from(b1));

    let (ll0, ll1) = split_u128(lo_lo);
    let (lh0, lh1) = split_u128(lo_hi);
    let (hl0, hl1) = split_u128(hi_lo);

    let mid = u128::from(ll1)
        .wrapping_add(u128::from(lh0))
        .wrapping_add(u128::from(hl0));
    let (mid_lo, mid_carry) = split_u128(mid);
    let hi = hi_hi
        .wrapping_add(u128::from(lh1))
        .wrapping_add(u128::from(hl1))
        .wrapping_add(u128::from(mid_carry));
    (hi, u128_from_limbs(ll0, mid_lo))
}

#[cold]
#[inline(never)]
fn div_ten_pow_36_wide_cold(hi: u128, lo: u128, rounding: Rounding) -> Option<U256> {
    let low_mask = (1u128 << 36).wrapping_sub(1);
    let low_rem_zero = (lo & low_mask) == 0;
    let s_hi = hi.wrapping_shr(36);
    if s_hi > MAX_S_HI_5POW36 {
        return None;
    }
    let s_lo = lo.wrapping_shr(36) | hi.wrapping_shl(92);
    let rem_add = s_hi.wrapping_mul(R_2_128_MOD_5POW36);
    let (sum_lo, carry) = s_lo.overflowing_add(rem_add);
    let (q_hi, rem_in) = if carry {
        (
            s_hi.wrapping_add(1).wrapping_mul(Q_2_128_DIV_5POW36),
            sum_lo.wrapping_add(R_2_128_MOD_5POW36),
        )
    } else {
        (s_hi.wrapping_mul(Q_2_128_DIV_5POW36), sum_lo)
    };
    let (q_rem, rem) = div_rem_5pow36_u128(rem_in);
    let q = q_hi.wrapping_add(u128::from(q_rem));
    let exactness = if low_rem_zero && rem == 0 {
        DivExactness::Exact
    } else {
        DivExactness::Inexact
    };
    Some(round_u128_to_u256(q, exactness, rounding))
}

#[inline]
const fn div_ten_pow_k<const K: u32, const FIVE_K: u128, const Q_128: u128, const R_128: u128>(
    hi: u128,
    lo: u128,
    rounding: Rounding,
) -> U256 {
    let low_mask = 1u128.wrapping_shl(K).wrapping_sub(1);
    let low_rem_zero = (lo & low_mask) == 0;
    let s_hi = hi.wrapping_shr(K);
    let s_lo = lo.wrapping_shr(K) | hi.wrapping_shl(128u32.wrapping_sub(K));
    if s_hi == 0 {
        let q = u128_div_nonzero(s_lo, FIVE_K);
        let exactness = if low_rem_zero && q.wrapping_mul(FIVE_K) == s_lo {
            DivExactness::Exact
        } else {
            DivExactness::Inexact
        };
        return round_u128_to_u256(q, exactness, rounding);
    }
    let rem_add = s_hi.wrapping_mul(R_128);
    let (sum_lo, carry) = s_lo.overflowing_add(rem_add);
    let (q_hi, rem) = if carry {
        (
            s_hi.wrapping_add(1).wrapping_mul(Q_128),
            sum_lo.wrapping_add(R_128),
        )
    } else {
        (s_hi.wrapping_mul(Q_128), sum_lo)
    };
    let q_rem = u128_div_nonzero(rem, FIVE_K);
    let q = q_hi.wrapping_add(q_rem);
    let exactness = if low_rem_zero && q_rem.wrapping_mul(FIVE_K) == rem {
        DivExactness::Exact
    } else {
        DivExactness::Inexact
    };
    round_u128_to_u256(q, exactness, rounding)
}

#[inline]
fn div_3by2_single_div(u2: u64, u1: u64, u0: u64, d1: u64, d0: u64) -> (u64, u128) {
    let d128 = u128_from_limbs(d0, d1);
    if u2 == d1 {
        let u_lo = u128_from_limbs(u0, u1);
        let (pos_lo, pos_carry) = u_lo.overflowing_add(d128);
        let neg = u128::from(d0).wrapping_shl(64);
        if pos_carry || pos_lo >= neg {
            return (u64::MAX, pos_lo.wrapping_sub(neg));
        }
        let deficit = neg.wrapping_sub(pos_lo);
        return (u64::MAX.wrapping_sub(1), d128.wrapping_sub(deficit));
    }
    let num = u128_from_limbs(u1, u2);
    let d1_128 = u128::from(d1);
    let q128 = u128_div_nonzero(num, d1_128);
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

/// Out-of-line handler for non-primary `u128` denominators (`10^6`, `10^8`, powers of two, and
/// arbitrary `u128`), keeping [`AssetBasePrice::convert`]'s hot path small and register-resident.
#[inline(never)]
fn div_u256_by_u128_other(hi: u128, lo: u128, d: u128, rounding: Rounding) -> U256 {
    if d == TEN_POW_6_U128 {
        return div_ten_pow_k::<6, FIVE_POW_6_U128, Q_2_128_DIV_5POW6, R_2_128_MOD_5POW6>(
            hi, lo, rounding,
        );
    }
    if d == TEN_POW_8_U128 {
        return div_ten_pow_k::<8, FIVE_POW_8_U128, Q_2_128_DIV_5POW8, R_2_128_MOD_5POW8>(
            hi, lo, rounding,
        );
    }
    if d.is_power_of_two() {
        let shift = d.trailing_zeros();
        let low_mask = 1u128.wrapping_shl(shift).wrapping_sub(1);
        let exactness = if (lo & low_mask) == 0 {
            DivExactness::Exact
        } else {
            DivExactness::Inexact
        };
        let q = lo.wrapping_shr(shift) | hi.wrapping_shl(128u32.wrapping_sub(shift));
        return round_u128_to_u256(q, exactness, rounding);
    }
    let (q, rem) = div_u256_by_u128_fast(hi, lo, d);
    let exactness = if rem == 0 {
        DivExactness::Exact
    } else {
        DivExactness::Inexact
    };
    round_u128_to_u256(q, exactness, rounding)
}

/// Exact fast `(hi * 2^128 + lo) / d` for `d > 0`, `hi < d`, avoiding `__umodti3` and 512-bit
/// Knuth division.
#[inline]
fn div_u256_by_u128_fast(hi: u128, lo: u128, d: u128) -> (u128, u128) {
    if hi == 0 {
        if let (Ok(lo64), Ok(d64)) = (u64::try_from(lo), u64::try_from(d)) {
            let q = u64_div_nonzero(lo64, d64);
            let rem = lo64.wrapping_sub(q.wrapping_mul(d64));
            return (u128::from(q), u128::from(rem));
        }
        let q = u128_div_nonzero(lo, d);
        return (q, lo.wrapping_sub(q.wrapping_mul(d)));
    }
    let (d0, d1) = split_u128(d);
    let (l0, l1) = split_u128(lo);
    let (h0, h1) = split_u128(hi);
    if d1 == 0 {
        let d_128 = u128::from(d0);
        let cur1 = u128_from_limbs(l1, h0);
        let q1 = u128_div_nonzero(cur1, d_128);
        let r1 = cur1.wrapping_sub(q1.wrapping_mul(d_128));
        let cur0 = r1.wrapping_shl(64) | u128::from(l0);
        let q0 = u128_div_nonzero(cur0, d_128);
        let r0 = cur0.wrapping_sub(q0.wrapping_mul(d_128));
        return (q1.wrapping_shl(64) | q0, r0);
    }
    let shift = d1.leading_zeros();
    let (dn1, dn0, u3, u2, u1, u0) = if shift == 0 {
        (d1, d0, h1, h0, l1, l0)
    } else {
        let inv = 64u32.wrapping_sub(shift);
        (
            d1.wrapping_shl(shift) | d0.wrapping_shr(inv),
            d0.wrapping_shl(shift),
            h1.wrapping_shl(shift) | h0.wrapping_shr(inv),
            h0.wrapping_shl(shift) | l1.wrapping_shr(inv),
            l1.wrapping_shl(shift) | l0.wrapping_shr(inv),
            l0.wrapping_shl(shift),
        )
    };
    if u3 == 0 && (u2 < dn1 || (u2 == dn1 && u1 < dn0)) {
        let (q0, rem0) = div_3by2_single_div(u2, u1, u0, dn1, dn0);
        return (u128::from(q0), rem0.wrapping_shr(shift));
    }
    let (q1, rem1) = div_3by2_single_div(u3, u2, u1, dn1, dn0);
    let (r1_lo, r1_hi) = split_u128(rem1);
    let (q0, rem0) = div_3by2_single_div(r1_hi, r1_lo, u0, dn1, dn0);
    (u128_from_limbs(q0, q1), rem0.wrapping_shr(shift))
}

impl AssetBasePrice {
    /// Identity 1:1 price (for `base_currency` itself).
    #[must_use]
    pub const fn one() -> Self {
        Self {
            num: U256::from_limbs([1, 0, 0, 0]),
            den: U256::from_limbs([1, 0, 0, 0]),
        }
    }

    /// Converts `amount` into smallest units of `base_currency` with explicit [`Rounding`].
    ///
    /// # Errors
    ///
    /// Returns [`SimError::Math`] on zero denominator or 256-bit overflow.
    #[inline]
    pub fn convert(&self, amount: U256, rounding: Rounding) -> Result<U256, SimError> {
        let [a0, a1, a2, a3] = *amount.as_limbs();
        let [n0, n1, n2, n3] = *self.num.as_limbs();
        let [d0, d1, d2, d3] = *self.den.as_limbs();
        if (a2 | a3 | n2 | n3 | d2 | d3) == 0 {
            let d = u128_from_limbs(d0, d1);
            if d != 0 {
                if n0 == d0 && n1 == d1 {
                    return Ok(amount);
                }
                let (hi, lo) = wide_mul_u128(a0, a1, n0, n1);
                if hi < d {
                    if d == TEN_POW_36_U128 {
                        if hi.wrapping_shr(36) == 0 {
                            let s_lo = lo.wrapping_shr(36) | hi.wrapping_shl(92);
                            let (q, rem) = div_rem_5pow36_u128(s_lo);
                            let exactness = if rem == 0 && lo.trailing_zeros() >= 36 {
                                DivExactness::Exact
                            } else {
                                DivExactness::Inexact
                            };
                            return Ok(round_u128_to_u256(u128::from(q), exactness, rounding));
                        }
                        if let Some(res) = div_ten_pow_36_wide_cold(hi, lo, rounding) {
                            return Ok(res);
                        }
                        return Ok(div_u256_by_u128_other(hi, lo, d, rounding));
                    }
                    let norm_params = if d == TEN_POW_24_U128 {
                        let (h0, h1) = split_u128(hi);
                        let (l0, l1) = split_u128(lo);
                        Some((
                            h1.wrapping_shl(48) | h0.wrapping_shr(16),
                            h0.wrapping_shl(48) | l1.wrapping_shr(16),
                            l1.wrapping_shl(48) | l0.wrapping_shr(16),
                            l0.trailing_zeros() >= 16,
                            DN_10POW24,
                            RECIP_10POW24,
                        ))
                    } else if d == TEN_POW_26_U128 {
                        let (h0, h1) = split_u128(hi);
                        let (l0, l1) = split_u128(lo);
                        Some((
                            h1.wrapping_shl(41) | h0.wrapping_shr(23),
                            h0.wrapping_shl(41) | l1.wrapping_shr(23),
                            l1.wrapping_shl(41) | l0.wrapping_shr(23),
                            l0.trailing_zeros() >= 23,
                            DN_10POW26,
                            RECIP_10POW26,
                        ))
                    } else if d == TEN_POW_18_U128 {
                        let (h0, _) = split_u128(hi);
                        let (l0, l1) = split_u128(lo);
                        Some((
                            h0.wrapping_shl(4) | l1.wrapping_shr(60),
                            l1.wrapping_shl(4) | l0.wrapping_shr(60),
                            l0.wrapping_shl(4),
                            true,
                            DN_10POW18,
                            RECIP_10POW18,
                        ))
                    } else {
                        None
                    };
                    if let Some((u2, u1, u0, low_rem_zero, dn, recip)) = norm_params {
                        let (q, rem) = div_3by1_norm(u2, u1, u0, dn, recip);
                        let exactness = if rem == 0 && low_rem_zero {
                            DivExactness::Exact
                        } else {
                            DivExactness::Inexact
                        };
                        return Ok(round_u128_to_u256(q, exactness, rounding));
                    }
                    return Ok(div_u256_by_u128_other(hi, lo, d, rounding));
                }
            }
        }
        self.convert_fallback(&amount, rounding)
    }

    #[cold]
    #[inline(never)]
    fn convert_fallback(&self, amount: &U256, rounding: Rounding) -> Result<U256, SimError> {
        if self.den.is_zero() {
            return Err(SimError::Math(hpm_kernel::KernelMathError::DivisionByZero));
        }
        if self.num == self.den {
            return Ok(*amount);
        }
        if amount.is_zero() || self.num.is_zero() {
            return Ok(U256::ZERO);
        }
        let [d0, d1, d2, d3] = *self.den.as_limbs();
        if d0 == 1 && (d1 | d2 | d3) == 0 {
            return amount
                .checked_mul(self.num)
                .ok_or(SimError::Math(hpm_kernel::KernelMathError::Overflow));
        }
        let limbs = checked_mul_div_u256(
            *amount.as_limbs(),
            *self.num.as_limbs(),
            *self.den.as_limbs(),
            rounding,
        )?;
        Ok(U256::from_limbs(limbs))
    }
}

/// Policy for enforcing a mandatory terminal `HpmPostConditionGuard` (`FC-10`).
///
/// Controls whether `LoweredBundle::postcondition_commitment` is required before issuing a
/// [`SimulationCertificate`].
///
/// [`SimulationCertificate`]: hpm_domain::SimulationCertificate
#[expect(
    clippy::exhaustive_enums,
    reason = "closed post-condition guard enforcement policy ontology"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PostConditionEnforcement {
    /// Strict production default (`FC-10`): any state-changing bundle MUST seal a non-vacuous
    /// `PostConditionCommitment` inside a single atomic reverting transaction AND actually execute
    /// that guard successfully in local REVM before a [`SimulationCertificate`] can be issued.
    ///
    /// [`SimulationCertificate`]: hpm_domain::SimulationCertificate
    MandatoryForStateChanging,
    /// Permits unguarded dry-run certification (e.g., simple native ETH transfer tests or
    /// benchmarks without a deployed guard contract).
    AllowUnguardedDryRun,
}

/// Policy for enforcing manifest proxy validation via [`ContractRegistry`] (`FC-02`).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed manifest registry enforcement policy ontology for FC-02 certification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegistryEnforcement {
    /// Strict certification default (`FC-02`): `req.registry` MUST be `Some(...)` so every pinned
    /// contract/proxy is validated against manifest proxy constraints before certification.
    RequireManifestForCertification,
    /// Permits dry-run simulation/testing without a loaded [`ContractRegistry`].
    AllowUnregisteredDryRun,
}

/// Controls whether committed EVM logs are ABI-decoded eagerly or deferred until winner selection.
///
/// When [`Self::Deferred`] is selected on `Simulator`, raw committed logs are retained inside
/// [`SimulationOutput`] until [`SimulationOutput::decode_deferred_events`] is called.
///
/// [`SimulationOutput`]: crate::SimulationOutput
/// [`SimulationOutput::decode_deferred_events`]: crate::SimulationOutput::decode_deferred_events
#[expect(
    clippy::exhaustive_enums,
    reason = "closed two-state event decoding mode (eager vs deferred)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DecodeEventsMode {
    /// Decode every committed log immediately into `report.decoded_events` (default, 100%
    /// backward compatible).
    #[default]
    Eager,
    /// Skip per-log ABI decoding during multi-candidate screening; retain raw logs inside
    /// `SimulationOutput` so callers can decode ONLY the winning candidate via
    /// `SimulationOutput::decode_deferred_events`. `SimulationReport`'s digests and certificates
    /// are completely unaffected.
    Deferred,
}

/// Complete configuration for running the 7-step local REVM simulation pipeline on a
/// [`LoweredBundle`].
///
/// [`LoweredBundle`]: hpm_execution_ir::LoweredBundle
#[derive(Clone, Debug)]
pub struct SimulationRequest<'a> {
    /// Owning execution plan identifier.
    pub plan_id: PlanId,
    /// Pinned block header matching `bundle.block_ref`.
    pub header: SnapshotHeader,
    /// Hypothetical child block vs. historical pre-tx replay mode.
    pub block_mode: SimulationBlockMode,
    /// Block beneficiary / coinbase address.
    pub beneficiary: Address,
    /// Explicit block `PREVRANDAO` (`mix_hash`) value — NEVER silently substituted with
    /// `header.block_hash` (`FC-08`).
    pub prevrandao: B256,
    /// Base L1 data fee & operator fee source (ignored on Ethereum Mainnet).
    pub base_l1_fee_config: BaseL1FeeConfig,
    /// Governing operator [`RiskMandate`].
    pub mandate: RiskMandate,
    /// Accounting denominator currency for gas fees and net-drain valuation.
    pub base_currency: AssetId,
    /// Optional approved [`ExecutionId`] to assert byte-identity (`FC-01`).
    pub expected_execution_id: Option<ExecutionId>,
    /// Policy governing mandatory terminal onchain post-condition guard verification (`FC-10`).
    pub postcondition_enforcement: PostConditionEnforcement,
    /// Policy governing mandatory [`ContractRegistry`] manifest proxy validation (`FC-02`).
    pub registry_enforcement: RegistryEnforcement,
    /// Optional verified contract registry for manifest proxy enforcement & rich ABI decoding.
    pub registry: Option<&'a ContractRegistry>,
    /// Optional additional pre-state contract/proxy verification specs (`FC-02`, `E3031`..`E3034`).
    /// Cannot weaken, suppress, or contradict `bundle.sealed_code_pins`!
    pub contract_checks: Vec<ContractVerificationSpec>,
    /// Tracked `(account, token)` ERC-20 pairs observed pre/post via `balanceOf`.
    pub tracked_balances: Vec<TrackedBalanceQuery>,
    /// Tracked `(owner, token, spender)` ERC-20 tuples observed pre/post via `allowance`.
    pub tracked_allowances: Vec<TrackedAllowanceQuery>,
    /// Spenders allowed to retain non-zero bounded allowances.
    pub allowed_spenders: BTreeSet<Address>,
    /// Recipients allowed to receive positive token/ETH transfers.
    pub allowed_recipients: BTreeSet<Address>,
    /// Additional managed custody accounts (beyond `bundle.sender` and `bundle.executor`) whose
    /// native and ERC-20 balances are included in net base-value drain evaluation (`E5010`) and
    /// pre-state EIP-7702 checks (`E3034`).
    pub managed_accounts: BTreeSet<Address>,
    /// Explicit allowlist of legacy void-returning ERC-20 token contracts permitted to return
    /// empty bytes (`[]`) inside a `Multicall3` batch without failing boolean return verification.
    pub void_return_erc20_allowlist: BTreeSet<Address>,
    /// Optional expected Gnosis Safe module address for scoped Safe silent-failure attribution.
    pub expected_safe_module: Option<Address>,
    /// Asset -> `base_currency` conversion prices for net base-value drain & gas valuation.
    pub asset_prices: BTreeMap<AssetId, AssetBasePrice>,
    /// Optional override for post-simulation realizable unwind value (for exit-trap detection).
    pub realizable_unwind_override_base: Option<u128>,
    /// Optional pre-supplied lending health readings.
    pub health_readings: Vec<HealthReading>,
    /// Live post-simulation lending health probes executed directly against the REVM state
    /// overlay (`FC-10`).
    pub health_probes: Vec<ProtocolHealthProbe>,
    /// Optional expected output checks (slippage / post-condition deltas).
    pub expected_outputs: Vec<ExpectedOutputCheck>,
    /// Maximum call frames permitted before tripping [`SimError::ResourceBudgetExceeded`].
    pub max_call_frames: usize,
}

impl SimulationRequest<'_> {
    /// Copies this request into a new lifetime `'b` borrowing the supplied `registry`.
    pub(super) fn clone_with_registry<'b>(
        &self,
        registry: Option<&'b ContractRegistry>,
    ) -> SimulationRequest<'b> {
        SimulationRequest {
            plan_id: self.plan_id,
            header: self.header,
            block_mode: self.block_mode,
            beneficiary: self.beneficiary,
            prevrandao: self.prevrandao,
            base_l1_fee_config: self.base_l1_fee_config.share(),
            mandate: self.mandate.clone(),
            base_currency: self.base_currency,
            expected_execution_id: self.expected_execution_id,
            postcondition_enforcement: self.postcondition_enforcement,
            registry_enforcement: self.registry_enforcement,
            registry,
            contract_checks: self.contract_checks.clone(),
            tracked_balances: Vec::from(self.tracked_balances.as_slice()),
            tracked_allowances: Vec::from(self.tracked_allowances.as_slice()),
            allowed_spenders: self.allowed_spenders.iter().copied().collect(),
            allowed_recipients: self.allowed_recipients.iter().copied().collect(),
            managed_accounts: self.managed_accounts.iter().copied().collect(),
            void_return_erc20_allowlist: self.void_return_erc20_allowlist.iter().copied().collect(),
            expected_safe_module: self.expected_safe_module,
            asset_prices: self.asset_prices.iter().map(|(&k, &v)| (k, v)).collect(),
            realizable_unwind_override_base: self.realizable_unwind_override_base,
            health_readings: self.health_readings.clone(),
            health_probes: self.health_probes.clone(),
            expected_outputs: self.expected_outputs.clone(),
            max_call_frames: self.max_call_frames,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use hpm_kernel::{KernelMathError, Rounding, checked_mul_div_u256};

    use super::{
        AssetBasePrice, TEN_POW_6_U128, TEN_POW_8_U128, TEN_POW_18_U128, TEN_POW_24_U128,
        TEN_POW_26_U128, TEN_POW_36_U128,
    };
    use crate::error::SimError;

    fn ref_convert(
        price: AssetBasePrice,
        amount: U256,
        rounding: Rounding,
    ) -> Result<U256, SimError> {
        let limbs = checked_mul_div_u256(
            *amount.as_limbs(),
            *price.num.as_limbs(),
            *price.den.as_limbs(),
            rounding,
        )?;
        Ok(U256::from_limbs(limbs))
    }

    #[test]
    fn asset_base_price_convert_zero_denominator_always_fails_closed() {
        let cases = [
            (
                AssetBasePrice {
                    num: U256::ZERO,
                    den: U256::ZERO,
                },
                U256::ZERO,
            ),
            (
                AssetBasePrice {
                    num: U256::ZERO,
                    den: U256::ZERO,
                },
                U256::from(42u64),
            ),
            (
                AssetBasePrice {
                    num: U256::from(1u64),
                    den: U256::ZERO,
                },
                U256::ZERO,
            ),
            (
                AssetBasePrice {
                    num: U256::MAX,
                    den: U256::ZERO,
                },
                U256::MAX,
            ),
        ];
        for (price, amount) in cases {
            for rounding in [Rounding::Down, Rounding::Up] {
                let actual = price.convert(amount, rounding);
                let expected = ref_convert(price, amount, rounding);
                assert!(
                    matches!(actual, Err(SimError::Math(KernelMathError::DivisionByZero))),
                    "den == 0 must return DivisionByZero for price={price:?}, amount={amount}"
                );
                assert_eq!(actual.is_err(), expected.is_err(), "reference parity");
            }
        }
    }

    #[test]
    fn asset_base_price_convert_differential_parity_across_all_fast_and_wide_paths() {
        let vals = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(2u64),
            U256::from(3u64),
            U256::from(7u64),
            U256::from(10_000u64),
            U256::from(3_245_123_456u64),
            U256::from(u64::MAX),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(u128::from(u64::MAX).saturating_add(1)),
            U256::from(100_000_000_000_000_000_000_000_000u128),
            U256::from(u128::MAX),
            U256::from_limbs([0, 0, 1, 0]),
            U256::from_limbs([17, 99, 1_000_000_007, 0]),
            U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 1]),
            U256::MAX,
        ];
        for &amount in &vals {
            for &num in &vals {
                for &den in &vals {
                    let price = AssetBasePrice { num, den };
                    for rounding in [Rounding::Down, Rounding::Up] {
                        let actual = price.convert(amount, rounding).map_err(|e| e.to_string());
                        let expected =
                            ref_convert(price, amount, rounding).map_err(|e| e.to_string());
                        assert_eq!(
                            actual, expected,
                            "mismatch for amount={amount}, num={num}, den={den}, rounding={rounding:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn asset_base_price_convert_decimal_scales_and_wide_boundaries_parity() {
        let dens = [
            U256::from(TEN_POW_6_U128),
            U256::from(TEN_POW_8_U128),
            U256::from(TEN_POW_18_U128),
            U256::from(TEN_POW_24_U128),
            U256::from(TEN_POW_26_U128),
            U256::from(TEN_POW_36_U128),
            U256::from(1u128 << 64),
            U256::from(1u128 << 127),
            U256::from(999_999_999_999_999_989u128),
            U256::from(1_234_567_890_123_456_789_012_345_678u128),
            U256::from(u128::MAX),
        ];
        let nums = [
            U256::from(1u64),
            U256::from(3_000_000_000_000_000_000_000u128),
            U256::from(100_000_000_000_000_000_000_000_000_000u128),
            U256::from(TEN_POW_18_U128),
            U256::from(TEN_POW_24_U128),
            U256::from(TEN_POW_36_U128),
            U256::from(u128::MAX.wrapping_sub(1)),
            U256::from(u128::MAX),
        ];
        let amounts = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(10_000u64),
            U256::from(1_000_000_000_000_000_000u128),
            U256::from(100_000_000_000_000_000_000u128),
            U256::from(10_000_000_000_000_000_000_000_000u128),
            U256::from(TEN_POW_36_U128),
            U256::from(u128::MAX),
            // Exceeds u128 limbs (wide U256 fallback)
            U256::from_limbs([123, 456, 789, 0]),
        ];
        for &den in &dens {
            for &num in &nums {
                let price = AssetBasePrice { num, den };
                for &amount in &amounts {
                    for rounding in [Rounding::Down, Rounding::Up] {
                        let actual = price.convert(amount, rounding).map_err(|e| e.to_string());
                        let expected =
                            ref_convert(price, amount, rounding).map_err(|e| e.to_string());
                        assert_eq!(
                            actual, expected,
                            "decimal/boundary mismatch: amount={amount}, num={num}, den={den}, rounding={rounding:?}"
                        );
                    }
                }
            }
        }

        // Explicitly exercise q == u128::MAX with non-zero remainder promoting to 2^128 on Rounding::Up
        // and s_hi == MAX_S_HI_5POW36 + 1 fallback on 10^36.
        let mut x = 0x9e37_79b9_7f4a_7c15u128;
        for &den in &dens {
            for _ in 0..64 {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let a = U256::from(x);
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let n = U256::from(x);
                let price = AssetBasePrice { num: n, den };
                for rounding in [Rounding::Down, Rounding::Up] {
                    let actual = price.convert(a, rounding).map_err(|e| e.to_string());
                    let expected = ref_convert(price, a, rounding).map_err(|e| e.to_string());
                    assert_eq!(actual, expected, "prng mismatch: a={a}, n={n}, den={den}");
                }
            }
        }
    }
}

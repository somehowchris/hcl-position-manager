//! Fee accrual by a trader key (design §11.3, ADR-003 C7).
//!
//! Trading fees accrue in a proof only through real swaps signed by a second fresh key, the trader,
//! and the blocks those swaps mine: this module never moves the clock. [`trade`] runs round trips
//! through one pinned concentrated-liquidity pool by Metarouter `CL_SWAP_EXACT_IN` commands, each
//! paid under an exact approval, and reports the volume and the pool's fees owed to its gauge
//! (`gaugeFees()`), the voters' share of the trading fees.
//!
//! [`fee_yield`] turns a stake's fee revenue and the volume that earned it into a yield per unit
//! of volume, in parts per billion; the `sAERO` fact proof records it for low-vote stock-pool gauges
//! so the DS-4b fixtures can size the volume that crosses their threshold (task 10.2, PR-57).

use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::SolCall;
use hpm_rpc::SnapshotHeader;

use crate::BlockStamp;
use crate::abi::{CL_SWAP_EXACT_IN, approveCall, gaugeFeesCall, token0Call};
use crate::accounts::{ProofRole, admit_account};
use crate::error::ForkProofError;
use crate::funding::{FreshKey, metarouter_execute_call, swap_exact_in_input};
use crate::harness::EphemeralAnvilHarness;
use crate::pins::PinnedContract;

/// Seconds a trader swap stays valid after the head it was built at.
const TRADE_DEADLINE_SECS: u64 = 3_600;

/// Parts per billion: the unit of [`FeeYield::yield_ppb`].
const PPB: u64 = 1_000_000_000;

/// A pool a trader swaps through, and the two tokens it trades.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TradeRoute {
    /// The router row (the Metarouter).
    pub router: &'static PinnedContract,
    /// The CL pool row.
    pub pool: &'static PinnedContract,
    /// The token the trader holds and sells first.
    pub token_a: &'static PinnedContract,
    /// The token the trader buys, then sells back.
    pub token_b: &'static PinnedContract,
}

impl TradeRoute {
    /// Round trips `token_a` → `token_b` → `token_a` through `pool` by `router`.
    #[must_use]
    pub const fn new(
        router: &'static PinnedContract,
        pool: &'static PinnedContract,
        token_a: &'static PinnedContract,
        token_b: &'static PinnedContract,
    ) -> Self {
        Self {
            router,
            pool,
            token_a,
            token_b,
        }
    }
}

/// Fees a pool owes its gauge, per pool token (`gaugeFees()`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GaugeFees {
    /// Owed in the pool's `token0`.
    pub token0: u128,
    /// Owed in the pool's `token1`.
    pub token1: u128,
}

/// What a trader's round trips did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccrualReport {
    /// Swaps sent (two per round trip).
    pub swaps: u32,
    /// `token_a` sold into the pool, summed over the swaps.
    pub sold_a: U256,
    /// `token_b` sold into the pool, summed over the swaps.
    pub sold_b: U256,
    /// Whether `token_a` is the pool's `token0`.
    pub a_is_token0: bool,
    /// The pool's fees owed to its gauge before the first swap.
    pub gauge_fees_before: GaugeFees,
    /// The same after the last swap.
    pub gauge_fees_after: GaugeFees,
    /// The head before the first swap.
    pub first: BlockStamp,
    /// The head after the last swap.
    pub last: BlockStamp,
}

impl AccrualReport {
    /// The gauge's fees that the swaps accrued, per pool token. A gauge that collected in between
    /// would show less; nothing collects during [`trade`].
    #[must_use]
    pub const fn accrued(&self) -> GaugeFees {
        GaugeFees {
            token0: self
                .gauge_fees_after
                .token0
                .saturating_sub(self.gauge_fees_before.token0),
            token1: self
                .gauge_fees_after
                .token1
                .saturating_sub(self.gauge_fees_before.token1),
        }
    }

    /// Whether the voters' share of the fees grew in both pool tokens.
    #[must_use]
    pub const fn fees_grew_in_both_tokens(&self) -> bool {
        let accrued = self.accrued();
        accrued.token0 > 0 && accrued.token1 > 0
    }
}

/// Fee revenue per unit of trading volume, both in one quote token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FeeYield {
    /// Volume traded, valued in the quote token.
    pub volume_quote: U256,
    /// Fees earned over that volume, valued in the quote token.
    pub earned_quote: U256,
    /// `⌊earned · 10⁹ / volume⌋`: fee revenue per unit of volume, in parts per billion.
    pub yield_ppb: U256,
}

/// Maximum `u128` value whose product with [`PPB`] fits in `u128` (`floor(u128::MAX / 10^9)`).
const MAX_U128_FOR_PPB: u128 = 340_282_366_920_938_463_463_374_607_431;

/// Splits a `u128` into little-endian `(lo, hi)` `u64` limbs without `as` casts.
#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = v.to_le_bytes();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

/// Exact `u64` multiply-accumulate returning `(lo, hi_carry)`.
#[inline]
fn mac_u64(acc: u64, a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = u128::from(a)
        .wrapping_mul(u128::from(b))
        .wrapping_add(u128::from(acc))
        .wrapping_add(u128::from(carry));
    split_u128(wide)
}

/// Exact `U256` squaring into 8 little-endian `u64` limbs, specializing 2-limb (`u128`) and
/// 3-limb (`uint160`, all CL `sqrtPriceX96`) inputs without 8×8 `U512` multiplication.
#[inline]
fn square_u256_limbs(x: [u64; 4]) -> [u64; 8] {
    let [x0, x1, x2, x3] = x;
    if (x2 | x3) == 0 {
        if x1 == 0 {
            let (r0, r1) = split_u128(u128::from(x0).wrapping_mul(u128::from(x0)));
            return [r0, r1, 0, 0, 0, 0, 0, 0];
        }
        // (x0 + x1 * 2^64)^2 = x0^2 + 2*x0*x1*2^64 + x1^2*2^128
        let (r0, c0) = split_u128(u128::from(x0).wrapping_mul(u128::from(x0)));
        let (m_lo, m_hi) = split_u128(u128::from(x0).wrapping_mul(u128::from(x1)));
        let (r1, c1) = split_u128(
            u128::from(c0)
                .wrapping_add(u128::from(m_lo))
                .wrapping_add(u128::from(m_lo)),
        );
        let (s2_lo, s2_hi) = split_u128(u128::from(x1).wrapping_mul(u128::from(x1)));
        let (r2, c2) = split_u128(
            u128::from(s2_lo)
                .wrapping_add(u128::from(c1))
                .wrapping_add(u128::from(m_hi))
                .wrapping_add(u128::from(m_hi)),
        );
        let r3 = s2_hi.wrapping_add(c2);
        return [r0, r1, r2, r3, 0, 0, 0, 0];
    }
    if x3 == 0 {
        // 3x3 -> 6-limb squaring covering all uint160 CL sqrtPriceX96 values.
        let (r0, c0) = split_u128(u128::from(x0).wrapping_mul(u128::from(x0)));
        let (p01_lo, p01_hi) = split_u128(u128::from(x0).wrapping_mul(u128::from(x1)));
        let (p02_lo, p02_hi) = split_u128(u128::from(x0).wrapping_mul(u128::from(x2)));
        let (p11_lo, p11_hi) = split_u128(u128::from(x1).wrapping_mul(u128::from(x1)));
        let (p12_lo, p12_hi) = split_u128(u128::from(x1).wrapping_mul(u128::from(x2)));
        let (p22_lo, p22_hi) = split_u128(u128::from(x2).wrapping_mul(u128::from(x2)));

        let (r1, c1) = split_u128(
            u128::from(c0)
                .wrapping_add(u128::from(p01_lo))
                .wrapping_add(u128::from(p01_lo)),
        );
        let (r2, c2) = split_u128(
            u128::from(c1)
                .wrapping_add(u128::from(p01_hi))
                .wrapping_add(u128::from(p01_hi))
                .wrapping_add(u128::from(p11_lo))
                .wrapping_add(u128::from(p02_lo))
                .wrapping_add(u128::from(p02_lo)),
        );
        let (r3, c3) = split_u128(
            u128::from(c2)
                .wrapping_add(u128::from(p11_hi))
                .wrapping_add(u128::from(p02_hi))
                .wrapping_add(u128::from(p02_hi))
                .wrapping_add(u128::from(p12_lo))
                .wrapping_add(u128::from(p12_lo)),
        );
        let (r4, c4) = split_u128(
            u128::from(c3)
                .wrapping_add(u128::from(p12_hi))
                .wrapping_add(u128::from(p12_hi))
                .wrapping_add(u128::from(p22_lo)),
        );
        let r5 = p22_hi.wrapping_add(c4);
        return [r0, r1, r2, r3, r4, r5, 0, 0];
    }
    let u = U256::from_limbs(x);
    *u.widening_mul::<256, 4, 512, 8>(u).as_limbs()
}

/// Computes `floor(a * b / 2^192)` returning `None` iff `a * b >= 2^448` (which is equivalent to
/// either `a * b >= 2^512` or `(a * b) >> 192 >= 2^256`).
#[inline]
fn mul_u256_u512_shr192_checked(a: [u64; 4], b: [u64; 8]) -> Option<U256> {
    let [a0, a1, a2, a3] = a;
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b;
    if (a0 | a1 | a2 | a3) == 0 {
        return Some(U256::ZERO);
    }
    // Ultra-fast 2x4-limb path (amount0 < 2^128 and sqrtPriceX96 < 2^128): product < 2^384 < 2^448.
    if (a2 | a3 | b4 | b5 | b6 | b7) == 0 {
        let (p0, c0) = split_u128(u128::from(a0).wrapping_mul(u128::from(b0)));
        let _ = p0;
        let (p1, c1) = mac_u64(0, a0, b1, c0);
        let (p2, c2) = mac_u64(0, a0, b2, c1);
        let (p3, c3) = mac_u64(0, a0, b3, c2);
        let p4 = c3;

        let (_, d0) = mac_u64(p1, a1, b0, 0);
        let (_, d1) = mac_u64(p2, a1, b1, d0);
        let (r3, d2) = mac_u64(p3, a1, b2, d1);
        let (r4, r5) = mac_u64(p4, a1, b3, d2);
        return Some(U256::from_limbs([r3, r4, r5, 0]));
    }
    if b7 != 0 {
        return None;
    }
    let mut p = [0u64; 7];
    let b_active = [b0, b1, b2, b3, b4, b5, b6];
    for (i, &ai) in a.iter().enumerate() {
        if ai == 0 {
            continue;
        }
        let mut carry = 0u64;
        for (j, &bj) in b_active.iter().enumerate() {
            let k = i.wrapping_add(j);
            if k >= 7 {
                if bj != 0 {
                    return None;
                }
                continue;
            }
            if let Some(slot) = p.get_mut(k) {
                let (lo, hi) = mac_u64(*slot, ai, bj, carry);
                *slot = lo;
                carry = hi;
            }
        }
        if carry != 0 {
            return None;
        }
    }
    let [_, _, _, r3, r4, r5, r6] = p;
    Some(U256::from_limbs([r3, r4, r5, r6]))
}

/// Runs normalized Knuth Algorithm D for `un[0..=num_len] / vn[0..den_len]` where `den_len >= 2`
/// and the quotient is known to fit in 4 limbs (`U256`).
#[inline]
fn knuth_div_normalized(
    mut un: [u64; 8],
    vn: [u64; 8],
    num_len: usize,
    den_len: usize,
) -> Option<U256> {
    let vn1 = vn.get(den_len.wrapping_sub(1)).copied().unwrap_or(0);
    let vn2 = vn.get(den_len.wrapping_sub(2)).copied().unwrap_or(0);
    let mut quot = [0u64; 4];
    let mut limb_idx = num_len.wrapping_sub(den_len).min(3);
    loop {
        let u_hi = un.get(limb_idx.wrapping_add(den_len)).copied().unwrap_or(0);
        let u_lo = un
            .get(limb_idx.wrapping_add(den_len).wrapping_sub(1))
            .copied()
            .unwrap_or(0);
        let u_next = un
            .get(limb_idx.wrapping_add(den_len).wrapping_sub(2))
            .copied()
            .unwrap_or(0);
        let (mut qhat, mut rhat, mut overflow) = if u_hi >= vn1 {
            let (rem_ov, ov) = u_lo.overflowing_add(vn1);
            (u64::MAX, rem_ov, ov)
        } else {
            let wide = u128::from(u_hi).wrapping_shl(64) | u128::from(u_lo);
            let qv = u64::try_from(wide.checked_div(u128::from(vn1))?).ok()?;
            let rv = u64::try_from(wide.checked_rem(u128::from(vn1))?).ok()?;
            (qv, rv, false)
        };
        while !overflow
            && u128::from(qhat).wrapping_mul(u128::from(vn2))
                > (u128::from(rhat).wrapping_shl(64) | u128::from(u_next))
        {
            qhat = qhat.wrapping_sub(1);
            let (r_new, ov) = rhat.overflowing_add(vn1);
            rhat = r_new;
            overflow = ov;
        }
        let mut borrow = 0u64;
        for step in 0..den_len {
            let vi = vn.get(step).copied().unwrap_or(0);
            let (p_lo, p_hi) = split_u128(
                u128::from(qhat)
                    .wrapping_mul(u128::from(vi))
                    .wrapping_add(u128::from(borrow)),
            );
            let idx = limb_idx.wrapping_add(step);
            let cur = un.get(idx).copied().unwrap_or(0);
            let (diff, under) = cur.overflowing_sub(p_lo);
            if let Some(slot) = un.get_mut(idx) {
                *slot = diff;
            }
            borrow = p_hi.wrapping_add(u64::from(under));
        }
        let top_idx = limb_idx.wrapping_add(den_len);
        let top_val = un.get(top_idx).copied().unwrap_or(0);
        let (top_diff, neg) = top_val.overflowing_sub(borrow);
        if let Some(slot) = un.get_mut(top_idx) {
            *slot = top_diff;
        }
        if neg {
            qhat = qhat.wrapping_sub(1);
            let mut carry = 0u64;
            for step in 0..den_len {
                let idx = limb_idx.wrapping_add(step);
                let sum = u128::from(un.get(idx).copied().unwrap_or(0))
                    .wrapping_add(u128::from(vn.get(step).copied().unwrap_or(0)))
                    .wrapping_add(u128::from(carry));
                let (lo, hi) = split_u128(sum);
                if let Some(slot) = un.get_mut(idx) {
                    *slot = lo;
                }
                carry = hi;
            }
            if let Some(slot) = un.get_mut(top_idx) {
                *slot = slot.wrapping_add(carry);
            }
        }
        if let Some(slot) = quot.get_mut(limb_idx) {
            *slot = qhat;
        }
        if limb_idx == 0 {
            break;
        }
        limb_idx = limb_idx.wrapping_sub(1);
    }
    Some(U256::from_limbs(quot))
}

/// Computes `floor((num * 2^192) / den)` returning `None` iff `den == 0` or the quotient `>= 2^256`
/// (equivalently `num >= den * 2^64`).
#[inline]
fn div_shl192_by_u512_to_u256(num: [u64; 4], den: [u64; 8]) -> Option<U256> {
    let mut den_len = 8usize;
    while den_len > 0 && den.get(den_len.wrapping_sub(1)).copied().unwrap_or(0) == 0 {
        den_len = den_len.wrapping_sub(1);
    }
    if den_len == 0 {
        return None;
    }
    let [a0, a1, a2, a3] = num;
    if (a0 | a1 | a2 | a3) == 0 {
        return Some(U256::ZERO);
    }
    if den_len <= 3 {
        let [d0, d1, d2, ..] = den;
        if (a3, a2, a1, a0) >= (d2, d1, d0, 0) {
            return None;
        }
    }
    let shifted_num = [0u64, 0, 0, a0, a1, a2, a3, 0];
    let mut num_len = 7usize;
    while num_len > 0
        && shifted_num
            .get(num_len.wrapping_sub(1))
            .copied()
            .unwrap_or(0)
            == 0
    {
        num_len = num_len.wrapping_sub(1);
    }
    if num_len < den_len {
        return Some(U256::ZERO);
    }
    if den_len == 1 {
        let [d0, ..] = den;
        let mut quot = [0u64; 4];
        let mut rem = if num_len == 5 { a1 } else { 0 };
        let mut limb_idx = num_len.wrapping_sub(1).min(3);
        loop {
            let cur = u128::from(rem).wrapping_shl(64)
                | u128::from(shifted_num.get(limb_idx).copied().unwrap_or(0));
            let qj = u64::try_from(cur.checked_div(u128::from(d0))?).ok()?;
            rem = u64::try_from(cur.checked_rem(u128::from(d0))?).ok()?;
            if let Some(slot) = quot.get_mut(limb_idx) {
                *slot = qj;
            }
            if limb_idx == 0 {
                break;
            }
            limb_idx = limb_idx.wrapping_sub(1);
        }
        return Some(U256::from_limbs(quot));
    }

    let shift = den
        .get(den_len.wrapping_sub(1))
        .copied()
        .unwrap_or(0)
        .leading_zeros();
    let mut vn = [0u64; 8];
    let mut un = [0u64; 8];
    if shift > 0 {
        let rshift = 64u32.wrapping_sub(shift);
        let mut carry = 0u64;
        for step in 0..den_len {
            let di = den.get(step).copied().unwrap_or(0);
            if let Some(slot) = vn.get_mut(step) {
                *slot = di.wrapping_shl(shift) | carry;
            }
            carry = di.wrapping_shr(rshift);
        }
        let mut carry = 0u64;
        for step in 0..num_len {
            let ui = shifted_num.get(step).copied().unwrap_or(0);
            if let Some(slot) = un.get_mut(step) {
                *slot = ui.wrapping_shl(shift) | carry;
            }
            carry = ui.wrapping_shr(rshift);
        }
        if let Some(slot) = un.get_mut(num_len) {
            *slot = carry;
        }
    } else {
        vn = den;
        un = shifted_num;
    }
    knuth_div_normalized(un, vn, num_len, den_len)
}

/// The yield of `earned_quote` over `volume_quote` (design §14, "`sAERO` fee revenue for a fresh
/// stake is tiny"; the spike earned about 0.0002 USDC for about $28k of volume).
///
/// # Errors
///
/// Returns [`ForkProofError::AssertionFailed`] for zero volume or an overflowing product.
pub fn fee_yield(volume_quote: U256, earned_quote: U256) -> Result<FeeYield, ForkProofError> {
    let yield_opt = match (*volume_quote.as_limbs(), *earned_quote.as_limbs()) {
        ([0, 0, 0, 0], _) => None,
        ([v0, v1, 0, 0], [e0, e1, 0, 0]) => {
            let e128 = u128::from(e0) | u128::from(e1).wrapping_shl(64);
            let v128 = u128::from(v0) | u128::from(v1).wrapping_shl(64);
            if e128 <= MAX_U128_FOR_PPB {
                let scaled = e128.wrapping_mul(u128::from(PPB));
                let (s_lo, s_hi) = split_u128(scaled);
                if s_hi == 0 && v1 == 0 {
                    s_lo.checked_div(v0).map(U256::from)
                } else {
                    scaled.checked_div(v128).map(U256::from)
                }
            } else {
                earned_quote
                    .checked_mul(U256::from(PPB))
                    .and_then(|scaled| scaled.checked_div(volume_quote))
            }
        }
        _ => earned_quote
            .checked_mul(U256::from(PPB))
            .and_then(|scaled| scaled.checked_div(volume_quote)),
    };
    let yield_ppb = yield_opt.ok_or_else(|| ForkProofError::AssertionFailed {
        detail: format!("no fee yield for {earned_quote} over a volume of {volume_quote}"),
    })?;
    Ok(FeeYield {
        volume_quote,
        earned_quote,
        yield_ppb,
    })
}

/// Which pool token a value is expressed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(clippy::exhaustive_enums, reason = "a pool has exactly two tokens")]
pub enum QuoteToken {
    /// The pool's `token0`.
    Token0,
    /// The pool's `token1`.
    Token1,
}

/// The value of `amount0` of `token0` plus `amount1` of `token1` in the `quote` token.
///
/// The pool price is `sqrt_price_x96` (`√(token1 per token0) · 2⁹⁶`), and the value is rounded
/// down. `None` on overflow or a zero price, in either quote token.
#[must_use]
pub fn quote_value(
    amount0: U256,
    amount1: U256,
    sqrt_price_x96: U256,
    quote: QuoteToken,
) -> Option<U256> {
    if sqrt_price_x96.is_zero() {
        return None;
    }
    match quote {
        // token0 per token1 = 2¹⁹² / sqrtP².
        QuoteToken::Token0 => {
            if amount1.is_zero() {
                return Some(amount0);
            }
            let price_x192 = square_u256_limbs(*sqrt_price_x96.as_limbs());
            let converted = div_shl192_by_u512_to_u256(*amount1.as_limbs(), price_x192)?;
            converted.checked_add(amount0)
        }
        // token1 per token0 = sqrtP² / 2¹⁹².
        QuoteToken::Token1 => {
            if amount0.is_zero() {
                return Some(amount1);
            }
            let price_x192 = square_u256_limbs(*sqrt_price_x96.as_limbs());
            let converted = mul_u256_u512_shr192_checked(*amount0.as_limbs(), price_x192)?;
            converted.checked_add(amount1)
        }
    }
}

/// The pool's fees owed to its gauge at block `at` (`gaugeFees()`).
async fn gauge_fees_at(
    harness: &EphemeralAnvilHarness,
    pool: Address,
    at: BlockStamp,
) -> Result<GaugeFees, ForkProofError> {
    let fees = harness.read_at(pool, &gaugeFeesCall {}, at).await?;
    Ok(GaugeFees {
        token0: fees.token0,
        token1: fees.token1,
    })
}

/// A header's block number, hash and timestamp.
const fn stamp(head: &SnapshotHeader) -> BlockStamp {
    BlockStamp::new(head.block_number, head.block_hash, head.timestamp)
}

/// Runs `rounds` round trips through `route` from `trader`: each sells the trader's whole balance
/// of `token_a` for `token_b`, then the whole balance of `token_b` back, under exact approvals.
///
/// The trader must already hold `token_a` (funded by [`crate::funding::fund`]). No clock RPC is
/// sent: fees accrue only through these signed swaps and the blocks they mine (ADR-003 C7).
///
/// # Errors
///
/// Returns [`ForkProofError::AccountRefused`] when the trader is not admitted as a trader,
/// [`ForkProofError::AssertionFailed`] when a pinned contract differs from its pin, the trader
/// holds nothing to sell, a swap reverts or delivers nothing, and RPC errors as they come.
pub async fn trade(
    harness: &EphemeralAnvilHarness,
    trader: &FreshKey,
    route: &TradeRoute,
    rounds: u16,
) -> Result<AccrualReport, ForkProofError> {
    admit_account(trader.address(), ProofRole::Trader)?;
    let head = harness.latest_header().await?;
    let first = stamp(&head);
    let pins = [route.router, route.pool, route.token_a, route.token_b];
    let (pins_res, token0_res, gauge_fees_before_res) = tokio::join!(
        PinnedContract::check_all_live_at(&pins, harness, &head),
        harness.read_at(route.pool.address, &token0Call {}, first),
        gauge_fees_at(harness, route.pool.address, first),
    );
    pins_res?;
    let swaps =
        u32::from(rounds)
            .checked_mul(2)
            .ok_or_else(|| ForkProofError::AssertionFailed {
                detail: format!("{rounds} round trips overflow the swap count"),
            })?;
    let token0 = token0_res?;
    let gauge_fees_before = gauge_fees_before_res?;
    let mut sold = (U256::ZERO, U256::ZERO);
    for _ in 0..rounds {
        let a = swap_all(harness, trader, route, route.token_a).await?;
        let b = swap_all(harness, trader, route, route.token_b).await?;
        sold = (checked_sum(sold.0, a)?, checked_sum(sold.1, b)?);
    }
    let last = stamp(&harness.latest_header().await?);
    let gauge_fees_after = gauge_fees_at(harness, route.pool.address, last).await?;
    let report = AccrualReport {
        swaps,
        sold_a: sold.0,
        sold_b: sold.1,
        a_is_token0: token0 == route.token_a.address,
        gauge_fees_before,
        gauge_fees_after,
        first,
        last,
    };
    tracing::info!(?report, pool = route.pool.name, "trader round trips done");
    Ok(report)
}

/// Sells the trader's whole balance of `sell` through the route's pool; returns the amount sold.
async fn swap_all(
    harness: &EphemeralAnvilHarness,
    trader: &FreshKey,
    route: &TradeRoute,
    sell: &PinnedContract,
) -> Result<U256, ForkProofError> {
    let head = harness.latest_header().await?;
    let amount = harness
        .query_erc20_balance(&head, sell.address, trader.address())
        .await?;
    if amount.is_zero() {
        return Err(ForkProofError::AssertionFailed {
            detail: format!("the trader holds no {} to sell", sell.name),
        });
    }
    let approve = approveCall {
        spender: route.router.address,
        amount,
    };
    harness
        .send_ok(
            trader.signer(),
            sell.address,
            Bytes::from(approve.abi_encode()),
            U256::ZERO,
        )
        .await?;
    let call = metarouter_execute_call(
        &[CL_SWAP_EXACT_IN],
        vec![swap_exact_in_input(
            vec![route.pool.address],
            sell.address,
            amount,
            U256::from(1_u8),
            trader.address(),
        )],
        head.timestamp.saturating_add(TRADE_DEADLINE_SECS),
    );
    harness
        .send_ok(trader.signer(), route.router.address, call, U256::ZERO)
        .await?;
    Ok(amount)
}

fn checked_sum(sum: U256, add: U256) -> Result<U256, ForkProofError> {
    sum.checked_add(add)
        .ok_or_else(|| ForkProofError::AssertionFailed {
            detail: String::from("trade volume overflows"),
        })
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;

    use super::*;
    use crate::funding::{FundingLeg, fund};
    use crate::pins::{ForkScenario, base};

    /// `sqrtPriceX96` of the USDC / `NVDAc` pool at the pin (token0 USDC, 6 decimals; token1 `NVDAc`,
    /// 8 decimals): about 0.6608 `NVDAc` units per USDC unit, `NVDAc` near 151 USDC.
    const NVDA_SQRT_PRICE_X96: u128 = 64_401_628_626_314_348_690_678_508_489;

    #[test]
    fn accrual_fee_yield_is_parts_per_billion_of_volume() {
        // The spike: about 0.0002 USDC (200 units) earned on about $28k (28e9 units) of volume.
        let spike = fee_yield(U256::from(28_000_000_000_u64), U256::from(200_u64)).unwrap();
        assert_eq!(
            spike.yield_ppb,
            U256::from(7_u8),
            "200 / 28e9 = 7.1 ppb, rounded down"
        );
        assert_eq!(
            fee_yield(U256::from(1_000_u64), U256::from(1_000_u64))
                .unwrap()
                .yield_ppb,
            U256::from(PPB),
            "all of the volume is a billion parts per billion"
        );
        assert!(
            fee_yield(U256::ZERO, U256::from(1_u8)).is_err(),
            "no volume"
        );
        assert!(fee_yield(U256::from(1_u8), U256::MAX).is_err(), "overflow");
    }

    #[test]
    fn accrual_quote_value_prices_the_other_token_at_the_pool_price() {
        let sqrt = U256::from(NVDA_SQRT_PRICE_X96);
        // 1 NVDAc (1e8 units) in USDC units: 1e8 · 2^192 / sqrtP² ≈ 151.3 USDC.
        let one_nvda = quote_value(
            U256::ZERO,
            U256::from(100_000_000_u64),
            sqrt,
            QuoteToken::Token0,
        )
        .unwrap();
        assert!(
            (150_000_000_u64..153_000_000).contains(&one_nvda.to::<u64>()),
            "{one_nvda}"
        );
        // 151.3 USDC back in NVDAc units is about 1e8, rounded down twice at most.
        let back = quote_value(one_nvda, U256::ZERO, sqrt, QuoteToken::Token1).unwrap();
        assert!(
            (99_999_990_u64..=100_000_000).contains(&back.to::<u64>()),
            "{back}"
        );
        // The quote token's own amount is added as is.
        assert_eq!(
            quote_value(U256::from(5_u8), U256::ZERO, sqrt, QuoteToken::Token0),
            Some(U256::from(5_u8))
        );
        assert_eq!(
            quote_value(
                U256::from(1_u8),
                U256::from(1_u8),
                U256::ZERO,
                QuoteToken::Token0
            ),
            None,
            "a zero price values nothing"
        );
        assert_eq!(
            quote_value(
                U256::from(1_u8),
                U256::from(1_u8),
                U256::ZERO,
                QuoteToken::Token1
            ),
            None,
            "a zero price values nothing in token1 either"
        );
        assert_eq!(
            quote_value(U256::MAX, U256::ZERO, U256::MAX, QuoteToken::Token1),
            None,
            "an overflowing value is refused"
        );
    }

    #[test]
    fn accrual_report_accrues_saturating_per_token() {
        let report = AccrualReport {
            swaps: 4,
            sold_a: U256::from(10_u8),
            sold_b: U256::from(20_u8),
            a_is_token0: true,
            gauge_fees_before: GaugeFees {
                token0: 7,
                token1: 9,
            },
            gauge_fees_after: GaugeFees {
                token0: 12,
                token1: 9,
            },
            first: BlockStamp::new(1, B256::repeat_byte(1), 10),
            last: BlockStamp::new(9, B256::repeat_byte(9), 26),
        };
        assert_eq!(
            report.accrued(),
            GaugeFees {
                token0: 5,
                token1: 0
            }
        );
        assert!(!report.fees_grew_in_both_tokens());
        let collected = AccrualReport {
            gauge_fees_after: GaugeFees {
                token0: 1,
                token1: 10,
            },
            ..report
        };
        assert_eq!(
            collected.accrued().token0,
            0,
            "a collection never underflows"
        );
        assert!(!collected.fees_grew_in_both_tokens());
    }

    /// The module moves time only by the blocks its signed swaps mine: it names no clock control
    /// (ADR-003 C7). The needles are built at run time so this test does not name them either.
    #[test]
    fn accrual_sends_no_clock_rpc() {
        let source = include_str!("accrual.rs");
        let code = source.split("#[cfg(test)]").next().unwrap_or_default();
        for needle in [
            ["Chain", "Clock"].concat(),
            ["crate::", "clock"].concat(),
            ["evm", "_"].concat(),
            ["anvil", "_"].concat(),
        ] {
            assert!(!code.contains(&needle), "accrual.rs names {needle}");
        }
    }

    #[test]
    fn quote_value_and_fee_yield_exhaustive_reference_parity() {
        use alloy_primitives::U512;

        fn ref_quote_value(a0: U256, a1: U256, sp: U256, q: QuoteToken) -> Option<U256> {
            if sp.is_zero() {
                return None;
            }
            let p192 = U512::from(sp).checked_mul(U512::from(sp))?;
            let q192 = U512::from(1_u8).checked_shl(192)?;
            let conv = match q {
                QuoteToken::Token0 => U512::from(a1).checked_mul(q192)?.checked_div(p192)?,
                QuoteToken::Token1 => U512::from(a0).checked_mul(p192)?.checked_div(q192)?,
            };
            let own = match q {
                QuoteToken::Token0 => a0,
                QuoteToken::Token1 => a1,
            };
            U256::checked_from_limbs_slice(conv.as_limbs())?.checked_add(own)
        }

        let corners = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(2u64),
            U256::from(u64::MAX),
            U256::from(1u128 << 96),
            U256::from(u128::MAX),
            U256::from_limbs([u64::MAX, u64::MAX, u64::from(u32::MAX), 0]),
            U256::from_limbs([1, 2, 3, 4]),
            U256::MAX,
        ];
        for &sp in &corners {
            for &a0 in &corners {
                for &a1 in &corners {
                    for q in [QuoteToken::Token0, QuoteToken::Token1] {
                        assert_eq!(
                            quote_value(a0, a1, sp, q),
                            ref_quote_value(a0, a1, sp, q),
                            "corner parity mismatch ({a0}, {a1}, {sp}, {q:?})"
                        );
                    }
                }
            }
        }
        let mut s: u64 = 0x1234_5678_9abc_def0;
        let mut next = || {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            s ^ (s >> 27)
        };
        for i in 0..2_048usize {
            let sp = match i % 5 {
                0 => U256::from(next() | 1),
                1 => U256::from_limbs([next() | 1, next() & 0xffff_ffff, 0, 0]),
                2 => U256::from_limbs([next() | 1, next(), next() & 0xffff_ffff, 0]),
                3 => U256::from_limbs([next() | 1, next(), next(), next() & 0xffff]),
                _ => U256::from_limbs([next() | 1, next(), 0, 0]),
            };
            let a0 = U256::from_limbs([
                next(),
                if i % 3 == 0 { 0 } else { next() },
                if i % 4 == 0 { next() } else { 0 },
                0,
            ]);
            let a1 = U256::from_limbs([
                next(),
                if i % 3 == 1 { 0 } else { next() },
                if i % 4 == 1 { next() } else { 0 },
                0,
            ]);
            for q in [QuoteToken::Token0, QuoteToken::Token1] {
                assert_eq!(
                    quote_value(a0, a1, sp, q),
                    ref_quote_value(a0, a1, sp, q),
                    "prng quote_value mismatch at i={i}"
                );
            }
            let vol = if i % 7 == 0 {
                U256::from(next() | 1)
            } else {
                sp
            };
            let earned = a0;
            let want = earned
                .checked_mul(U256::from(PPB))
                .and_then(|sc| sc.checked_div(vol));
            assert_eq!(
                fee_yield(vol, earned).ok().map(|f| f.yield_ppb),
                want,
                "prng fee_yield mismatch at i={i}"
            );
        }
    }

    /// Ether the trader starts with.
    const TRADER_WEI: u128 = 3_000_000_000_000_000_000;
    /// Ether the trader turns into USDC.
    const TRADER_USDC_WEI: u128 = 2_000_000_000_000_000_000;

    /// Fees on a chosen pool grow after real swaps by a second fresh key, the trader, with no clock
    /// RPC: only signed swaps and the blocks they mine (design §11.3, ADR-003 C7).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "live network RPC fork"]
    async fn accrual_live_trader_swaps_grow_the_pools_gauge_fees() {
        let cfg = ForkScenario::FeeAccrual.launch_config().unwrap();
        let harness = EphemeralAnvilHarness::spawn(cfg).await.unwrap();
        let holder = FreshKey::generate(ProofRole::Holder).unwrap();
        let trader = FreshKey::generate(ProofRole::Trader).unwrap();
        assert_ne!(holder.address(), trader.address(), "a second fresh key");
        fund(
            &harness,
            &trader,
            &[
                FundingLeg::Native {
                    wei: U256::from(TRADER_WEI),
                },
                FundingLeg::UniswapV3ExactIn {
                    router: &base::SWAP_ROUTER02,
                    token_in: &base::WETH9,
                    token_out: &base::USDC,
                    fee: 500,
                    amount: U256::from(TRADER_USDC_WEI),
                    min_out: U256::from(1_000_000_000_u64),
                },
            ],
        )
        .await
        .unwrap();
        let route = TradeRoute::new(
            &base::METAROUTER,
            &base::USDC_NVDAC_CL_POOL,
            &base::USDC,
            &base::NVDAC,
        );
        let report = trade(&harness, &trader, &route, 2).await.unwrap();
        println!("{report:?}");
        assert_eq!(report.swaps, 4);
        assert!(report.a_is_token0, "USDC is the pool's token0");
        assert!(
            report.fees_grew_in_both_tokens(),
            "the voters' share grew in both tokens: {:?}",
            report.accrued()
        );
        assert_eq!(
            report.last.number,
            report.first.number + 8,
            "eight signed transactions (an approval and a swap per swap) mined eight blocks, nothing else"
        );
        assert!(
            report.last.timestamp >= report.first.timestamp,
            "time never runs backward"
        );
        assert!(
            report.last.timestamp - report.first.timestamp < 3_600,
            "the swaps' blocks span wall-clock seconds, no clock move"
        );
    }
}

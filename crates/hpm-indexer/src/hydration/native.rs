//! Native protocol ABI decoding shared by hydration and pinned refresh.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-private hydration module shared with discovery and delta sync"
)]

use super::{
    Address, BalancerFlavor, Cow, HydratedPoolData, MulticallRequest, PassOneFailure,
    PoolAdmission, SolCall, TokenTables, U256, WAD_FEE_DENOMINATOR, approx_token_value_e18,
    balancer_ext, erc4626_abi, pow10_u256, require_ok_bytes, token_meta_for, wad_fee_to_ppm_ceil,
};
use super::{ClmmFlavor, ClmmIdentity, PoolSeed, uni_v2_abi};
use crate::abi_ext::{
    algebra_ext, convex_ext, kyber_elastic, shifted_cp_ext, solidly_single_fee, solidly_v2_ext,
    specialized_v2, univ2_ext, univ3_ext,
};
use bytes::Bytes;
use hpm_domain::ProtocolId;
use hpm_pool_state::{PoolKindTag, TickWordCoverage, UniV2Flavor};
use hpm_rpc::MulticallResult;
use std::sync::atomic::{AtomicUsize, Ordering};

const SEL_CRV: [u8; 4] = convex_ext::crvCall::SELECTOR;
const SEL_MINTER: [u8; 4] = convex_ext::minterCall::SELECTOR;
const SEL_LOCK_INCENTIVE: [u8; 4] = convex_ext::lockIncentiveCall::SELECTOR;
const SEL_TOTAL_SUPPLY: [u8; 4] = super::erc20_abi::totalSupplyCall::SELECTOR;
const SEL_TOKEN0: [u8; 4] = univ2_ext::token0Call::SELECTOR;
const SEL_TOKEN1: [u8; 4] = univ2_ext::token1Call::SELECTOR;
const SEL_GET_RESERVES: [u8; 4] = uni_v2_abi::getReservesCall::SELECTOR;
const SEL_STABLE_SWAP: [u8; 4] = specialized_v2::stableSwapCall::SELECTOR;
const SEL_TOKEN0_FEE_PCT: [u8; 4] = specialized_v2::token0FeePercentCall::SELECTOR;
const SEL_TOKEN1_FEE_PCT: [u8; 4] = specialized_v2::token1FeePercentCall::SELECTOR;
const SEL_GET_RESERVE_AFTER_TWAMM: [u8; 4] = shifted_cp_ext::getReserveAfterTwammCall::SELECTOR;
const SEL_FRAXSWAP_FEE: [u8; 4] = specialized_v2::feeCall::SELECTOR;
const SEL_ALGEBRA_GLOBAL_STATE: [u8; 4] = algebra_ext::globalStateCall::SELECTOR;
const SEL_LIQUIDITY: [u8; 4] = univ3_ext::liquidityCall::SELECTOR;
const SEL_TICK_SPACING: [u8; 4] = univ3_ext::tickSpacingCall::SELECTOR;
const SEL_KYBER_POOL_STATE: [u8; 4] = kyber_elastic::getPoolStateCall::SELECTOR;
const SEL_KYBER_LIQUIDITY_STATE: [u8; 4] = kyber_elastic::getLiquidityStateCall::SELECTOR;
const SEL_KYBER_SWAP_FEE_UNITS: [u8; 4] = kyber_elastic::swapFeeUnitsCall::SELECTOR;
const SEL_KYBER_TICK_DISTANCE: [u8; 4] = kyber_elastic::tickDistanceCall::SELECTOR;
const SEL_CONVERT_TO_SHARES: [u8; 4] = erc4626_abi::convertToSharesCall::SELECTOR;
const SEL_PREVIEW_DEPOSIT: [u8; 4] = erc4626_abi::previewDepositCall::SELECTOR;
const SEL_CONVERT_TO_ASSETS: [u8; 4] = erc4626_abi::convertToAssetsCall::SELECTOR;
const SEL_PREVIEW_REDEEM: [u8; 4] = erc4626_abi::previewRedeemCall::SELECTOR;
const SEL_BANCOR_COLLECTION_BY_POOL: [u8; 4] = shifted_cp_ext::collectionByPoolCall::SELECTOR;
const SEL_BANCOR_POOL_LIQUIDITY: [u8; 4] = shifted_cp_ext::poolLiquidityCall::SELECTOR;
const SEL_BANCOR_TRADING_FEE_PPM: [u8; 4] = shifted_cp_ext::tradingFeePPMCall::SELECTOR;
const SEL_BANCOR_TRADING_ENABLED: [u8; 4] = shifted_cp_ext::tradingEnabledCall::SELECTOR;
const SEL_SOLIDLY_GET_FEE_PAIR: [u8; 4] = solidly_v2_ext::getFeeCall::SELECTOR;
const SEL_SOLIDLY_GET_FEE_SINGLE: [u8; 4] = solidly_single_fee::getFeeCall::SELECTOR;

const fn pow10_u128_const(decimals: usize) -> u128 {
    let mut val = 1u128;
    let mut i = 0usize;
    while i < decimals {
        val = val.saturating_mul(10);
        i = i.saturating_add(1);
    }
    val
}

const fn encode_sel_u128_word(selector: [u8; 4], value: u128) -> [u8; 36] {
    let [s0, s1, s2, s3] = selector;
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
    ] = value.to_be_bytes();
    [
        s0, s1, s2, s3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b0, b1, b2, b3, b4, b5, b6,
        b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ]
}

const fn vault_spread_row(sel_a: [u8; 4], sel_b: [u8; 4], dec: usize) -> [[u8; 36]; 4] {
    let unit = pow10_u128_const(dec);
    let small = unit.saturating_mul(100);
    let large = unit.saturating_mul(1_000);
    [
        encode_sel_u128_word(sel_a, small),
        encode_sel_u128_word(sel_b, small),
        encode_sel_u128_word(sel_a, large),
        encode_sel_u128_word(sel_b, large),
    ]
}

const fn build_vault_spread_table(sel_a: [u8; 4], sel_b: [u8; 4]) -> [[[u8; 36]; 4]; 25] {
    [
        vault_spread_row(sel_a, sel_b, 0),
        vault_spread_row(sel_a, sel_b, 1),
        vault_spread_row(sel_a, sel_b, 2),
        vault_spread_row(sel_a, sel_b, 3),
        vault_spread_row(sel_a, sel_b, 4),
        vault_spread_row(sel_a, sel_b, 5),
        vault_spread_row(sel_a, sel_b, 6),
        vault_spread_row(sel_a, sel_b, 7),
        vault_spread_row(sel_a, sel_b, 8),
        vault_spread_row(sel_a, sel_b, 9),
        vault_spread_row(sel_a, sel_b, 10),
        vault_spread_row(sel_a, sel_b, 11),
        vault_spread_row(sel_a, sel_b, 12),
        vault_spread_row(sel_a, sel_b, 13),
        vault_spread_row(sel_a, sel_b, 14),
        vault_spread_row(sel_a, sel_b, 15),
        vault_spread_row(sel_a, sel_b, 16),
        vault_spread_row(sel_a, sel_b, 17),
        vault_spread_row(sel_a, sel_b, 18),
        vault_spread_row(sel_a, sel_b, 19),
        vault_spread_row(sel_a, sel_b, 20),
        vault_spread_row(sel_a, sel_b, 21),
        vault_spread_row(sel_a, sel_b, 22),
        vault_spread_row(sel_a, sel_b, 23),
        vault_spread_row(sel_a, sel_b, 24),
    ]
}

static ASSET_SPREAD_CALLS: [[[u8; 36]; 4]; 25] =
    build_vault_spread_table(SEL_CONVERT_TO_SHARES, SEL_PREVIEW_DEPOSIT);
static SHARE_SPREAD_CALLS: [[[u8; 36]; 4]; 25] =
    build_vault_spread_table(SEL_CONVERT_TO_ASSETS, SEL_PREVIEW_REDEEM);

#[inline]
const fn mc_allow_static(target: Address, call_data: &'static [u8]) -> MulticallRequest {
    MulticallRequest::allow_failure(target, Bytes::from_static(call_data))
}

#[inline]
fn encode_sel_u64_calldata(selector: [u8; 4], value: u64) -> Bytes {
    let mut buf = [0u8; 36];
    buf[0..4].copy_from_slice(&selector);
    buf[28..36].copy_from_slice(&value.to_be_bytes());
    Bytes::copy_from_slice(&buf)
}

#[inline]
fn encode_fraxswap_twamm_calldata(timestamp: u64) -> Bytes {
    std::thread_local! {
        static LAST_TWAMM: std::cell::RefCell<Option<(u64, Bytes)>> =
            const { std::cell::RefCell::new(None) };
    }
    LAST_TWAMM.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            if let Some((cached_ts, cached_bytes)) = guard.as_ref()
                && *cached_ts == timestamp
            {
                return cached_bytes.slice(..);
            }
            let encoded = encode_sel_u64_calldata(SEL_GET_RESERVE_AFTER_TWAMM, timestamp);
            let copy = encoded.slice(..);
            *guard = Some((timestamp, encoded));
            return copy;
        }
        encode_sel_u64_calldata(SEL_GET_RESERVE_AFTER_TWAMM, timestamp)
    })
}

#[inline]
fn push_sel_u256_be(buf: &mut Vec<u8>, selector: [u8; 4], word_be: &[u8; 32]) {
    buf.extend_from_slice(&selector);
    buf.extend_from_slice(word_be);
}

#[inline]
fn push_sel_address(buf: &mut Vec<u8>, selector: [u8; 4], addr: Address) {
    let mut chunk = [0u8; 36];
    chunk[0..4].copy_from_slice(&selector);
    chunk[16..36].copy_from_slice(addr.as_slice());
    buf.extend_from_slice(&chunk);
}

#[inline]
fn push_sel_address_flag(buf: &mut Vec<u8>, selector: [u8; 4], addr: Address, flag_byte: u8) {
    let mut chunk = [0u8; 68];
    chunk[0..4].copy_from_slice(&selector);
    chunk[16..36].copy_from_slice(addr.as_slice());
    chunk[67] = flag_byte;
    buf.extend_from_slice(&chunk);
}

#[inline]
const fn u128_ne_hi(w: &[u8; 32]) -> u128 {
    u128::from_ne_bytes([
        w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13],
        w[14], w[15],
    ])
}

#[inline]
const fn u128_ne_lo(w: &[u8; 32]) -> u128 {
    u128::from_ne_bytes([
        w[16], w[17], w[18], w[19], w[20], w[21], w[22], w[23], w[24], w[25], w[26], w[27], w[28],
        w[29], w[30], w[31],
    ])
}

#[inline]
const fn u128_be_lo(w: &[u8; 32]) -> u128 {
    u128::from_be_bytes([
        w[16], w[17], w[18], w[19], w[20], w[21], w[22], w[23], w[24], w[25], w[26], w[27], w[28],
        w[29], w[30], w[31],
    ])
}

/// Native-endian mask selecting the upper `(128 - low_bits)` bits of a big-endian 16-byte lane.
#[inline]
const fn ne_upper_mask(low_bits: u32) -> u128 {
    u128::from_ne_bytes((u128::MAX << low_bits).to_be_bytes())
}

const MASK_HI_12: u128 = ne_upper_mask(32);
const MASK_LO_BOOL: u128 = ne_upper_mask(1);
const MASK_LO_U8: u128 = ne_upper_mask(8);
const MASK_LO_U16: u128 = ne_upper_mask(16);
const MASK_LO_U24: u128 = ne_upper_mask(24);
const MASK_LO_U32: u128 = ne_upper_mask(32);
const MASK_LO_U112: u128 = ne_upper_mask(112);

#[inline]
const fn pad_12(w: &[u8; 32]) -> u128 {
    u128_ne_hi(w) & MASK_HI_12
}

#[inline]
const fn pad_lo_mask(w: &[u8; 32], mask: u128) -> u128 {
    u128_ne_hi(w) | (u128_ne_lo(w) & mask)
}

#[inline]
const fn pad_i24(w: &[u8; 32]) -> u128 {
    let m = if (w[29] & 0x80) != 0 { u128::MAX } else { 0 };
    (u128_ne_hi(w) ^ m) | ((u128_ne_lo(w) ^ m) & MASK_LO_U24)
}

#[inline]
const fn decode_i24_unchecked(w: &[u8; 32]) -> i32 {
    let s = if (w[29] & 0x80) != 0 {
        0xff_u8
    } else {
        0x00_u8
    };
    i32::from_be_bytes([s, w[29], w[30], w[31]])
}

#[inline]
const fn decode_word_u256_arr(w: &[u8; 32]) -> U256 {
    U256::from_be_bytes(*w)
}

#[inline]
fn decode_word_address_arr(w: &[u8; 32]) -> Option<Address> {
    (pad_12(w) == 0).then(|| Address::from_slice(&w[12..32]))
}

#[inline]
fn decode_word_bool_arr(w: &[u8; 32]) -> Option<bool> {
    (pad_lo_mask(w, MASK_LO_BOOL) == 0).then_some(w[31] == 1)
}

#[inline]
fn decode_word_u16_arr(w: &[u8; 32]) -> Option<u16> {
    (pad_lo_mask(w, MASK_LO_U16) == 0).then_some(u16::from_be_bytes([w[30], w[31]]))
}

#[inline]
fn decode_word_u24_arr(w: &[u8; 32]) -> Option<u32> {
    (pad_lo_mask(w, MASK_LO_U24) == 0).then_some(u32::from_be_bytes([0, w[29], w[30], w[31]]))
}

#[inline]
fn decode_word_u32_arr(w: &[u8; 32]) -> Option<u32> {
    (pad_lo_mask(w, MASK_LO_U32) == 0).then_some(u32::from_be_bytes([w[28], w[29], w[30], w[31]]))
}

#[inline]
fn decode_word_u128_arr(w: &[u8; 32]) -> Option<u128> {
    (u128_ne_hi(w) == 0).then_some(u128_be_lo(w))
}

#[inline]
fn decode_word_i24_arr(w: &[u8; 32]) -> Option<i32> {
    (pad_i24(w) == 0).then_some(decode_i24_unchecked(w))
}

#[inline]
const fn split_u128(v: u128) -> (u64, u64) {
    let b = v.to_le_bytes();
    (
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
        u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
    )
}

/// Precomputed `(10^d, 5^d, inv, shift)` for exact division of `< 5^d * 2^64` by `5^d` (`d in 0..=18`).
const fn pow10_div_entry(d: u32) -> (u128, u64, u64, u32) {
    let mut p10 = 1u128;
    let mut p5 = 1u64;
    let mut p5_128 = 1u128;
    let mut i = 0u32;
    while i < d {
        p10 = p10.saturating_mul(10);
        p5 = p5.saturating_mul(5);
        p5_128 = p5_128.saturating_mul(5);
        i = i.saturating_add(1);
    }
    if d == 0 {
        return (1, 1, 0, 0);
    }
    let k = 64u32.saturating_sub(p5.leading_zeros());
    let (inv, _) = split_u128((1u128 << 63u32.saturating_add(k)) / p5_128);
    (p10, p5, inv, k.saturating_sub(1))
}

const POW10_DIV_TABLE: [(u128, u64, u64, u32); 19] = [
    pow10_div_entry(0),
    pow10_div_entry(1),
    pow10_div_entry(2),
    pow10_div_entry(3),
    pow10_div_entry(4),
    pow10_div_entry(5),
    pow10_div_entry(6),
    pow10_div_entry(7),
    pow10_div_entry(8),
    pow10_div_entry(9),
    pow10_div_entry(10),
    pow10_div_entry(11),
    pow10_div_entry(12),
    pow10_div_entry(13),
    pow10_div_entry(14),
    pow10_div_entry(15),
    pow10_div_entry(16),
    pow10_div_entry(17),
    pow10_div_entry(18),
];

#[inline]
fn divrem_pow5(x_hi: u64, x_lo: u64, d_val: u64, inv: u64, shift: u32) -> (u64, u64) {
    let x = (u128::from(x_hi) << 64) | u128::from(x_lo);
    let p_lo = u128::from(x_lo).wrapping_mul(u128::from(inv));
    let p_hi = u128::from(x_hi).wrapping_mul(u128::from(inv));
    let (mut q, _) = split_u128(p_hi.wrapping_add(p_lo >> 64) >> shift);
    let d128 = u128::from(d_val);
    let mut rem = x.wrapping_sub(u128::from(q).wrapping_mul(d128));
    if rem >= d128 {
        q = q.wrapping_add(1);
        rem = rem.wrapping_sub(d128);
        if rem >= d128 {
            q = q.wrapping_add(1);
            rem = rem.wrapping_sub(d128);
        }
    }
    (q, split_u128(rem).0)
}

#[inline]
fn approx_token_value_e18_fast(amount: U256, meta: Option<&hpm_pool_state::TokenMeta>) -> u128 {
    let Some(m) = meta else {
        return 0;
    };
    let price = m.base_price_hint_e18;
    if amount.is_zero() || price == 0 {
        return 0;
    }
    let [a0, a1, a2, a3] = *amount.as_limbs();
    let dec = usize::from(m.decimals);
    if (a2 | a3) == 0
        && let Some(&(scale10, pow5, inv, shift)) = POW10_DIV_TABLE.get(dec)
    {
        let amount128 = u128::from(a0) | (u128::from(a1) << 64);
        if dec == 0 {
            return amount128.saturating_mul(price);
        }
        if price == scale10 {
            return amount128;
        }
        let [p0, p1, p2, p3] = *U256::from(amount128)
            .wrapping_mul(U256::from(price))
            .as_limbs();
        let lo = u128::from(p0) | (u128::from(p1) << 64);
        let hi = u128::from(p2) | (u128::from(p3) << 64);
        let d_u32 = u32::from(m.decimals);
        let s_hi = hi >> d_u32;
        if s_hi >= u128::from(pow5) {
            return u128::MAX;
        }
        let s_lo = (lo >> d_u32) | (hi << 128u32.saturating_sub(d_u32));
        let (s_lo_lo, s_lo_hi) = split_u128(s_lo);
        let (q1, r1) = divrem_pow5(split_u128(s_hi).0, s_lo_hi, pow5, inv, shift);
        let (q2, _) = divrem_pow5(r1, s_lo_lo, pow5, inv, shift);
        return (u128::from(q1) << 64) | u128::from(q2);
    }
    approx_token_value_e18(amount, Some(m))
}

#[inline]
fn approx_clmm_in_range_tvl_e18_fast(
    liquidity: u128,
    sqrt_price_x96: U256,
    meta0: Option<&hpm_pool_state::TokenMeta>,
    meta1: Option<&hpm_pool_state::TokenMeta>,
) -> u128 {
    if liquidity == 0 || sqrt_price_x96.is_zero() {
        return 0;
    }
    let liq = U256::from(liquidity);
    let tvl0 = if meta0.is_some_and(|m| m.base_price_hint_e18 != 0) {
        let amount0 = liq
            .checked_shl(96)
            .and_then(|num| num.checked_div(sqrt_price_x96))
            .unwrap_or(U256::ZERO);
        approx_token_value_e18_fast(amount0, meta0)
    } else {
        0
    };
    let tvl1 = if meta1.is_some_and(|m| m.base_price_hint_e18 != 0) {
        let amount1 = liq
            .checked_mul(sqrt_price_x96)
            .map_or(U256::ZERO, |prod| prod >> 96);
        approx_token_value_e18_fast(amount1, meta1)
    } else {
        0
    };
    tvl0.saturating_add(tvl1)
}

#[inline]
fn ok_bytes_opt(results: &[MulticallResult], index: usize) -> Option<&[u8]> {
    results
        .get(index)
        .filter(|r| r.succeeded)
        .map(|r| r.return_data.as_ref())
}

#[inline]
fn read_fast<C: SolCall>(
    results: &[MulticallResult],
    index: usize,
    name: &'static str,
    decode: impl FnOnce(&[u8; 32]) -> Option<C::Return>,
) -> Result<C::Return, PassOneFailure> {
    if let Some(raw) = ok_bytes_opt(results, index)
        && let Ok(word) = <&[u8; 32]>::try_from(raw)
        && let Some(val) = decode(word)
    {
        return Ok(val);
    }
    read::<C>(results, index, name)
}

#[inline]
fn read_fast_u256<C: SolCall<Return = U256>>(
    results: &[MulticallResult],
    index: usize,
    name: &'static str,
) -> Result<U256, PassOneFailure> {
    read_fast::<C>(results, index, name, |w| Some(decode_word_u256_arr(w)))
}

/// Validates a canonical ABI-encoded `address[]` against `expected` without allocating a `Vec`.
/// Returns `Some(true)` on exact match, `Some(false)` on valid canonical mismatch, or `None` when
/// the payload is non-canonical/malformed so the caller can delegate to `abi_decode_returns_validate`
/// for an exact error diagnostic.
fn matches_abi_address_array(raw: &[u8], expected: &[Address]) -> Option<bool> {
    let (words, []) = raw.as_chunks::<32>() else {
        return None;
    };
    let [head, len_word, elems @ ..] = words else {
        return None;
    };
    if decode_word_u32_arr(head)? != 32 {
        return None;
    }
    let len = usize::try_from(decode_word_u32_arr(len_word)?).ok()?;
    if elems.len() != len {
        return None;
    }
    // Validate every element word's padding even when lengths differ so dirty addresses still
    // report an ABI decode error identically to `abi_decode_returns_validate`.
    let mut all_equal = len == expected.len();
    for (idx, word) in elems.iter().enumerate() {
        let addr = decode_word_address_arr(word)?;
        if expected.get(idx) != Some(&addr) {
            all_equal = false;
        }
    }
    Some(all_equal)
}

pub(super) fn decode_cow_bpool(
    address: Address,
    tokens: &[Address],
    results: &[MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    if !read_fast::<balancer_ext::isFinalizedCall>(
        results,
        0,
        "BPool.isFinalized",
        decode_word_bool_arr,
    )? {
        return Err(Cow::Borrowed("CoW BPool is not finalized").into());
    }
    let tokens_match = if let Some(raw) = ok_bytes_opt(results, 1)
        && let Some(matched) = matches_abi_address_array(raw, tokens)
    {
        matched
    } else {
        read::<balancer_ext::getFinalTokensCall>(results, 1, "BPool.getFinalTokens")? == tokens
    };
    if !tokens_match || tokens.len() < 2 {
        return Err(Cow::Borrowed("CoW BPool final token order mismatch").into());
    }
    let swap_fee_wad = u64::try_from(read_fast_u256::<balancer_ext::getSwapFeeCall>(
        results,
        2,
        "BPool.getSwapFee",
    )?)
    .map_err(|_| Cow::Borrowed("CoW BPool fee exceeds u64"))?;
    let fee = wad_fee_to_ppm_ceil(swap_fee_wad).ok_or(Cow::Borrowed("invalid BPool fee"))?;
    let _ = admission.checked_fee_cap_ppm(fee)?;
    let mut token_ids = Vec::with_capacity(tokens.len());
    let mut balances = Vec::with_capacity(tokens.len());
    let mut weights_wad = Vec::with_capacity(tokens.len());
    let mut tvl_e18 = 0u128;
    let mut sum_ok = true;
    let mut sum_wad = U256::ZERO;
    let mut any_zero_weight = false;
    for (index, token) in tokens.iter().enumerate() {
        let id = *tables
            .map
            .get(token)
            .ok_or(Cow::Borrowed("missing CoW BPool token"))?;
        let balance = read_fast_u256::<balancer_ext::getBalanceCall>(
            results,
            3 + index * 2,
            "BPool.getBalance",
        )?;
        let weight = read_fast_u256::<balancer_ext::getNormalizedWeightCall>(
            results,
            4 + index * 2,
            "BPool.getNormalizedWeight",
        )?;
        if weight.is_zero() {
            any_zero_weight = true;
        }
        if sum_ok {
            if let Some(next_sum) = sum_wad.checked_add(weight) {
                sum_wad = next_sum;
            } else {
                sum_ok = false;
            }
        }
        token_ids.push(id);
        balances.push(balance);
        weights_wad.push(weight);
        tvl_e18 = tvl_e18.saturating_add(approx_token_value_e18_fast(
            balance,
            token_meta_for(tables.metas, id),
        ));
    }
    let wad = U256::from(WAD_FEE_DENOMINATOR);
    // Each normalized weight can lose a unit of WAD precision in the on-chain division.
    if any_zero_weight || !sum_ok || sum_wad.abs_diff(wad) >= U256::from(tokens.len()) {
        return Err(Cow::Borrowed("invalid BPool normalized weights").into());
    }
    Ok(HydratedPoolData::Balancer {
        address,
        tokens: token_ids,
        balances,
        weights_wad,
        scaling_factors: vec![wad; tokens.len()],
        swap_fee_wad,
        amplification: 0,
        amp_precision: 1,
        flavor: BalancerFlavor::CowBPool,
        // The snapshot's legacy Vault version column admits 2 and 3.
        // CowBPool flavor identifies native execution and refresh.
        vault_version: 2,
        v2_pool_id: alloy_primitives::B256::ZERO,
        virtual_balance_0: U256::ZERO,
        virtual_balance_1: U256::ZERO,
        max_surge_fee_wad: 0,
        surge_threshold_wad: 0,
        tvl_e18,
    })
}

pub(crate) fn remove_phantom_bpt(
    pool: Address,
    tokens: &mut Vec<Address>,
    balances: &mut Vec<U256>,
) -> Result<Option<usize>, Cow<'static, str>> {
    if tokens.len() != balances.len() {
        return Err(Cow::Borrowed("BalancerV2 token/balance length mismatch"));
    }
    let Some(index) = tokens.iter().position(|&token| token == pool) else {
        return Ok(None);
    };
    tokens.remove(index);
    balances.remove(index);
    Ok(Some(index))
}

pub(crate) fn remove_phantom_scale(
    scales: &mut Vec<U256>,
    phantom: Option<usize>,
    token_count: usize,
) -> Result<(), Cow<'static, str>> {
    if let Some(index) = phantom {
        if scales.len() != token_count + 1 || index >= scales.len() {
            return Err(Cow::Borrowed(
                "invalid composable BalancerV2 scaling factors",
            ));
        }
        scales.remove(index);
    }
    Ok(())
}

pub(super) fn read<C: SolCall>(
    results: &[MulticallResult],
    index: usize,
    name: &'static str,
) -> Result<C::Return, PassOneFailure> {
    C::abi_decode_returns_validate(require_ok_bytes(results, index, name)?)
        .map_err(|e| Cow::<str>::Owned(format!("{name} decode: {e}")).into())
}

pub(crate) fn append_vault_spread_calls(
    vault: Address,
    asset_decimals: u8,
    share_decimals: u8,
    requests: &mut Vec<MulticallRequest>,
) {
    if let (Some(a), Some(s)) = (
        ASSET_SPREAD_CALLS.get(usize::from(asset_decimals)),
        SHARE_SPREAD_CALLS.get(usize::from(share_decimals)),
    ) {
        requests.extend([
            MulticallRequest::allow_failure(vault, Bytes::from_static(&a[0])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&a[1])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&s[0])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&s[1])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&a[2])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&a[3])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&s[2])),
            MulticallRequest::allow_failure(vault, Bytes::from_static(&s[3])),
        ]);
        return;
    }
    let asset_unit = pow10_u256(asset_decimals);
    let share_unit = pow10_u256(share_decimals);
    let mut slab_buf = Vec::with_capacity(288);
    for scale in [100u16, 1_000] {
        let scale_u256 = U256::from(scale);
        let assets_be = (asset_unit * scale_u256).to_be_bytes::<32>();
        let shares_be = (share_unit * scale_u256).to_be_bytes::<32>();
        push_sel_u256_be(&mut slab_buf, SEL_CONVERT_TO_SHARES, &assets_be);
        push_sel_u256_be(&mut slab_buf, SEL_PREVIEW_DEPOSIT, &assets_be);
        push_sel_u256_be(&mut slab_buf, SEL_CONVERT_TO_ASSETS, &shares_be);
        push_sel_u256_be(&mut slab_buf, SEL_PREVIEW_REDEEM, &shares_be);
    }
    let slab = Bytes::from(slab_buf);
    requests.reserve(8);
    for idx in 0..8usize {
        let start = idx.saturating_mul(36);
        let end = start.saturating_add(36);
        requests.push(MulticallRequest::allow_failure(
            vault,
            slab.slice(start..end),
        ));
    }
}

#[inline]
fn decode_u256_or_preview_err(raw: &[u8], name: &'static str) -> Result<U256, Cow<'static, str>> {
    if let Ok(w) = <&[u8; 32]>::try_from(raw) {
        return Ok(decode_word_u256_arr(w));
    }
    erc4626_abi::previewDepositCall::abi_decode_returns_validate(raw)
        .map_err(|error| Cow::Owned(format!("{name} decode: {error}")))
}

pub(crate) fn decode_vault_spreads(
    results: &[MulticallResult],
) -> Result<[u16; 2], Cow<'static, str>> {
    let mut bounds = [[0u16; 2]; 2];
    for (sample, offset) in [0_usize, 4].into_iter().enumerate() {
        let read_pair = |gi: usize, gn: &'static str, ni: usize, nn: &'static str| {
            let gross_raw = require_ok_bytes(results, offset + gi, gn)?;
            let net_raw = require_ok_bytes(results, offset + ni, nn)?;
            if let (Ok(gw), Ok(nw)) = (
                <&[u8; 32]>::try_from(gross_raw),
                <&[u8; 32]>::try_from(net_raw),
            ) {
                if gw == nw {
                    return if gw == &[0u8; 32] {
                        Err(Cow::Borrowed(
                            "ERC4626 conversion cannot establish a fee bound",
                        ))
                    } else {
                        Ok(0)
                    };
                }
                return spread_bps(decode_word_u256_arr(gw), decode_word_u256_arr(nw));
            }
            spread_bps(
                decode_u256_or_preview_err(gross_raw, gn)?,
                decode_u256_or_preview_err(net_raw, nn)?,
            )
        };
        let deposit_bps = read_pair(0, "ERC4626.convertToShares", 1, "ERC4626.previewDeposit")?;
        let redeem_bps = read_pair(2, "ERC4626.convertToAssets", 3, "ERC4626.previewRedeem")?;
        let bound = bounds
            .get_mut(sample)
            .ok_or(Cow::Borrowed("missing vault probe sample"))?;
        *bound = [deposit_bps, redeem_bps];
    }
    let [small, large] = bounds;
    if small.iter().zip(large).any(|(&a, b)| a.abs_diff(b) > 1) {
        return Err(Cow::Borrowed(
            "ERC4626 preview spread varied across probe sizes",
        ));
    }
    Ok([small[0].max(large[0]), small[1].max(large[1])])
}

#[inline]
fn finish_spread_bps(bps: u64) -> Result<u16, Cow<'static, str>> {
    u16::try_from(bps)
        .ok()
        .filter(|&bps| bps < 10_000)
        .ok_or(Cow::Borrowed(
            "ERC4626 preview fee consumes the conversion output",
        ))
}

fn spread_bps(gross: U256, net: U256) -> Result<u16, Cow<'static, str>> {
    if gross.is_zero() || net.is_zero() || net > gross {
        return Err(Cow::Borrowed(
            "ERC4626 conversion cannot establish a fee bound",
        ));
    }
    if gross == net {
        return Ok(0);
    }
    let [g0, g1, g2, g3] = *gross.as_limbs();
    if (g1 | g2 | g3) == 0 {
        let loss64 = g0.saturating_sub(net.as_limbs()[0]);
        if let Some(scaled) = loss64.checked_mul(10_000_u64) {
            return finish_spread_bps(scaled.div_ceil(g0));
        }
    }
    if (g2 | g3) == 0 {
        let [n0, n1, _, _] = *net.as_limbs();
        let gross128 = u128::from(g0) | (u128::from(g1) << 64);
        let net128 = u128::from(n0) | (u128::from(n1) << 64);
        if let Some(scaled) = gross128.saturating_sub(net128).checked_mul(10_000_u128) {
            let shift = 128u32
                .saturating_sub(gross128.leading_zeros())
                .saturating_sub(48);
            let (d_hi, _) = split_u128(gross128 >> shift);
            let (n_hi, _) = split_u128(scaled >> shift);
            let bps = n_hi
                .checked_div(d_hi)
                .and_then(|mut q| {
                    let mut prod = gross128.checked_mul(u128::from(q))?;
                    while prod < scaled {
                        q = q.saturating_add(1);
                        let Some(step) = prod.checked_add(gross128) else {
                            break;
                        };
                        prod = step;
                    }
                    while q > 0 && prod.saturating_sub(gross128) >= scaled {
                        q = q.saturating_sub(1);
                        prod = prod.saturating_sub(gross128);
                    }
                    Some(q)
                })
                .unwrap_or_else(|| u64::try_from(scaled.div_ceil(gross128)).unwrap_or(u64::MAX));
            return finish_spread_bps(bps);
        }
    }
    let scaled = (gross - net)
        .checked_mul(U256::from(10_000u16))
        .ok_or(Cow::Borrowed("ERC4626 fee ratio overflow"))?;
    let shift = gross.bit_len().saturating_sub(48);
    let d_hi = (gross >> shift).as_limbs()[0];
    let n_hi = (scaled >> shift).as_limbs()[0];
    let bps = n_hi
        .checked_div(d_hi)
        .and_then(|mut q| {
            let mut prod = gross.checked_mul(U256::from(q))?;
            while prod < scaled {
                q = q.saturating_add(1);
                let Some(step) = prod.checked_add(gross) else {
                    break;
                };
                prod = step;
            }
            while q > 0 && prod.checked_sub(gross).is_some_and(|p| p >= scaled) {
                q = q.saturating_sub(1);
                prod -= gross;
            }
            Some(q)
        })
        .unwrap_or_else(|| u64::try_from(scaled.div_ceil(gross)).unwrap_or(u64::MAX));
    finish_spread_bps(bps)
}

pub(super) fn append_pool_calls(
    seed: &PoolSeed,
    protocol: Option<ProtocolId>,
    timestamp: u64,
    requests: &mut Vec<MulticallRequest>,
) -> bool {
    let address = seed.verification_address();
    match (seed, protocol) {
        (PoolSeed::Erc4626 { share, .. }, Some(ProtocolId::Convex)) => {
            requests.extend([
                mc_allow_static(address, &SEL_CRV),
                mc_allow_static(address, &SEL_MINTER),
                mc_allow_static(address, &SEL_LOCK_INCENTIVE),
                mc_allow_static(*share, &SEL_TOTAL_SUPPLY),
            ]);
        }
        (PoolSeed::UniV2 { .. }, Some(ProtocolId::CamelotV2)) => {
            requests.extend([
                mc_allow_static(address, &SEL_TOKEN0),
                mc_allow_static(address, &SEL_TOKEN1),
                mc_allow_static(address, &SEL_GET_RESERVES),
                mc_allow_static(address, &SEL_STABLE_SWAP),
                mc_allow_static(address, &SEL_TOKEN0_FEE_PCT),
                mc_allow_static(address, &SEL_TOKEN1_FEE_PCT),
            ]);
        }
        (PoolSeed::UniV2 { .. }, Some(ProtocolId::Fraxswap)) => {
            requests.extend([
                mc_allow_static(address, &SEL_TOKEN0),
                mc_allow_static(address, &SEL_TOKEN1),
                MulticallRequest::allow_failure(address, encode_fraxswap_twamm_calldata(timestamp)),
                mc_allow_static(address, &SEL_FRAXSWAP_FEE),
            ]);
        }
        (PoolSeed::UniV3 { .. }, Some(ProtocolId::CamelotV3 | ProtocolId::SwapBasedV3)) => {
            requests.extend([
                mc_allow_static(address, &SEL_ALGEBRA_GLOBAL_STATE),
                mc_allow_static(address, &SEL_LIQUIDITY),
                mc_allow_static(address, &SEL_TICK_SPACING),
            ]);
        }
        (PoolSeed::UniV3 { .. }, Some(ProtocolId::KyberSwapElastic)) => {
            requests.extend([
                mc_allow_static(address, &SEL_KYBER_POOL_STATE),
                mc_allow_static(address, &SEL_KYBER_LIQUIDITY_STATE),
                mc_allow_static(address, &SEL_KYBER_SWAP_FEE_UNITS),
                mc_allow_static(address, &SEL_KYBER_TICK_DISTANCE),
            ]);
        }
        _ => return false,
    }
    true
}

#[expect(
    clippy::too_many_lines,
    reason = "keeps native V2 and CLMM ABI dispatch with its common token and fee checks"
)]
pub(super) fn decode_pool(
    seed: &PoolSeed,
    protocol: Option<ProtocolId>,
    results: &[MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    if let PoolSeed::Erc4626 {
        vault,
        asset,
        share,
        ..
    } = seed
    {
        return decode_crv_depositor(*vault, *asset, *share, results, tables, admission);
    }
    let (address, [token0, token1]) = match seed {
        PoolSeed::UniV2 {
            address,
            token0,
            token1,
            ..
        }
        | PoolSeed::UniV3 {
            address,
            token0,
            token1,
            ..
        } => (*address, [*token0, *token1]),
        _ => return Err(Cow::Borrowed("invalid native pool seed").into()),
    };
    let t0 = *tables
        .map
        .get(&token0)
        .ok_or(Cow::Borrowed("missing native token0"))?;
    let t1 = *tables
        .map
        .get(&token1)
        .ok_or(Cow::Borrowed("missing native token1"))?;
    if let PoolSeed::UniV2 { gas_overhead, .. } = seed {
        if read_fast::<univ2_ext::token0Call>(results, 0, "pair.token0", decode_word_address_arr)?
            != token0
            || read_fast::<univ2_ext::token1Call>(
                results,
                1,
                "pair.token1",
                decode_word_address_arr,
            )? != token1
        {
            return Err(Cow::Borrowed("native V2 pool token order mismatch").into());
        }
        let (reserve0, reserve1, fees, flavor, curve_supported) = if protocol
            == Some(ProtocolId::CamelotV2)
        {
            let (r0, r1) = if let Some(raw) = ok_bytes_opt(results, 2)
                && let ([w0, w1, w2], []) = raw.as_chunks::<32>()
                && (pad_lo_mask(w0, MASK_LO_U112)
                    | pad_lo_mask(w1, MASK_LO_U112)
                    | pad_lo_mask(w2, MASK_LO_U32))
                    == 0
            {
                (u128_be_lo(w0), u128_be_lo(w1))
            } else {
                let reserves =
                    read::<uni_v2_abi::getReservesCall>(results, 2, "Camelot.getReserves")?;
                (
                    reserves.reserve0.to::<u128>(),
                    reserves.reserve1.to::<u128>(),
                )
            };
            let stable = read_fast::<specialized_v2::stableSwapCall>(
                results,
                3,
                "Camelot.stableSwap",
                decode_word_bool_arr,
            )?;
            let first = read_fast::<specialized_v2::token0FeePercentCall>(
                results,
                4,
                "Camelot.token0FeePercent",
                decode_word_u16_arr,
            )?;
            let second = read_fast::<specialized_v2::token1FeePercentCall>(
                results,
                5,
                "Camelot.token1FeePercent",
                decode_word_u16_arr,
            )?;
            (
                r0,
                r1,
                [u32::from(first) * 10, u32::from(second) * 10],
                UniV2Flavor::AsymmetricFee,
                !stable,
            )
        } else {
            let (r0, r1) = if let Some(raw) = ok_bytes_opt(results, 2)
                && let ([w0, w1, _, w3, w4], []) = raw.as_chunks::<32>()
                && (pad_lo_mask(w0, MASK_LO_U112)
                    | pad_lo_mask(w1, MASK_LO_U112)
                    | pad_lo_mask(w3, MASK_LO_U112)
                    | pad_lo_mask(w4, MASK_LO_U112))
                    == 0
            {
                (u128_be_lo(w0), u128_be_lo(w1))
            } else {
                let reserves = read::<shifted_cp_ext::getReserveAfterTwammCall>(
                    results,
                    2,
                    "Fraxswap.getReserveAfterTwamm",
                )?;
                (
                    reserves._reserve0.to::<u128>(),
                    reserves._reserve1.to::<u128>(),
                )
            };
            let multiplier = read_fast_u256::<specialized_v2::feeCall>(results, 3, "Fraxswap.fee")?;
            let multiplier = u32::try_from(multiplier)
                .ok()
                .filter(|m| (9_900..10_000).contains(m))
                .ok_or(Cow::Borrowed("invalid Fraxswap fee multiplier"))?;
            let fee = (10_000 - multiplier) * 100;
            (r0, r1, [fee; 2], UniV2Flavor::FraxswapTwamm, true)
        };
        let fee = fees[0].max(fees[1]);
        if flavor == UniV2Flavor::AsymmetricFee && fee > 20_000 {
            return Err(Cow::Borrowed("Camelot directional fee exceeds the protocol limit").into());
        }
        let _ = admission.checked_fee_cap_ppm(fee)?;
        let fee_bps = u16::try_from(fee.div_ceil(100))
            .map_err(|_| Cow::Borrowed("native V2 fee exceeds u16"))?;
        let tvl_e18 =
            approx_token_value_e18_fast(U256::from(reserve0), token_meta_for(tables.metas, t0))
                .saturating_add(approx_token_value_e18_fast(
                    U256::from(reserve1),
                    token_meta_for(tables.metas, t1),
                ));
        return Ok(HydratedPoolData::UniV2 {
            address,
            tokens: [t0, t1],
            reserve0,
            reserve1,
            fee_bps,
            fees,
            flavor,
            curve_supported,
            gas_overhead: *gas_overhead,
            tvl_e18,
        });
    }
    let (sqrt_price_x96, tick, liquidity, tick_spacing, fees, flavor) = if protocol
        == Some(ProtocolId::KyberSwapElastic)
    {
        let (sqrt_p, current_tick, locked) = if let Some(raw) = ok_bytes_opt(results, 0)
            && let ([w0, w1, w2, w3], []) = raw.as_chunks::<32>()
            && (pad_12(w0) | pad_i24(w1) | pad_i24(w2) | pad_lo_mask(w3, MASK_LO_BOOL)) == 0
        {
            (
                decode_word_u256_arr(w0),
                decode_i24_unchecked(w1),
                w3[31] == 1,
            )
        } else {
            let state = read::<kyber_elastic::getPoolStateCall>(results, 0, "Kyber.getPoolState")?;
            (
                U256::from(state.sqrtP),
                state.currentTick.as_i32(),
                state.locked,
            )
        };
        let (base_l, reinvest_l) = if let Some(raw) = ok_bytes_opt(results, 1)
            && let ([w0, w1, w2], []) = raw.as_chunks::<32>()
            && (u128_ne_hi(w0) | u128_ne_hi(w1) | u128_ne_hi(w2)) == 0
        {
            (u128_be_lo(w0), u128_be_lo(w1))
        } else {
            let liq = read::<kyber_elastic::getLiquidityStateCall>(
                results,
                1,
                "Kyber.getLiquidityState",
            )?;
            (liq.baseL, liq.reinvestL)
        };
        let fee_units = if let Some(raw) = ok_bytes_opt(results, 2)
            && let Ok(w) = <&[u8; 32]>::try_from(raw)
            && let Some(val) = decode_word_u24_arr(w)
        {
            val
        } else {
            read::<kyber_elastic::swapFeeUnitsCall>(results, 2, "Kyber.swapFeeUnits")?.to::<u32>()
        };
        let fee = fee_units
            .checked_mul(10)
            .ok_or(Cow::Borrowed("Kyber fee overflow"))?;
        let spacing = if let Some(raw) = ok_bytes_opt(results, 3)
            && let Ok(w) = <&[u8; 32]>::try_from(raw)
            && let Some(val) = decode_word_i24_arr(w)
        {
            val
        } else {
            read::<kyber_elastic::tickDistanceCall>(results, 3, "Kyber.tickDistance")?.as_i32()
        };
        if locked {
            return Err(Cow::Borrowed("Kyber Elastic pool is locked").into());
        }
        let liquidity = base_l
            .checked_add(reinvest_l)
            .ok_or(Cow::Borrowed("Kyber liquidity overflow"))?;
        (
            sqrt_p,
            current_tick,
            liquidity,
            spacing,
            [fee; 2],
            ClmmFlavor::UniV3Q96,
        )
    } else {
        let (price, tick, fees) =
            algebra_state(require_ok_bytes(results, 0, "Algebra.globalState")?)?;
        let liquidity = read_fast::<univ3_ext::liquidityCall>(
            results,
            1,
            "Algebra.liquidity",
            decode_word_u128_arr,
        )?;
        let spacing = if let Some(raw) = ok_bytes_opt(results, 2)
            && let Ok(w) = <&[u8; 32]>::try_from(raw)
            && let Some(val) = decode_word_i24_arr(w)
        {
            val
        } else {
            read::<univ3_ext::tickSpacingCall>(results, 2, "Algebra.tickSpacing")?.as_i32()
        };
        (
            price,
            tick,
            liquidity,
            spacing,
            fees,
            ClmmFlavor::AlgebraDynFee,
        )
    };
    let fee_cap_ppm = admission.checked_fee_cap_ppm(fees[0].max(fees[1]))?;
    let tick_spacing = admission
        .positive_tick_spacing(tick_spacing, "native CLMM tick spacing must be positive")?;
    let tvl_e18 = approx_clmm_in_range_tvl_e18_fast(
        liquidity,
        sqrt_price_x96,
        token_meta_for(tables.metas, t0),
        token_meta_for(tables.metas, t1),
    );
    Ok(HydratedPoolData::Clmm {
        tag: PoolKindTag::UniV3,
        identity: ClmmIdentity {
            flavor,
            fee_otz_ppm: Some(fees[1]),
            ..ClmmIdentity::default()
        },
        address,
        tokens: [t0, t1],
        sqrt_price_x96,
        tick,
        liquidity,
        fee_ppm: fees[0],
        fee_cap_ppm,
        tick_spacing,
        // These protocols use native tick indexes rather than the Uniswap bitmap ABI.
        tick_window_words: 0,
        hydrated_word_bounds: TickWordCoverage::None,
        ticks: Vec::new(),
        tvl_e18,
    })
}

pub(crate) fn algebra_state(raw: &[u8]) -> Result<(U256, i32, [u32; 2]), Cow<'static, str>> {
    match raw.as_chunks::<32>() {
        ([w0, w1, w2, w3, w4, w5, w6, w7], []) => {
            let invalid = pad_12(w0)
                | pad_i24(w1)
                | pad_lo_mask(w2, MASK_LO_U16)
                | pad_lo_mask(w3, MASK_LO_U16)
                | pad_lo_mask(w4, MASK_LO_U16)
                | pad_lo_mask(w5, MASK_LO_U8)
                | pad_lo_mask(w6, MASK_LO_U8)
                | pad_lo_mask(w7, MASK_LO_BOOL);
            if invalid == 0 {
                if w7[31] == 0 {
                    return Err(Cow::Borrowed("Algebra pool is locked"));
                }
                let fee_zto = u16::from_be_bytes([w2[30], w2[31]]);
                let fee_otz = u16::from_be_bytes([w3[30], w3[31]]);
                return Ok((
                    decode_word_u256_arr(w0),
                    decode_i24_unchecked(w1),
                    [u32::from(fee_zto), u32::from(fee_otz)],
                ));
            }
            let state = algebra_ext::globalStateCall::abi_decode_returns_validate(raw)
                .map_err(|error| Cow::Owned(format!("Algebra directional globalState: {error}")))?;
            if !state.unlocked {
                return Err(Cow::Borrowed("Algebra pool is locked"));
            }
            Ok((
                U256::from(state.price),
                state.tick.as_i32(),
                [state.feeZto.into(), state.feeOtz.into()],
            ))
        }
        ([w0, w1, w2, w3, w4, w5], []) => {
            let invalid = pad_12(w0)
                | pad_i24(w1)
                | pad_lo_mask(w2, MASK_LO_U16)
                | pad_lo_mask(w3, MASK_LO_U8)
                | pad_lo_mask(w4, MASK_LO_U16)
                | pad_lo_mask(w5, MASK_LO_BOOL);
            if invalid == 0 {
                if w5[31] == 0 {
                    return Err(Cow::Borrowed("Algebra Integral pool is locked"));
                }
                let last_fee = u16::from_be_bytes([w2[30], w2[31]]);
                return Ok((
                    decode_word_u256_arr(w0),
                    decode_i24_unchecked(w1),
                    [u32::from(last_fee); 2],
                ));
            }
            let state = algebra_ext::integral::globalStateCall::abi_decode_returns_validate(raw)
                .map_err(|error| Cow::Owned(format!("Algebra Integral globalState: {error}")))?;
            if !state.unlocked {
                return Err(Cow::Borrowed("Algebra Integral pool is locked"));
            }
            Ok((
                U256::from(state.price),
                state.tick.as_i32(),
                [state.lastFee.into(); 2],
            ))
        }
        _ => Err(Cow::Borrowed("unknown Algebra globalState layout")),
    }
}

pub(super) type BancorKey = (Address, Address, Address);
pub(super) type BancorState = ([U256; 2], u32);

pub(super) const fn bancor_key(seed: &PoolSeed) -> Option<BancorKey> {
    if let PoolSeed::ShiftedCp {
        flavor: super::ShiftedFlavor::BancorV3,
        address,
        token0,
        token1,
        ..
    } = seed
    {
        Some((*address, *token0, *token1))
    } else {
        None
    }
}

const MAX_BANCOR_COLLECTION_HINTS: usize = 4_096;

/// Bounded `O(1)` Bancor `PoolCollection` hint cache tracking entry count atomically to avoid
/// `scc::HashMap::len()`'s `O(capacity)` full-bucket scan on every cold or migrated pool.
struct BancorHintCache {
    map: scc::HashMap<(hpm_domain::Chain, Address, Address), Address>,
    len: AtomicUsize,
}

impl BancorHintCache {
    fn new() -> Self {
        Self {
            map: scc::HashMap::new(),
            len: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn get(&self, key: &(hpm_domain::Chain, Address, Address)) -> Option<Address> {
        self.map.read_sync(key, |_, &col| col)
    }

    #[inline]
    fn remove(&self, key: &(hpm_domain::Chain, Address, Address)) {
        if self.map.remove_sync(key).is_some() {
            self.len.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn upsert_bounded(&self, key: (hpm_domain::Chain, Address, Address), collection: Address) {
        match self.map.entry_sync(key) {
            scc::hash_map::Entry::Occupied(mut slot) => {
                *slot.get_mut() = collection;
            }
            scc::hash_map::Entry::Vacant(slot) => {
                let reserved = self
                    .len
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        (cur < MAX_BANCOR_COLLECTION_HINTS).then_some(cur.saturating_add(1))
                    })
                    .is_ok();
                if reserved {
                    slot.insert_entry(collection);
                }
            }
        }
    }
}

fn bancor_collection_hints() -> &'static BancorHintCache {
    static HINTS: std::sync::OnceLock<BancorHintCache> = std::sync::OnceLock::new();
    HINTS.get_or_init(BancorHintCache::new)
}

#[inline]
fn decode_word_opt_or_trailing<T, F, C>(raw: &[u8], exact: F) -> Option<T>
where
    F: FnOnce(&[u8; 32]) -> Option<T>,
    C: SolCall<Return = T>,
{
    if let Ok(arr) = <&[u8; 32]>::try_from(raw) {
        return exact(arr);
    }
    if raw.len() > 32 {
        return C::abi_decode_returns_validate(raw).ok();
    }
    None
}

fn decode_bancor_state_slice(result: &[MulticallResult]) -> Option<BancorState> {
    let enabled_raw = ok_bytes_opt(result, 2)?;
    let enabled = decode_word_opt_or_trailing::<_, _, shifted_cp_ext::tradingEnabledCall>(
        enabled_raw,
        decode_word_bool_arr,
    )?;
    if !enabled {
        return None;
    }
    let liq_raw = ok_bytes_opt(result, 0)?;
    let (bnt_liq, base_liq) = if let ([w0, w1, _], []) = liq_raw.as_chunks::<32>() {
        if (u128_ne_hi(w0) | u128_ne_hi(w1)) != 0 {
            return None;
        }
        (u128_be_lo(w0), u128_be_lo(w1))
    } else if liq_raw.len() > 96 {
        let liq = shifted_cp_ext::poolLiquidityCall::abi_decode_returns_validate(liq_raw).ok()?;
        (liq.bntTradingLiquidity, liq.baseTokenTradingLiquidity)
    } else {
        return None;
    };
    let fee_raw = ok_bytes_opt(result, 1)?;
    let fee = decode_word_opt_or_trailing::<_, _, shifted_cp_ext::tradingFeePPMCall>(
        fee_raw,
        decode_word_u32_arr,
    )?;
    Some(([U256::from(base_liq), U256::from(bnt_liq)], fee))
}

fn finish_slab_36(targets: Vec<Address>, slab_buf: Vec<u8>) -> Vec<MulticallRequest> {
    let slab = Bytes::from(slab_buf);
    targets
        .into_iter()
        .enumerate()
        .map(|(idx, target)| {
            let start = idx.saturating_mul(36);
            MulticallRequest::allow_failure(target, slab.slice(start..start.saturating_add(36)))
        })
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies live collectionByPool while overlapping speculative hinted state reads with fail-closed Round-2 fallback"
)]
pub(super) async fn read_bancor_states(
    client: &super::ErpcClient,
    header: &super::SnapshotHeader,
    keys: impl IntoIterator<Item = BancorKey>,
) -> Result<super::BTreeMap<BancorKey, BancorState>, super::IndexerError> {
    let mut last_network: Option<(Address, Option<Address>)> = None;
    let keys: Vec<_> = keys
        .into_iter()
        .filter(|&(network, base, bnt)| {
            if base == bnt {
                return false;
            }
            let aux = if let Some((cached_net, cached_aux)) = last_network
                && cached_net == network
            {
                cached_aux
            } else {
                let resolved = super::venue_by_factory_indexed(header.chain, network)
                    .and_then(|v| v.aux_address);
                last_network = Some((network, resolved));
                resolved
            };
            aux == Some(bnt)
        })
        .collect();
    if keys.is_empty() {
        return Ok(super::BTreeMap::new());
    }
    let hints = bancor_collection_hints();
    let max_calls = keys.len().saturating_mul(4);
    let mut call_targets = Vec::with_capacity(max_calls);
    let mut slab_buf = Vec::with_capacity(max_calls.saturating_mul(36));
    let mut specs = Vec::with_capacity(keys.len());
    for key @ (network, pool, _) in keys {
        let col_idx = call_targets.len();
        call_targets.push(network);
        push_sel_address(&mut slab_buf, SEL_BANCOR_COLLECTION_BY_POOL, pool);
        let spec = hints
            .get(&(header.chain, network, pool))
            .filter(|col| !col.is_zero())
            .map(|hint_col| {
                let state_start = call_targets.len();
                call_targets.extend([hint_col, hint_col, hint_col]);
                push_sel_address(&mut slab_buf, SEL_BANCOR_POOL_LIQUIDITY, pool);
                push_sel_address(&mut slab_buf, SEL_BANCOR_TRADING_FEE_PPM, pool);
                push_sel_address(&mut slab_buf, SEL_BANCOR_TRADING_ENABLED, pool);
                (hint_col, state_start)
            });
        specs.push((key, col_idx, spec));
    }
    let calls = finish_slab_36(call_targets, slab_buf);
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let mut out = super::BTreeMap::new();
    let mut fallback = Vec::new();
    let mut fallback_targets = Vec::new();
    let mut fallback_slab = Vec::new();
    for (key @ (network, pool, _), col_idx, spec) in specs {
        let Some(collection) = ok_bytes_opt(&results, col_idx).and_then(|raw| {
            decode_word_opt_or_trailing::<_, _, shifted_cp_ext::collectionByPoolCall>(
                raw,
                decode_word_address_arr,
            )
        }) else {
            hints.remove(&(header.chain, network, pool));
            continue;
        };
        if collection.is_zero() {
            hints.remove(&(header.chain, network, pool));
            continue;
        }
        if let Some((hint_col, state_start)) = spec
            && hint_col == collection
        {
            if let Some(slice) = results.get(state_start..state_start.saturating_add(3))
                && let Some(state) = decode_bancor_state_slice(slice)
            {
                out.insert(key, state);
            }
            continue;
        }
        hints.upsert_bounded((header.chain, network, pool), collection);
        fallback.push(key);
        fallback_targets.extend([collection, collection, collection]);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_POOL_LIQUIDITY, pool);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_TRADING_FEE_PPM, pool);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_TRADING_ENABLED, pool);
    }
    if !fallback_targets.is_empty() {
        let state_calls = finish_slab_36(fallback_targets, fallback_slab);
        let states = client
            .multicall3_pinned_concurrent(
                header,
                &state_calls,
                super::HYDRATION_MULTICALL_CONCURRENCY,
            )
            .await?;
        for (key, result) in fallback.into_iter().zip(states.as_chunks::<3>().0.iter()) {
            if let Some(state) = decode_bancor_state_slice(result) {
                out.insert(key, state);
            }
        }
    }
    Ok(out)
}

pub(super) fn decode_bancor(
    (address, token0, token1): BancorKey,
    ([real_r0, real_r1], fee): BancorState,
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let _ = admission.checked_fee_cap_ppm(fee)?;
    let t0 = *tables
        .map
        .get(&token0)
        .ok_or(Cow::Borrowed("missing Bancor base token"))?;
    let t1 = *tables
        .map
        .get(&token1)
        .ok_or(Cow::Borrowed("missing Bancor BNT"))?;
    let tvl_e18 =
        approx_token_value_e18_fast(real_r0, token_meta_for(tables.metas, t0)).saturating_add(
            approx_token_value_e18_fast(real_r1, token_meta_for(tables.metas, t1)),
        );
    Ok(HydratedPoolData::ShiftedCp {
        address,
        flavor: super::ShiftedFlavor::BancorV3,
        tokens: [t0, t1],
        real_r0,
        real_r1,
        virtual_r0: U256::ZERO,
        virtual_r1: U256::ZERO,
        fee_ppm_01: fee,
        fee_ppm_10: fee,
        strategy_id: U256::ZERO,
        max_out_0: U256::ZERO,
        max_out_1: U256::ZERO,
        carbon_orders: None,
        fluid_curves: None,
        smardex_fictitious: None,
        tvl_e18,
    })
}

fn decode_crv_depositor(
    vault: Address,
    asset: Address,
    share: Address,
    results: &[MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    if read_fast::<convex_ext::crvCall>(results, 0, "CrvDepositor.crv", decode_word_address_arr)?
        != asset
        || read_fast::<convex_ext::minterCall>(
            results,
            1,
            "CrvDepositor.minter",
            decode_word_address_arr,
        )? != share
    {
        return Err(Cow::Borrowed("CrvDepositor token identity mismatch").into());
    }
    let fee =
        read_fast_u256::<convex_ext::lockIncentiveCall>(results, 2, "CrvDepositor.lockIncentive")?;
    let entry_fee_bps = u16::try_from(fee)
        .ok()
        .filter(|&fee| fee <= 30)
        .ok_or(Cow::Borrowed("invalid CrvDepositor lock incentive"))?;
    let _ = admission.checked_fee_cap_ppm(super::bps_to_ppm(entry_fee_bps))?;
    let supply =
        read_fast_u256::<super::erc20_abi::totalSupplyCall>(results, 3, "cvxCRV.totalSupply")?;
    let asset_token = *tables
        .map
        .get(&asset)
        .ok_or(Cow::Borrowed("missing depositor CRV"))?;
    let share_token = *tables
        .map
        .get(&share)
        .ok_or(Cow::Borrowed("missing depositor cvxCRV"))?;
    Ok(HydratedPoolData::Erc4626 {
        vault,
        asset_token,
        share_token,
        total_assets: supply,
        total_supply: supply,
        max_deposit: U256::MAX,
        max_redeem: U256::ZERO,
        entry_fee_bps,
        exit_fee_bps: 0,
        pause_state: super::VaultPauseState::RedemptionsPaused,
        mode: super::WrapperMode::OneWayMintOnly,
        booster_pid: u32::MAX,
        underlying_curve_pool: Address::ZERO,
        tvl_e18: approx_token_value_e18_fast(supply, token_meta_for(tables.metas, asset_token)),
    })
}

pub(super) async fn read_solidly_fees<K: Ord>(
    client: &super::ErpcClient,
    header: &super::SnapshotHeader,
    pools: impl IntoIterator<Item = (K, Address, Address, bool)>,
) -> Result<super::BTreeMap<K, u32>, super::IndexerError> {
    let iter = pools.into_iter();
    let lower = iter.size_hint().0;
    let mut keys = Vec::with_capacity(lower);
    let mut factories = Vec::with_capacity(lower);
    let mut slab_buf = Vec::with_capacity(lower.saturating_mul(104));
    for (key, factory, pool, stable) in iter {
        keys.push(key);
        factories.push(factory);
        push_sel_address_flag(
            &mut slab_buf,
            SEL_SOLIDLY_GET_FEE_PAIR,
            pool,
            u8::from(stable),
        );
        push_sel_address(&mut slab_buf, SEL_SOLIDLY_GET_FEE_SINGLE, pool);
    }
    if keys.is_empty() {
        return Ok(super::BTreeMap::new());
    }
    let slab = Bytes::from(slab_buf);
    let mut calls = Vec::with_capacity(factories.len().saturating_mul(2));
    for (idx, factory) in factories.into_iter().enumerate() {
        let base = idx.saturating_mul(104);
        let mid = base.saturating_add(68);
        let end = mid.saturating_add(36);
        calls.push(MulticallRequest::allow_failure(
            factory,
            slab.slice(base..mid),
        ));
        calls.push(MulticallRequest::allow_failure(
            factory,
            slab.slice(mid..end),
        ));
    }
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    Ok(keys
        .into_iter()
        .zip(results.as_chunks::<2>().0.iter())
        .filter_map(|(key, pair)| {
            let bps = ok_bytes_opt(pair, 0)
                .and_then(|raw| {
                    decode_word_opt_or_trailing::<_, _, solidly_v2_ext::getFeeCall>(raw, |w| {
                        Some(decode_word_u256_arr(w))
                    })
                })
                .or_else(|| {
                    ok_bytes_opt(pair, 1).and_then(|raw| {
                        decode_word_opt_or_trailing::<_, _, solidly_single_fee::getFeeCall>(
                            raw,
                            |w| Some(decode_word_u256_arr(w)),
                        )
                    })
                })?;
            let ppm = u32::try_from(bps).ok()?.checked_mul(100)?;
            (ppm < super::PPM_DENOMINATOR).then_some((key, ppm))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    #[test]
    fn static_vault_spread_table_and_fallback_match_abi_encode_bit_for_bit() {
        let vault = address!("abcdef0123456789abcdef0123456789abcdef01");
        let check_pair = |asset_dec: u8, share_dec: u8| {
            let mut actual = Vec::new();
            append_vault_spread_calls(vault, asset_dec, share_dec, &mut actual);

            let asset_unit = pow10_u256(asset_dec);
            let share_unit = pow10_u256(share_dec);
            let mut expected = Vec::with_capacity(8);
            for scale in [100u16, 1_000] {
                let assets = asset_unit * U256::from(scale);
                let shares = share_unit * U256::from(scale);
                expected.extend([
                    MulticallRequest::allow_failure(
                        vault,
                        erc4626_abi::convertToSharesCall { assets }
                            .abi_encode()
                            .into(),
                    ),
                    MulticallRequest::allow_failure(
                        vault,
                        erc4626_abi::previewDepositCall { assets }
                            .abi_encode()
                            .into(),
                    ),
                    MulticallRequest::allow_failure(
                        vault,
                        erc4626_abi::convertToAssetsCall { shares }
                            .abi_encode()
                            .into(),
                    ),
                    MulticallRequest::allow_failure(
                        vault,
                        erc4626_abi::previewRedeemCall { shares }
                            .abi_encode()
                            .into(),
                    ),
                ]);
            }
            assert_eq!(
                actual, expected,
                "vault spread calldata mismatch for asset_dec={asset_dec} share_dec={share_dec}"
            );
        };

        // Exhaustively verify every static table slot (0..=24) plus asymmetric pairs.
        for dec in 0u8..=24 {
            check_pair(dec, dec);
            check_pair(dec, 24u8.saturating_sub(dec));
        }
        // Verify > 24 decimals slab fallback path (including mixed static/fallback boundaries).
        for &(da, ds) in &[(25u8, 18), (18, 25), (25, 25), (30, 36), (38, 74)] {
            check_pair(da, ds);
        }
    }

    #[test]
    fn append_pool_calls_matches_sol_abi_encode_for_convex_and_camelot() {
        let addr = address!("3333333333333333333333333333333333333333");
        let a0 = address!("1111111111111111111111111111111111111111");
        let a1 = address!("2222222222222222222222222222222222222222");

        let seed_convex = PoolSeed::Erc4626 {
            vault: addr,
            asset: a0,
            share: a1,
            entry_fee_bps: 0,
            exit_fee_bps: 0,
            pause_state: super::super::VaultPauseState::Active,
            expected_codehash: None,
        };
        let seed_v2 = PoolSeed::UniV2 {
            address: addr,
            token0: a0,
            token1: a1,
            fee_bps: 30,
            gas_overhead: 110_000,
            expected_codehash: None,
        };

        let mut got = Vec::new();
        assert!(append_pool_calls(
            &seed_convex,
            Some(ProtocolId::Convex),
            0,
            &mut got
        ));
        assert_eq!(
            got,
            vec![
                MulticallRequest::allow_failure(addr, convex_ext::crvCall {}.abi_encode().into()),
                MulticallRequest::allow_failure(
                    addr,
                    convex_ext::minterCall {}.abi_encode().into()
                ),
                MulticallRequest::allow_failure(
                    addr,
                    convex_ext::lockIncentiveCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    a1,
                    super::super::erc20_abi::totalSupplyCall {}
                        .abi_encode()
                        .into(),
                ),
            ]
        );

        got.clear();
        assert!(append_pool_calls(
            &seed_v2,
            Some(ProtocolId::CamelotV2),
            0,
            &mut got
        ));
        assert_eq!(
            got,
            vec![
                MulticallRequest::allow_failure(addr, univ2_ext::token0Call {}.abi_encode().into()),
                MulticallRequest::allow_failure(addr, univ2_ext::token1Call {}.abi_encode().into()),
                MulticallRequest::allow_failure(
                    addr,
                    uni_v2_abi::getReservesCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    specialized_v2::stableSwapCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    specialized_v2::token0FeePercentCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    specialized_v2::token1FeePercentCall {}.abi_encode().into(),
                ),
            ]
        );
    }

    #[test]
    fn append_pool_calls_matches_sol_abi_encode_for_fraxswap_timestamps() {
        let addr = address!("3333333333333333333333333333333333333333");
        let a0 = address!("1111111111111111111111111111111111111111");
        let a1 = address!("2222222222222222222222222222222222222222");
        let seed_v2 = PoolSeed::UniV2 {
            address: addr,
            token0: a0,
            token1: a1,
            fee_bps: 30,
            gas_overhead: 110_000,
            expected_codehash: None,
        };

        let mut got = Vec::new();
        for ts in [
            0u64,
            1_750_000_000,
            1_750_000_000,
            1_750_000_012,
            0,
            u64::MAX,
            u64::MAX,
        ] {
            got.clear();
            assert!(append_pool_calls(
                &seed_v2,
                Some(ProtocolId::Fraxswap),
                ts,
                &mut got
            ));
            assert_eq!(
                got,
                vec![
                    MulticallRequest::allow_failure(
                        addr,
                        univ2_ext::token0Call {}.abi_encode().into(),
                    ),
                    MulticallRequest::allow_failure(
                        addr,
                        univ2_ext::token1Call {}.abi_encode().into(),
                    ),
                    MulticallRequest::allow_failure(
                        addr,
                        shifted_cp_ext::getReserveAfterTwammCall {
                            blockTimestamp: U256::from(ts),
                        }
                        .abi_encode()
                        .into(),
                    ),
                    MulticallRequest::allow_failure(
                        addr,
                        specialized_v2::feeCall {}.abi_encode().into(),
                    ),
                ]
            );
        }
    }

    #[test]
    fn append_pool_calls_matches_sol_abi_encode_for_clmm_and_unmatched() {
        let addr = address!("3333333333333333333333333333333333333333");
        let a0 = address!("1111111111111111111111111111111111111111");
        let a1 = address!("2222222222222222222222222222222222222222");
        let seed_v2 = PoolSeed::UniV2 {
            address: addr,
            token0: a0,
            token1: a1,
            fee_bps: 30,
            gas_overhead: 110_000,
            expected_codehash: None,
        };
        let seed_v3 = PoolSeed::UniV3 {
            address: addr,
            token0: a0,
            token1: a1,
            fee_ppm: 3_000,
            tick_spacing: 60,
            tick_window_words: 0,
            expected_codehash: None,
        };

        let mut got = Vec::new();
        for proto in [ProtocolId::CamelotV3, ProtocolId::SwapBasedV3] {
            got.clear();
            assert!(append_pool_calls(&seed_v3, Some(proto), 0, &mut got));
            assert_eq!(
                got,
                vec![
                    MulticallRequest::allow_failure(
                        addr,
                        algebra_ext::globalStateCall {}.abi_encode().into(),
                    ),
                    MulticallRequest::allow_failure(
                        addr,
                        univ3_ext::liquidityCall {}.abi_encode().into(),
                    ),
                    MulticallRequest::allow_failure(
                        addr,
                        univ3_ext::tickSpacingCall {}.abi_encode().into(),
                    ),
                ]
            );
        }

        got.clear();
        assert!(append_pool_calls(
            &seed_v3,
            Some(ProtocolId::KyberSwapElastic),
            0,
            &mut got
        ));
        assert_eq!(
            got,
            vec![
                MulticallRequest::allow_failure(
                    addr,
                    kyber_elastic::getPoolStateCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    kyber_elastic::getLiquidityStateCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    kyber_elastic::swapFeeUnitsCall {}.abi_encode().into(),
                ),
                MulticallRequest::allow_failure(
                    addr,
                    kyber_elastic::tickDistanceCall {}.abi_encode().into(),
                ),
            ]
        );

        got.clear();
        assert!(!append_pool_calls(
            &seed_v2,
            Some(ProtocolId::UniswapV2),
            0,
            &mut got
        ));
        assert_eq!(got, Vec::new());
    }

    #[test]
    fn bancor_and_solidly_slab_encoders_match_sol_abi_encode_bit_for_bit() {
        for pool in [
            Address::ZERO,
            Address::repeat_byte(0xFF),
            address!("deadbeef00112233445566778899aabbccddeeff"),
        ] {
            let mut buf = Vec::new();
            push_sel_address(&mut buf, SEL_BANCOR_COLLECTION_BY_POOL, pool);
            push_sel_address(&mut buf, SEL_BANCOR_POOL_LIQUIDITY, pool);
            push_sel_address(&mut buf, SEL_BANCOR_TRADING_FEE_PPM, pool);
            push_sel_address(&mut buf, SEL_BANCOR_TRADING_ENABLED, pool);
            assert_eq!(
                buf.get(0..36),
                Some(
                    shifted_cp_ext::collectionByPoolCall { pool }
                        .abi_encode()
                        .as_slice()
                )
            );
            assert_eq!(
                buf.get(36..72),
                Some(
                    shifted_cp_ext::poolLiquidityCall { pool }
                        .abi_encode()
                        .as_slice()
                )
            );
            assert_eq!(
                buf.get(72..108),
                Some(
                    shifted_cp_ext::tradingFeePPMCall { pool }
                        .abi_encode()
                        .as_slice()
                )
            );
            assert_eq!(
                buf.get(108..144),
                Some(
                    shifted_cp_ext::tradingEnabledCall { pool }
                        .abi_encode()
                        .as_slice()
                )
            );

            for stable in [false, true] {
                let mut sbuf = Vec::new();
                push_sel_address_flag(&mut sbuf, SEL_SOLIDLY_GET_FEE_PAIR, pool, u8::from(stable));
                push_sel_address(&mut sbuf, SEL_SOLIDLY_GET_FEE_SINGLE, pool);
                assert_eq!(
                    sbuf.get(0..68),
                    Some(
                        solidly_v2_ext::getFeeCall { pool, stable }
                            .abi_encode()
                            .as_slice()
                    )
                );
                assert_eq!(
                    sbuf.get(68..104),
                    Some(
                        solidly_single_fee::getFeeCall { pool }
                            .abi_encode()
                            .as_slice()
                    )
                );
            }
        }
    }

    #[test]
    fn fast_word_decoders_match_abi_validate_on_valid_and_dirty_padding() {
        use alloy_primitives::{Signed, Uint};

        let addr = address!("abcdef0123456789abcdef0123456789abcdef01");
        let addr_raw = univ2_ext::token0Call::abi_encode_returns(&addr);
        let addr_w = <&[u8; 32]>::try_from(addr_raw.as_slice()).expect("32B");
        assert_eq!(decode_word_address_arr(addr_w), Some(addr));
        for pos in 0..12 {
            let mut dirty = *addr_w;
            if let Some(slot) = dirty.get_mut(pos) {
                *slot = 1;
            }
            assert_eq!(decode_word_address_arr(&dirty), None);
        }

        for flag in [false, true] {
            let raw = specialized_v2::stableSwapCall::abi_encode_returns(&flag);
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_bool_arr(w), Some(flag));
            for pos in 0..31 {
                let mut dirty = *w;
                if let Some(slot) = dirty.get_mut(pos) {
                    *slot = 1;
                }
                assert_eq!(decode_word_bool_arr(&dirty), None);
            }
        }
        let mut bad_bool = [0u8; 32];
        bad_bool[31] = 2;
        assert_eq!(decode_word_bool_arr(&bad_bool), None);

        for v in [0u16, 1, 300, u16::MAX] {
            let raw = specialized_v2::token0FeePercentCall::abi_encode_returns(&v);
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_u16_arr(w), Some(v));
            let mut dirty = *w;
            dirty[29] = 1;
            assert_eq!(decode_word_u16_arr(&dirty), None);
        }

        for v in [0u32, 30, 0x00ff_ffff] {
            let raw = kyber_elastic::swapFeeUnitsCall::abi_encode_returns(&Uint::<24, 1>::from(v));
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_u24_arr(w), Some(v));
            let mut dirty = *w;
            dirty[28] = 1;
            assert_eq!(decode_word_u24_arr(&dirty), None);
        }

        for v in [0u32, 2_500, u32::MAX] {
            let raw = shifted_cp_ext::tradingFeePPMCall::abi_encode_returns(&v);
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_u32_arr(w), Some(v));
            let mut dirty = *w;
            dirty[27] = 1;
            assert_eq!(decode_word_u32_arr(&dirty), None);
        }

        for v in [0u128, 1, u128::MAX] {
            let raw = univ3_ext::liquidityCall::abi_encode_returns(&v);
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_u128_arr(w), Some(v));
            let mut dirty = *w;
            dirty[15] = 1;
            assert_eq!(decode_word_u128_arr(&dirty), None);
        }

        for tick in [-8_388_608_i32, -887_272, -1, 0, 1, 887_272, 8_388_607] {
            let raw = univ3_ext::tickSpacingCall::abi_encode_returns(
                &Signed::<24, 1>::try_from(tick).expect("i24"),
            );
            let w = <&[u8; 32]>::try_from(raw.as_slice()).expect("32B");
            assert_eq!(decode_word_i24_arr(w), Some(tick));
            for pos in [0usize, 15, 16, 28] {
                let mut dirty = *w;
                if let Some(slot) = dirty.get_mut(pos) {
                    *slot ^= 1;
                }
                assert_eq!(decode_word_i24_arr(&dirty), None);
            }
        }
    }

    #[test]
    fn matches_abi_address_array_matches_abi_decode_on_valid_mismatch_and_dirty_words() {
        let a0 = address!("1111111111111111111111111111111111111111");
        let a1 = address!("2222222222222222222222222222222222222222");
        let a2 = address!("3333333333333333333333333333333333333333");
        let expected = vec![a0, a1];
        let raw = balancer_ext::getFinalTokensCall::abi_encode_returns(&expected);
        assert_eq!(matches_abi_address_array(&raw, &expected), Some(true));
        assert_eq!(matches_abi_address_array(&raw, &[a1, a0]), Some(false));
        assert_eq!(matches_abi_address_array(&raw, &[a0, a1, a2]), Some(false));

        let mut dirty = raw.clone();
        if let Some(slot) = dirty.get_mut(64) {
            *slot = 1;
        }
        assert_eq!(matches_abi_address_array(&dirty, &expected), None);
        assert_eq!(matches_abi_address_array(&dirty, &[a0]), None);

        let mut trailing = raw;
        trailing.extend_from_slice(&[0u8; 32]);
        assert_eq!(matches_abi_address_array(&trailing, &expected), None);
    }

    #[test]
    fn spread_bps_and_decode_vault_spreads_match_u256_reference_across_scales() {
        let ref_spread = |gross: U256, net: U256| -> Result<u16, &'static str> {
            if gross.is_zero() || net.is_zero() || net > gross {
                return Err("ERC4626 conversion cannot establish a fee bound");
            }
            let scaled = (gross - net)
                .checked_mul(U256::from(10_000u16))
                .ok_or("ERC4626 fee ratio overflow")?;
            let bps = scaled.div_ceil(gross);
            u16::try_from(bps)
                .ok()
                .filter(|&b| b < 10_000)
                .ok_or("ERC4626 preview fee consumes the conversion output")
        };

        let cases = [
            (U256::ZERO, U256::from(1u64)),
            (U256::from(1u64), U256::ZERO),
            (U256::from(100u64), U256::from(101u64)),
            (U256::from(100u64), U256::from(100u64)),
            (U256::from(10_000u64), U256::from(9_999u64)),
            (U256::from(10_000u64), U256::from(1u64)),
            (U256::from(100_000u64), U256::from(1u64)),
            (U256::from(u64::MAX), U256::from(u64::MAX - 1)),
            (
                U256::from(1_000_000_000_000_000_000_000_u128),
                U256::from(997_500_000_000_000_000_000_u128),
            ),
            (
                U256::from(u128::MAX),
                U256::from(u128::MAX - (u128::MAX / 500)),
            ),
            (U256::from(u128::MAX), U256::from(u128::MAX / 20_000 + 1)),
            (
                U256::from_limbs([7, 13, 10_000, 0]),
                U256::from_limbs([3, 12, 9_975, 0]),
            ),
            (
                U256::from_limbs([0, 0, 0, 1_000_000]),
                U256::from_limbs([0, 0, 0, 999_000]),
            ),
            (U256::MAX, U256::from(1u64)),
            (U256::MAX, U256::MAX - U256::from(1u64)),
        ];
        for (gross, net) in cases {
            let got = spread_bps(gross, net);
            let want = ref_spread(gross, net);
            assert_eq!(
                got.as_ref().map_err(AsRef::as_ref),
                want.as_ref().map_err(|e| *e),
                "gross={gross} net={net}"
            );
        }

        let zero_res = MulticallResult {
            succeeded: true,
            return_data: Bytes::from(vec![0u8; 32]),
        };
        let batch_zero = vec![zero_res; 8];
        assert!(decode_vault_spreads(&batch_zero).is_err());
    }

    #[test]
    fn approx_token_value_e18_fast_matches_reference_across_all_decimals_and_extremes() {
        use hpm_pool_state::{AddressBytes, CustodyKind, TokenFlags, TokenMeta};

        let amounts = [
            U256::ZERO,
            U256::from(1u64),
            U256::from(999_999u64),
            U256::from(1_000_000_000_000_000_000_u128),
            U256::from(u64::MAX),
            U256::from(123_456_789_012_345_678_901_234_567_890_u128),
            U256::from(u128::MAX),
            U256::from_limbs([1, 2, 3, 0]),
            U256::MAX,
        ];
        let prices = [
            0u128,
            1,
            1_000_000,
            1_000_000_000_000_000_000,
            3_250_123_456_789_012_345_678,
            95_000_000_000_000_000_000_000,
            u128::MAX,
        ];
        assert_eq!(approx_token_value_e18_fast(U256::from(42u64), None), 0);
        for decimals in 0u8..=24 {
            for &price in &prices {
                let meta = TokenMeta {
                    address: AddressBytes([0u8; 20]),
                    decimals,
                    flags: TokenFlags::NONE,
                    custody_kind: CustodyKind::FungibleErc20,
                    base_price_hint_e18: price,
                };
                for &amount in &amounts {
                    assert_eq!(
                        approx_token_value_e18_fast(amount, Some(&meta)),
                        approx_token_value_e18(amount, Some(&meta)),
                        "decimals={decimals} price={price} amount={amount}"
                    );
                }
            }
        }
    }

    #[test]
    fn bancor_hint_cache_enforces_o1_cap_and_updates_and_decodes_trailing_bytes() {
        let cache = BancorHintCache::new();
        let net = address!("0xeEF417e1D5CC832e619ae18D2F140De2999dD4fB");
        let col1 = address!("1111111111111111111111111111111111111111");
        let col2 = address!("2222222222222222222222222222222222222222");
        let make_pool = |i: usize| -> Address {
            let mut b = [0u8; 20];
            b[16..20].copy_from_slice(&u32::try_from(i).expect("u32").to_be_bytes());
            Address::new(b)
        };
        for i in 0..MAX_BANCOR_COLLECTION_HINTS {
            cache.upsert_bounded(
                (hpm_domain::Chain::EthereumMainnet, net, make_pool(i)),
                col1,
            );
        }
        assert_eq!(
            cache.len.load(Ordering::Relaxed),
            MAX_BANCOR_COLLECTION_HINTS
        );
        // Existing entry updates in place at full capacity.
        let k0 = (hpm_domain::Chain::EthereumMainnet, net, make_pool(0));
        cache.upsert_bounded(k0, col2);
        assert_eq!(cache.get(&k0), Some(col2));
        assert_eq!(
            cache.len.load(Ordering::Relaxed),
            MAX_BANCOR_COLLECTION_HINTS
        );
        // New entry is rejected while at capacity.
        let extra = (
            hpm_domain::Chain::EthereumMainnet,
            net,
            make_pool(MAX_BANCOR_COLLECTION_HINTS + 1),
        );
        cache.upsert_bounded(extra, col1);
        assert_eq!(cache.get(&extra), None);
        // Removing frees one slot for a new insert.
        cache.remove(&k0);
        assert_eq!(cache.get(&k0), None);
        cache.upsert_bounded(extra, col2);
        assert_eq!(cache.get(&extra), Some(col2));

        // Verify decode_bancor_state_slice parity on trailing bytes and dirty words.
        let liq = shifted_cp_ext::poolLiquidityReturn {
            bntTradingLiquidity: 500,
            baseTokenTradingLiquidity: 250,
            stakedBalance: U256::from(750u64),
        };
        let mut liq_trailing = shifted_cp_ext::poolLiquidityCall::abi_encode_returns(&liq);
        liq_trailing.extend_from_slice(&[0u8; 32]);
        let mut fee_trailing = shifted_cp_ext::tradingFeePPMCall::abi_encode_returns(&2_000_u32);
        fee_trailing.extend_from_slice(&[0u8; 32]);
        let mut en_trailing = shifted_cp_ext::tradingEnabledCall::abi_encode_returns(&true);
        en_trailing.extend_from_slice(&[0u8; 32]);
        let slice = [
            MulticallResult {
                succeeded: true,
                return_data: Bytes::from(liq_trailing),
            },
            MulticallResult {
                succeeded: true,
                return_data: Bytes::from(fee_trailing),
            },
            MulticallResult {
                succeeded: true,
                return_data: Bytes::from(en_trailing),
            },
        ];
        assert_eq!(
            decode_bancor_state_slice(&slice),
            Some(([U256::from(250u64), U256::from(500u64)], 2_000))
        );
    }
}

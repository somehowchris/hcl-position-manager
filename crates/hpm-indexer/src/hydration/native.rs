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
use super::{ClmmFlavor, ClmmIdentity, PoolSeed, approx_clmm_in_range_tvl_e18, uni_v2_abi};
use crate::abi_ext::{
    algebra_ext, convex_ext, kyber_elastic, shifted_cp_ext, solidly_single_fee, solidly_v2_ext,
    specialized_v2, univ2_ext, univ3_ext,
};
use bytes::Bytes;
use hpm_domain::ProtocolId;
use hpm_pool_state::{PoolKindTag, TickWordCoverage, UniV2Flavor};
use hpm_rpc::MulticallResult;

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

pub(super) fn decode_cow_bpool(
    address: Address,
    tokens: &[Address],
    results: &[MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    if !read::<balancer_ext::isFinalizedCall>(results, 0, "BPool.isFinalized")? {
        return Err(Cow::Borrowed("CoW BPool is not finalized").into());
    }
    let found = read::<balancer_ext::getFinalTokensCall>(results, 1, "BPool.getFinalTokens")?;
    if found != tokens || tokens.len() < 2 {
        return Err(Cow::Borrowed("CoW BPool final token order mismatch").into());
    }
    let swap_fee_wad = u64::try_from(read::<balancer_ext::getSwapFeeCall>(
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
    for (index, token) in tokens.iter().enumerate() {
        let id = *tables
            .map
            .get(token)
            .ok_or(Cow::Borrowed("missing CoW BPool token"))?;
        let balance =
            read::<balancer_ext::getBalanceCall>(results, 3 + index * 2, "BPool.getBalance")?;
        let weight = read::<balancer_ext::getNormalizedWeightCall>(
            results,
            4 + index * 2,
            "BPool.getNormalizedWeight",
        )?;
        token_ids.push(id);
        balances.push(balance);
        weights_wad.push(weight);
        tvl_e18 = tvl_e18.saturating_add(approx_token_value_e18(
            balance,
            token_meta_for(tables.metas, id),
        ));
    }
    let wad = U256::from(WAD_FEE_DENOMINATOR);
    let sum = weights_wad
        .iter()
        .try_fold(U256::ZERO, |sum, &weight| sum.checked_add(weight));
    // Each normalized weight can lose a unit of WAD precision in the on-chain division.
    if weights_wad.iter().any(U256::is_zero)
        || sum.is_none_or(|sum| sum.abs_diff(wad) >= U256::from(tokens.len()))
    {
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

pub(crate) fn decode_vault_spreads(
    results: &[MulticallResult],
) -> Result<[u16; 2], Cow<'static, str>> {
    let mut bounds = [[0u16; 2]; 2];
    for (sample, offset) in [0, 4].into_iter().enumerate() {
        let read = |index: usize, name| {
            let raw = require_ok_bytes(results, offset + index, name)?;
            erc4626_abi::previewDepositCall::abi_decode_returns_validate(raw)
                .map_err(|error| Cow::Owned(format!("{name} decode: {error}")))
        };
        let gross_shares = read(0, "ERC4626.convertToShares")?;
        let deposit_shares = read(1, "ERC4626.previewDeposit")?;
        let gross_assets = read(2, "ERC4626.convertToAssets")?;
        let redeem_assets = read(3, "ERC4626.previewRedeem")?;
        let bound = bounds
            .get_mut(sample)
            .ok_or(Cow::Borrowed("missing vault probe sample"))?;
        *bound = [
            spread_bps(gross_shares, deposit_shares)?,
            spread_bps(gross_assets, redeem_assets)?,
        ];
    }
    let [small, large] = bounds;
    if small.iter().zip(large).any(|(&a, b)| a.abs_diff(b) > 1) {
        return Err(Cow::Borrowed(
            "ERC4626 preview spread varied across probe sizes",
        ));
    }
    Ok([small[0].max(large[0]), small[1].max(large[1])])
}

fn spread_bps(gross: U256, net: U256) -> Result<u16, Cow<'static, str>> {
    if gross.is_zero() || net.is_zero() || net > gross {
        return Err(Cow::Borrowed(
            "ERC4626 conversion cannot establish a fee bound",
        ));
    }
    let loss = gross - net;
    let scale = U256::from(10_000u16);
    let scaled = loss
        .checked_mul(scale)
        .ok_or(Cow::Borrowed("ERC4626 fee ratio overflow"))?;
    let bps = scaled.div_ceil(gross);
    u16::try_from(bps)
        .ok()
        .filter(|&bps| bps < 10_000)
        .ok_or(Cow::Borrowed(
            "ERC4626 preview fee consumes the conversion output",
        ))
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
        if read::<univ2_ext::token0Call>(results, 0, "pair.token0")? != token0
            || read::<univ2_ext::token1Call>(results, 1, "pair.token1")? != token1
        {
            return Err(Cow::Borrowed("native V2 pool token order mismatch").into());
        }
        let (reserve0, reserve1, fees, flavor, curve_supported) = if protocol
            == Some(ProtocolId::CamelotV2)
        {
            let reserves = read::<uni_v2_abi::getReservesCall>(results, 2, "Camelot.getReserves")?;
            let stable = read::<specialized_v2::stableSwapCall>(results, 3, "Camelot.stableSwap")?;
            let first = read::<specialized_v2::token0FeePercentCall>(
                results,
                4,
                "Camelot.token0FeePercent",
            )?;
            let second = read::<specialized_v2::token1FeePercentCall>(
                results,
                5,
                "Camelot.token1FeePercent",
            )?;
            (
                reserves.reserve0.to::<u128>(),
                reserves.reserve1.to::<u128>(),
                [u32::from(first) * 10, u32::from(second) * 10],
                UniV2Flavor::AsymmetricFee,
                !stable,
            )
        } else {
            let reserves = read::<shifted_cp_ext::getReserveAfterTwammCall>(
                results,
                2,
                "Fraxswap.getReserveAfterTwamm",
            )?;
            let multiplier = read::<specialized_v2::feeCall>(results, 3, "Fraxswap.fee")?;
            let multiplier = u32::try_from(multiplier)
                .ok()
                .filter(|m| (9_900..10_000).contains(m))
                .ok_or(Cow::Borrowed("invalid Fraxswap fee multiplier"))?;
            let fee = (10_000 - multiplier) * 100;
            (
                reserves._reserve0.to::<u128>(),
                reserves._reserve1.to::<u128>(),
                [fee; 2],
                UniV2Flavor::FraxswapTwamm,
                true,
            )
        };
        let fee = fees[0].max(fees[1]);
        if flavor == UniV2Flavor::AsymmetricFee && fee > 20_000 {
            return Err(Cow::Borrowed("Camelot directional fee exceeds the protocol limit").into());
        }
        let _ = admission.checked_fee_cap_ppm(fee)?;
        let fee_bps = u16::try_from(fee.div_ceil(100))
            .map_err(|_| Cow::Borrowed("native V2 fee exceeds u16"))?;
        let tvl_e18 =
            approx_token_value_e18(U256::from(reserve0), token_meta_for(tables.metas, t0))
                .saturating_add(approx_token_value_e18(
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
        let state = read::<kyber_elastic::getPoolStateCall>(results, 0, "Kyber.getPoolState")?;
        let liquidity =
            read::<kyber_elastic::getLiquidityStateCall>(results, 1, "Kyber.getLiquidityState")?;
        let fee = read::<kyber_elastic::swapFeeUnitsCall>(results, 2, "Kyber.swapFeeUnits")?
            .to::<u32>()
            .checked_mul(10)
            .ok_or(Cow::Borrowed("Kyber fee overflow"))?;
        let spacing =
            read::<kyber_elastic::tickDistanceCall>(results, 3, "Kyber.tickDistance")?.as_i32();
        if state.locked {
            return Err(Cow::Borrowed("Kyber Elastic pool is locked").into());
        }
        let liquidity = liquidity
            .baseL
            .checked_add(liquidity.reinvestL)
            .ok_or(Cow::Borrowed("Kyber liquidity overflow"))?;
        (
            U256::from(state.sqrtP),
            state.currentTick.as_i32(),
            liquidity,
            spacing,
            [fee; 2],
            ClmmFlavor::UniV3Q96,
        )
    } else {
        let (price, tick, fees) =
            algebra_state(require_ok_bytes(results, 0, "Algebra.globalState")?)?;
        let liquidity = read::<univ3_ext::liquidityCall>(results, 1, "Algebra.liquidity")?;
        let spacing =
            read::<univ3_ext::tickSpacingCall>(results, 2, "Algebra.tickSpacing")?.as_i32();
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
    let tvl_e18 = approx_clmm_in_range_tvl_e18(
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
    match raw.len() {
        256 => {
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
        192 => {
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

fn bancor_collection_hints() -> &'static scc::HashMap<(hpm_domain::Chain, Address, Address), Address>
{
    static HINTS: std::sync::OnceLock<
        scc::HashMap<(hpm_domain::Chain, Address, Address), Address>,
    > = std::sync::OnceLock::new();
    HINTS.get_or_init(scc::HashMap::new)
}

fn decode_bancor_state_slice(result: &[MulticallResult]) -> Option<BancorState> {
    let liquidity =
        read::<shifted_cp_ext::poolLiquidityCall>(result, 0, "Bancor.poolLiquidity").ok()?;
    let fee = read::<shifted_cp_ext::tradingFeePPMCall>(result, 1, "Bancor.tradingFeePPM").ok()?;
    let enabled =
        read::<shifted_cp_ext::tradingEnabledCall>(result, 2, "Bancor.tradingEnabled").ok()?;
    enabled.then_some((
        [
            U256::from(liquidity.baseTokenTradingLiquidity),
            U256::from(liquidity.bntTradingLiquidity),
        ],
        fee,
    ))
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
    let keys: Vec<_> = keys
        .into_iter()
        .filter(|&(network, base, bnt)| {
            base != bnt
                && super::venue_by_factory_indexed(header.chain, network)
                    .and_then(|v| v.aux_address)
                    == Some(bnt)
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
            .read_sync(&(header.chain, network, pool), |_, &col| col)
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
    let slab = Bytes::from(slab_buf);
    let mut calls = Vec::with_capacity(call_targets.len());
    for (idx, target) in call_targets.into_iter().enumerate() {
        let start = idx.saturating_mul(36);
        let end = start.saturating_add(36);
        calls.push(MulticallRequest::allow_failure(
            target,
            slab.slice(start..end),
        ));
    }
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let mut out = super::BTreeMap::new();
    let mut fallback = Vec::new();
    let mut fallback_targets = Vec::new();
    let mut fallback_slab = Vec::new();
    for (key @ (network, pool, _), col_idx, spec) in specs {
        let Ok(collection) = read::<shifted_cp_ext::collectionByPoolCall>(
            &results,
            col_idx,
            "Bancor.collectionByPool",
        ) else {
            let _ = hints.remove_sync(&(header.chain, network, pool));
            continue;
        };
        if collection.is_zero() {
            let _ = hints.remove_sync(&(header.chain, network, pool));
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
        if hints.len() < MAX_BANCOR_COLLECTION_HINTS
            || hints.contains_sync(&(header.chain, network, pool))
        {
            let _ = hints.upsert_sync((header.chain, network, pool), collection);
        }
        fallback.push(key);
        fallback_targets.extend([collection, collection, collection]);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_POOL_LIQUIDITY, pool);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_TRADING_FEE_PPM, pool);
        push_sel_address(&mut fallback_slab, SEL_BANCOR_TRADING_ENABLED, pool);
    }
    if !fallback_targets.is_empty() {
        let fb_slab = Bytes::from(fallback_slab);
        let mut state_calls = Vec::with_capacity(fallback_targets.len());
        for (idx, target) in fallback_targets.into_iter().enumerate() {
            let start = idx.saturating_mul(36);
            let end = start.saturating_add(36);
            state_calls.push(MulticallRequest::allow_failure(
                target,
                fb_slab.slice(start..end),
            ));
        }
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
    let tvl_e18 = approx_token_value_e18(real_r0, token_meta_for(tables.metas, t0)).saturating_add(
        approx_token_value_e18(real_r1, token_meta_for(tables.metas, t1)),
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
    if read::<convex_ext::crvCall>(results, 0, "CrvDepositor.crv")? != asset
        || read::<convex_ext::minterCall>(results, 1, "CrvDepositor.minter")? != share
    {
        return Err(Cow::Borrowed("CrvDepositor token identity mismatch").into());
    }
    let fee = read::<convex_ext::lockIncentiveCall>(results, 2, "CrvDepositor.lockIncentive")?;
    let entry_fee_bps = u16::try_from(fee)
        .ok()
        .filter(|&fee| fee <= 30)
        .ok_or(Cow::Borrowed("invalid CrvDepositor lock incentive"))?;
    let _ = admission.checked_fee_cap_ppm(super::bps_to_ppm(entry_fee_bps))?;
    let supply = read::<super::erc20_abi::totalSupplyCall>(results, 3, "cvxCRV.totalSupply")?;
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
        tvl_e18: approx_token_value_e18(supply, token_meta_for(tables.metas, asset_token)),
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
            let bps = read::<solidly_v2_ext::getFeeCall>(pair, 0, "Solidly.getFee(pool,stable)")
                .or_else(|_| {
                    read::<solidly_single_fee::getFeeCall>(pair, 1, "Solidly.getFee(pool)")
                })
                .ok()?;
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
}

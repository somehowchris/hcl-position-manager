//! Native protocol ABI decoding shared by hydration and pinned refresh.

#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-private hydration module shared with discovery and delta sync"
)]

use super::{
    Address, BalancerFlavor, Cow, HydratedPoolData, MulticallRequest, PassOneFailure,
    PoolAdmission, SolCall, TokenTables, U256, WAD_FEE_DENOMINATOR, approx_token_value_e18,
    balancer_ext, erc4626_abi, mc_allow, pow10_u256, require_ok_bytes, token_meta_for,
    wad_fee_to_ppm_ceil,
};
use super::{ClmmFlavor, ClmmIdentity, PoolSeed, approx_clmm_in_range_tvl_e18, uni_v2_abi};
use crate::abi_ext::{
    algebra_ext, convex_ext, kyber_elastic, shifted_cp_ext, specialized_v2, univ2_ext, univ3_ext,
};
use hpm_domain::ProtocolId;
use hpm_pool_state::{PoolKindTag, TickWordCoverage, UniV2Flavor};
use hpm_rpc::MulticallResult;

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
    let asset_unit = pow10_u256(asset_decimals);
    let share_unit = pow10_u256(share_decimals);
    for scale in [100u16, 1_000] {
        let assets = asset_unit * U256::from(scale);
        let shares = share_unit * U256::from(scale);
        requests.extend([
            mc_allow(
                vault,
                erc4626_abi::convertToSharesCall { assets }.abi_encode(),
            ),
            mc_allow(
                vault,
                erc4626_abi::previewDepositCall { assets }.abi_encode(),
            ),
            mc_allow(
                vault,
                erc4626_abi::convertToAssetsCall { shares }.abi_encode(),
            ),
            mc_allow(
                vault,
                erc4626_abi::previewRedeemCall { shares }.abi_encode(),
            ),
        ]);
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
    let append = |requests: &mut Vec<_>, data| requests.push(mc_allow(address, data));
    match (seed, protocol) {
        (PoolSeed::Erc4626 { share, .. }, Some(ProtocolId::Convex)) => {
            append(requests, convex_ext::crvCall {}.abi_encode());
            append(requests, convex_ext::minterCall {}.abi_encode());
            append(requests, convex_ext::lockIncentiveCall {}.abi_encode());
            requests.push(mc_allow(
                *share,
                super::erc20_abi::totalSupplyCall {}.abi_encode(),
            ));
        }
        (PoolSeed::UniV2 { .. }, Some(ProtocolId::CamelotV2 | ProtocolId::Fraxswap)) => {
            append(requests, univ2_ext::token0Call {}.abi_encode());
            append(requests, univ2_ext::token1Call {}.abi_encode());
            if protocol == Some(ProtocolId::CamelotV2) {
                append(requests, uni_v2_abi::getReservesCall {}.abi_encode());
                append(requests, specialized_v2::stableSwapCall {}.abi_encode());
                append(
                    requests,
                    specialized_v2::token0FeePercentCall {}.abi_encode(),
                );
                append(
                    requests,
                    specialized_v2::token1FeePercentCall {}.abi_encode(),
                );
            } else {
                append(
                    requests,
                    shifted_cp_ext::getReserveAfterTwammCall {
                        blockTimestamp: U256::from(timestamp),
                    }
                    .abi_encode(),
                );
                append(requests, specialized_v2::feeCall {}.abi_encode());
            }
        }
        (PoolSeed::UniV3 { .. }, Some(ProtocolId::CamelotV3 | ProtocolId::SwapBasedV3)) => {
            append(requests, algebra_ext::globalStateCall {}.abi_encode());
            append(requests, univ3_ext::liquidityCall {}.abi_encode());
            append(requests, univ3_ext::tickSpacingCall {}.abi_encode());
        }
        (PoolSeed::UniV3 { .. }, Some(ProtocolId::KyberSwapElastic)) => {
            append(requests, kyber_elastic::getPoolStateCall {}.abi_encode());
            append(
                requests,
                kyber_elastic::getLiquidityStateCall {}.abi_encode(),
            );
            append(requests, kyber_elastic::swapFeeUnitsCall {}.abi_encode());
            append(requests, kyber_elastic::tickDistanceCall {}.abi_encode());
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
    let mut calls = Vec::with_capacity(keys.len().saturating_mul(4));
    let mut specs = Vec::with_capacity(keys.len());
    for key @ (network, pool, _) in keys {
        let col_idx = calls.len();
        calls.push(mc_allow(
            network,
            shifted_cp_ext::collectionByPoolCall { pool }.abi_encode(),
        ));
        let spec = hints
            .read_sync(&(header.chain, network, pool), |_, &col| col)
            .filter(|col| !col.is_zero())
            .map(|hint_col| {
                let state_start = calls.len();
                calls.extend([
                    mc_allow(
                        hint_col,
                        shifted_cp_ext::poolLiquidityCall { pool }.abi_encode(),
                    ),
                    mc_allow(
                        hint_col,
                        shifted_cp_ext::tradingFeePPMCall { pool }.abi_encode(),
                    ),
                    mc_allow(
                        hint_col,
                        shifted_cp_ext::tradingEnabledCall { pool }.abi_encode(),
                    ),
                ]);
                (hint_col, state_start)
            });
        specs.push((key, col_idx, spec));
    }
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    let mut out = super::BTreeMap::new();
    let mut fallback = Vec::new();
    let mut state_calls = Vec::new();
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
        state_calls.extend([
            mc_allow(
                collection,
                shifted_cp_ext::poolLiquidityCall { pool }.abi_encode(),
            ),
            mc_allow(
                collection,
                shifted_cp_ext::tradingFeePPMCall { pool }.abi_encode(),
            ),
            mc_allow(
                collection,
                shifted_cp_ext::tradingEnabledCall { pool }.abi_encode(),
            ),
        ]);
    }
    if !state_calls.is_empty() {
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
    use crate::abi_ext::{solidly_single_fee, solidly_v2_ext};
    let mut keys = Vec::new();
    let mut calls = Vec::new();
    for (key, factory, pool, stable) in pools {
        keys.push(key);
        calls.extend([
            mc_allow(
                factory,
                solidly_v2_ext::getFeeCall { pool, stable }.abi_encode(),
            ),
            mc_allow(
                factory,
                solidly_single_fee::getFeeCall { pool }.abi_encode(),
            ),
        ]);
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

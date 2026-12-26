#![allow(
    clippy::redundant_pub_crate,
    reason = "crate-private hydration module shared with discovery and delta sync"
)]

use alloy_primitives::{U64, aliases::U24};
use hpm_pool_state::ClmmFlavor;
use hpm_protocols::math::clmm::{
    EKUBO_BITMAP_OFFSET, MAX_EKUBO_SQRT_RATIO, MAX_EKUBO_TICK, MAX_EKUBO_TICK_SPACING,
    MIN_EKUBO_SQRT_RATIO, MIN_EKUBO_TICK,
};

use super::{
    Address, B256, BinFlavor, Cow, HydratedPoolData, IndexerError, MulticallRequest,
    PancakeInfinityPoolKey, PassOneFailure, PoolAdmission, PoolKindTag, PoolSeed, SolCall,
    SolValue, TickWordCoverage, TokenTables, U256, approx_clmm_in_range_tvl_e18, keccak256,
    mc_allow, require_ok_bytes, token_meta_for,
};
use crate::abi_ext::singleton_ext::{self as abi, infinity_bin, infinity_cl};

#[derive(Debug, Default)]
pub(super) struct ClmmIdentity {
    pub flavor: ClmmFlavor,
    pub pool_id: B256,
    pub ambient_liq: u128,
    pub ambient_pool_idx: u128,
    pub ambient_query: Address,
    pub ekubo_fee_q64: Option<u64>,
    pub ekubo_extension: Address,
    pub protocol_fees: [u32; 2],
    pub protocol_take: u8,
    pub fee_otz_ppm: Option<u32>,
    pub infinity_key: Option<PancakeInfinityPoolKey>,
}

pub(super) fn ambient_pool_key(base: Address, quote: Address, index: u128) -> B256 {
    keccak256((base, quote, U256::from(index)).abi_encode())
}

pub(super) fn ekubo_pool_key(
    token0: Address,
    token1: Address,
    fee: u64,
    spacing: u32,
    extension: Address,
) -> B256 {
    let mut config = [0; 32];
    config[..20].copy_from_slice(extension.as_slice());
    config[20..28].copy_from_slice(&fee.to_be_bytes());
    config[28..].copy_from_slice(&spacing.to_be_bytes());
    keccak256((token0, token1, B256::from(config)).abi_encode())
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "selects the CL or Bin parameter mask"
)]
pub(crate) fn infinity_tick_spacing(parameters: B256, cl: bool) -> Option<i32> {
    let value = U256::from_be_bytes(parameters.0);
    let limit = if cl { 0x007f_ffffu32 } else { 0xffff };
    let spacing = u32::try_from(value >> 16usize).ok()?;
    (spacing > 0 && spacing <= limit && value == U256::from(spacing) << 16usize)
        .then(|| i32::try_from(spacing).ok())
        .flatten()
}

pub(crate) fn infinity_pool_key(key: &PancakeInfinityPoolKey) -> Result<B256, IndexerError> {
    let fee = U24::checked_from_limbs_slice(&[u64::from(key.fee)])
        .ok_or(IndexerError::Overflow("Infinity fee exceeds uint24"))?;
    Ok(keccak256(
        (
            key.currency0.to_address(),
            key.currency1.to_address(),
            key.hooks.to_address(),
            key.pool_manager.to_address(),
            fee,
            key.parameters.to_b256(),
        )
            .abi_encode(),
    ))
}

// V2 Core uses nested Solidity mappings with different keys for ticks and bitmaps.
fn ekubo_sload(core: Address, slot: B256) -> MulticallRequest {
    let mut calldata = Vec::with_capacity(36);
    calldata.extend([0x38, 0x0e, 0xb4, 0xe0]);
    calldata.extend(slot.as_slice());
    mc_allow(core, calldata)
}

fn ekubo_bitmap_slot(id: B256, word: i32) -> B256 {
    let root = keccak256((id, U256::from(7)).abi_encode());
    keccak256((U256::from(word.unsigned_abs()), root).abi_encode())
}

fn ekubo_tick_slot(id: B256, tick: i32) -> B256 {
    let root = keccak256((id, U256::from(5)).abi_encode());
    keccak256((alloy_primitives::I256::unchecked_from(tick), root).abi_encode())
}

#[derive(Clone, Copy)]
pub(super) struct EkuboPageRequest {
    pub core: Address,
    pub id: B256,
    pub tick: i32,
    pub spacing: i32,
    pub radius: u16,
}

pub(super) type ClmmPage = (TickWordCoverage, Vec<(i32, i128, u128)>);

pub(super) async fn hydrate_ekubo_pages(
    client: &super::ErpcClient,
    header: &super::SnapshotHeader,
    pages: &[EkuboPageRequest],
) -> Result<(Vec<Option<ClmmPage>>, usize), IndexerError> {
    let mut calls = Vec::new();
    let mut words = Vec::new();
    let mut output = Vec::with_capacity(pages.len());
    for (idx, page) in pages.iter().enumerate() {
        if !(1..=MAX_EKUBO_TICK_SPACING).contains(&page.spacing)
            || !(MIN_EKUBO_TICK - 1..=MAX_EKUBO_TICK).contains(&page.tick)
        {
            output.push(None);
            continue;
        }
        let center = super::tick_to_word_pos(page.tick, page.spacing);
        let min = (center - i32::from(page.radius))
            .max(super::tick_to_word_pos(MIN_EKUBO_TICK, page.spacing));
        let max = (center + i32::from(page.radius))
            .min(super::tick_to_word_pos(MAX_EKUBO_TICK, page.spacing));
        let first = (min * 256 + EKUBO_BITMAP_OFFSET).div_euclid(256);
        let last = (max * 256 + 255 + EKUBO_BITMAP_OFFSET).div_euclid(256);
        for word in first..=last {
            calls.push(ekubo_sload(page.core, ekubo_bitmap_slot(page.id, word)));
            words.push((idx, word, min, max));
        }
        output.push(Some((TickWordCoverage::inclusive(min, max), Vec::new())));
    }
    let mut multicalls = usize::from(!calls.is_empty());
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    calls.clear();
    let mut ticks = Vec::new();
    for ((idx, word, min, max), result) in words.into_iter().zip(results) {
        let (Some(page), Some(slot @ Some(_))) = (pages.get(idx), output.get_mut(idx)) else {
            continue;
        };
        let Some(bitmap) = storage_word(&result) else {
            *slot = None;
            continue;
        };
        for bit in 0u8..=255 {
            if !bitmap.bit(usize::from(bit)) {
                continue;
            }
            let compressed = word * 256 + i32::from(bit) - EKUBO_BITMAP_OFFSET;
            if !(min..=max).contains(&compressed.div_euclid(256)) {
                continue;
            }
            let Some(tick) = compressed.checked_mul(page.spacing) else {
                *slot = None;
                break;
            };
            if !(MIN_EKUBO_TICK..=MAX_EKUBO_TICK).contains(&tick) {
                *slot = None;
                break;
            }
            calls.push(ekubo_sload(page.core, ekubo_tick_slot(page.id, tick)));
            ticks.push((idx, tick));
        }
    }
    multicalls += usize::from(!calls.is_empty());
    let results = client
        .multicall3_pinned_concurrent(header, &calls, super::HYDRATION_MULTICALL_CONCURRENCY)
        .await?;
    for ((idx, tick), result) in ticks.into_iter().zip(results) {
        let Some(slot @ Some(_)) = output.get_mut(idx) else {
            continue;
        };
        if let Some((net, gross)) = storage_word(&result).and_then(decode_tick_liquidity) {
            if let Some((_, page)) = slot {
                page.push((tick, net, gross));
            }
        } else {
            *slot = None;
        }
    }
    Ok((output, multicalls))
}

fn storage_word(result: &hpm_rpc::MulticallResult) -> Option<U256> {
    let bytes = <[u8; 32]>::try_from(result.return_data.as_ref()).ok()?;
    result.succeeded.then(|| U256::from_be_bytes(bytes))
}

fn decode_tick_liquidity(word: U256) -> Option<(i128, u128)> {
    // V2 Core names the upper half liquidityNet, but it is the unsigned gross
    // liquidity that controls bitmap initialization. The signed delta is in the lower half.
    let bytes = word.to_be_bytes::<32>();
    let [gross, delta] = bytes.as_chunks::<16>().0 else {
        return None;
    };
    let gross = u128::from_be_bytes(*gross);
    let net = i128::from_be_bytes(*delta);
    (gross > 0 && net.unsigned_abs() <= gross).then_some((net, gross))
}

pub(super) fn append_calls(
    seed: &PoolSeed,
    out: &mut Vec<MulticallRequest>,
) -> Result<(), IndexerError> {
    match seed {
        PoolSeed::Ambient {
            query,
            base,
            quote,
            pool_idx,
            ..
        } => {
            let (base, quote, pool_idx) = (*base, *quote, U256::from(*pool_idx));
            out.extend([
                mc_allow(
                    *query,
                    abi::queryCurveCall {
                        base,
                        quote,
                        poolIdx: pool_idx,
                    }
                    .abi_encode(),
                ),
                mc_allow(
                    *query,
                    abi::queryLiquidityCall {
                        base,
                        quote,
                        poolIdx: pool_idx,
                    }
                    .abi_encode(),
                ),
                mc_allow(
                    *query,
                    abi::queryCurveTickCall {
                        base,
                        quote,
                        poolIdx: pool_idx,
                    }
                    .abi_encode(),
                ),
                mc_allow(
                    *query,
                    abi::queryPoolParamsCall {
                        base,
                        quote,
                        poolIdx: pool_idx,
                    }
                    .abi_encode(),
                ),
            ]);
        }
        PoolSeed::Ekubo {
            core,
            token0,
            token1,
            fee,
            tick_spacing,
            extension,
        } => {
            let id = ekubo_pool_key(*token0, *token1, *fee, *tick_spacing, *extension);
            let slot = keccak256((id, U256::from(2)).abi_encode());
            // Ekubo EVM V2 CoreLib.poolState uses sload() plus the storage slot argument.
            out.push(ekubo_sload(*core, slot));
        }
        PoolSeed::PancakeInfinityCl { key } => {
            let id = infinity_pool_key(key)?;
            let manager = key.pool_manager.to_address();
            out.extend([
                mc_allow(manager, infinity_cl::getSlot0Call { id }.abi_encode()),
                mc_allow(manager, abi::getLiquidityCall { id }.abi_encode()),
            ]);
        }
        PoolSeed::PancakeInfinityBin { key, .. } => {
            let id = infinity_pool_key(key)?;
            out.push(mc_allow(
                key.pool_manager.to_address(),
                infinity_bin::getSlot0Call { id }.abi_encode(),
            ));
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug)]
struct ClmmState {
    tokens: [Address; 2],
    price: U256,
    tick: i32,
    liquidity: u128,
    spacing: u32,
    fee: u32,
    identity: ClmmIdentity,
}

fn read<C: SolCall>(
    results: &[hpm_rpc::MulticallResult],
    idx: usize,
    name: &'static str,
) -> Result<C::Return, PassOneFailure> {
    C::abi_decode_returns(require_ok_bytes(results, idx, name)?)
        .map_err(|e| Cow::<str>::Owned(format!("{name} decode: {e}")).into())
}

const fn infinity_spacing(key: &PancakeInfinityPoolKey, mask: u32) -> u32 {
    let [.., high, mid, low, _, _] = key.parameters.0;
    u32::from_be_bytes([0, high, mid, low]) & mask
}

pub(super) fn unpack_protocol_fees(packed: U24) -> [u32; 2] {
    let packed = packed.to::<u32>();
    [packed & 0xfff, packed >> 12]
}

pub(super) fn max_composed_fee(
    lp_fee: u32,
    protocol_fees: [u32; 2],
) -> Result<u32, PassOneFailure> {
    let protocol = protocol_fees[0].max(protocol_fees[1]);
    hpm_protocols::math::clmm::composite_swap_fee_ppm(protocol, lp_fee)
        .map_err(|_| Cow::<str>::Borrowed("invalid singleton swap fee").into())
}

#[expect(
    clippy::too_many_lines,
    reason = "decodes native singleton headers using each protocol's own ABI"
)]
pub(super) fn decode(
    seed: &PoolSeed,
    results: &[hpm_rpc::MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let state = match seed {
        PoolSeed::Ambient {
            query,
            base,
            quote,
            pool_idx,
            ..
        } => {
            let curve = read::<abi::queryCurveCall>(results, 0, "CrocQuery.queryCurve")?;
            let active = read::<abi::queryLiquidityCall>(results, 1, "CrocQuery.queryLiquidity")?;
            let tick = read::<abi::queryCurveTickCall>(results, 2, "CrocQuery.queryCurveTick")?;
            let params = read::<abi::queryPoolParamsCall>(results, 3, "CrocQuery.queryPoolParams")?;
            if params.oracleFlags != 0 {
                return Err(
                    Cow::Borrowed("Ambient pool uses an unmodeled permission oracle").into(),
                );
            }
            let ambient_liq = active.checked_sub(curve.concLiq).ok_or(Cow::Borrowed(
                "Ambient active liquidity below concentrated liquidity",
            ))?;
            ClmmState {
                tokens: [*base, *quote],
                // Ambient represents base per quote. CLMM routes token1 per token0.
                price: (U256::from(1u8) << 160usize)
                    .checked_div(U256::from(curve.priceRoot))
                    .ok_or(Cow::Borrowed("zero Ambient price"))?,
                tick: tick.as_i32().saturating_neg(),
                liquidity: curve.concLiq,
                spacing: u32::from(params.tickSize),
                fee: u32::from(params.feeRate),
                identity: ClmmIdentity {
                    flavor: ClmmFlavor::AmbientL,
                    ambient_liq,
                    protocol_take: params.protocolTake,
                    ambient_pool_idx: *pool_idx,
                    ambient_query: *query,
                    pool_id: ambient_pool_key(*base, *quote, *pool_idx),
                    ..ClmmIdentity::default()
                },
            }
        }
        PoolSeed::Ekubo {
            token0,
            token1,
            fee,
            tick_spacing,
            extension,
            ..
        } => {
            let raw = require_ok_bytes(results, 0, "Ekubo Core.sload(poolState)")?;
            let bytes = <&[u8; 32]>::try_from(raw)
                .map_err(|_| Cow::Borrowed("invalid Ekubo poolState length"))?;
            let word = U256::from_be_bytes(*bytes);
            let packed = word & ((U256::from(1u8) << 96usize) - U256::from(1u8));
            let mask = U256::from(0xc0u8) << 88usize;
            let shift = ((packed & mask) >> 89usize).to::<usize>() + 2;
            let price = (packed & !mask) << shift;
            let tick = i32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let liquidity = (word >> 128usize).to::<u128>();
            if !(MIN_EKUBO_SQRT_RATIO..=MAX_EKUBO_SQRT_RATIO).contains(&price)
                || !(MIN_EKUBO_TICK - 1..=MAX_EKUBO_TICK).contains(&tick)
            {
                return Err(Cow::Borrowed("invalid Ekubo pool state").into());
            }
            let fee_ppm = (u128::from(*fee) * 1_000_000).div_ceil(1u128 << U64::BITS);
            ClmmState {
                tokens: [*token0, *token1],
                price,
                tick,
                liquidity,
                spacing: *tick_spacing,
                fee: u32::try_from(fee_ppm).map_err(|_| Cow::Borrowed("Ekubo fee exceeds u32"))?,
                identity: ClmmIdentity {
                    flavor: ClmmFlavor::EkuboQ128,
                    ekubo_fee_q64: Some(*fee),
                    ekubo_extension: *extension,
                    pool_id: ekubo_pool_key(*token0, *token1, *fee, *tick_spacing, *extension),
                    ..ClmmIdentity::default()
                },
            }
        }
        PoolSeed::PancakeInfinityCl { key } => {
            let slot = read::<infinity_cl::getSlot0Call>(results, 0, "Infinity CL.getSlot0")?;
            let liquidity = read::<abi::getLiquidityCall>(results, 1, "Infinity CL.getLiquidity")?;
            let (fee, protocol_fees) = checked_infinity_fee(key, slot.lpFee, slot.protocolFee)?;
            ClmmState {
                tokens: [key.currency0.to_address(), key.currency1.to_address()],
                price: U256::from(slot.sqrtPriceX96),
                tick: slot.tick.as_i32(),
                liquidity,
                fee,
                spacing: infinity_spacing(key, 0x007f_ffff),
                identity: ClmmIdentity {
                    pool_id: infinity_pool_key(key)
                        .map_err(|_| Cow::Borrowed("invalid Infinity CL key"))?,
                    infinity_key: Some(*key),
                    protocol_fees,
                    ..ClmmIdentity::default()
                },
            }
        }
        PoolSeed::PancakeInfinityBin { key, bin_window } => {
            return decode_infinity_bin(key, *bin_window, results, tables, admission);
        }
        _ => return Err(Cow::Borrowed("expected singleton seed").into()),
    };
    let [Some(t0), Some(t1)] = state.tokens.map(|token| tables.map.get(&token).copied()) else {
        return Err(Cow::Borrowed("missing singleton token metadata").into());
    };
    let fee_cap_ppm = admission
        .checked_fee_cap_ppm(max_composed_fee(state.fee, state.identity.protocol_fees)?)?;
    let tick_spacing = i32::try_from(state.spacing)
        .ok()
        .filter(|&spacing| {
            if state.identity.flavor == ClmmFlavor::EkuboQ128 {
                (0..=MAX_EKUBO_TICK_SPACING).contains(&spacing)
            } else {
                spacing > 0
            }
        })
        .ok_or(Cow::Borrowed("invalid singleton tick spacing"))?;
    let price_x96 = if state.identity.flavor == ClmmFlavor::EkuboQ128 {
        state.price >> 32usize
    } else {
        state.price
    };
    let tvl_e18 = approx_clmm_in_range_tvl_e18(
        state.liquidity.saturating_add(state.identity.ambient_liq),
        price_x96,
        token_meta_for(tables.metas, t0),
        token_meta_for(tables.metas, t1),
    );
    let tick_window_words = if state.identity.infinity_key.is_some()
        || (state.identity.flavor == ClmmFlavor::EkuboQ128
            && state.identity.ekubo_extension.is_zero()
            && tick_spacing > 0
            && state.liquidity > 0)
    {
        super::DEFAULT_ACTIVE_TICK_WINDOW_WORDS
    } else {
        0
    };
    Ok(HydratedPoolData::Clmm {
        tag: PoolKindTag::UniV3,
        address: seed.verification_address(),
        tokens: [t0, t1],
        sqrt_price_x96: state.price,
        tick: state.tick,
        liquidity: state.liquidity,
        fee_ppm: state.fee,
        fee_cap_ppm,
        tick_spacing,
        identity: state.identity,
        tick_window_words,
        hydrated_word_bounds: TickWordCoverage::None,
        ticks: Vec::new(),
        tvl_e18,
    })
}

fn checked_infinity_fee(
    key: &PancakeInfinityPoolKey,
    lp_fee: U24,
    protocol_fee: U24,
) -> Result<(u32, [u32; 2]), PassOneFailure> {
    let lp_fee = lp_fee.to::<u32>();
    if !key.hooks.to_address().is_zero() || key.fee >= 1_000_000 || lp_fee != key.fee {
        return Err(Cow::Borrowed("unmodeled Infinity hook or inconsistent LP fee").into());
    }
    let protocol_fees = unpack_protocol_fees(protocol_fee);
    if protocol_fees.iter().any(|&fee| fee > 4_000) {
        return Err(Cow::Borrowed("invalid Infinity protocol fee").into());
    }
    Ok((lp_fee, protocol_fees))
}

fn decode_infinity_bin(
    key: &PancakeInfinityPoolKey,
    bin_window: u16,
    results: &[hpm_rpc::MulticallResult],
    tables: TokenTables<'_>,
    admission: PoolAdmission,
) -> Result<HydratedPoolData, PassOneFailure> {
    let slot = read::<infinity_bin::getSlot0Call>(results, 0, "Infinity Bin.getSlot0")?;
    let (fee, protocol_fees) = checked_infinity_fee(key, slot.lpFee, slot.protocolFee)?;
    let total_fee = max_composed_fee(fee, protocol_fees)?;
    if total_fee > 100_000 {
        return Err(Cow::Borrowed("Infinity Bin combined swap fee exceeds 10%").into());
    }
    let _ = admission.checked_fee_cap_ppm(total_fee)?;
    let active_id = i32::try_from(slot.activeId.to::<u32>())
        .map_err(|_| Cow::Borrowed("Infinity active ID overflow"))?;
    let bin_step = u16::try_from(infinity_spacing(key, 0xffff))
        .ok()
        .filter(|&step| step > 0)
        .ok_or(Cow::Borrowed("invalid Infinity bin step"))?;
    let [Some(t0), Some(t1)] =
        [key.currency0, key.currency1].map(|token| tables.map.get(&token.to_address()).copied())
    else {
        return Err(Cow::Borrowed("missing Infinity Bin token metadata").into());
    };
    Ok(HydratedPoolData::DiscreteBin {
        address: key.pool_manager.to_address(),
        pool_key_id: infinity_pool_key(key)
            .map_err(|_| Cow::Borrowed("invalid Infinity Bin key"))?,
        pancake_infinity_key: Some(*key),
        flavor: BinFlavor::PancakeInfinityBin,
        tokens: [t0, t1],
        active_id,
        bin_step,
        base_factor: 0,
        var_fee_ctl: 0,
        vol_accum: 0,
        id_reference: active_id,
        volatility_reference: 0,
        max_volatility_accumulator: 0,
        filter_period: 0,
        decay_period: 0,
        reduction_factor: 0,
        time_of_last_update: 0,
        fee_a_in_ppm: fee,
        fee_b_in_ppm: fee,
        protocol_fees,
        protocol_share_bps: 0,
        bin_window,
        bins: Vec::new(),
        tvl_e18: 0,
    })
}

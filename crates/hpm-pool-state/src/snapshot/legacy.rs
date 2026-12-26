//! Owned migration of historical snapshot archives. Keep these wire layouts frozen.

use super::{PoolSnapshot, PoolSnapshotArchive, PoolSnapshotHeader};
use crate::csr::PoolGraphCsr;
use crate::ids::{
    AddressBytes, B256Bytes, HookPolicy, PoolId, PoolKindTag, PoolStateError, PoolVenueMeta,
    RangeU32, TokenMeta, U256Bytes,
};
use crate::soa::{
    AeroV2SoA, BalancerSoA, BinFlavor, BinPageStore, CarbonOrder, ClmmFlavor, ClmmSoA,
    CurveCryptoSoA, CurveNgSoA, CurveStableFlavor, DiscreteBinSoA, Erc4626EdgeSoA, FluidDualCurve,
    GyroSoA, PancakeInfinityPoolKey, PendleLogitSoA, PmmFlavor, ProactivePmmSoA, ShiftedCpSoA,
    ShiftedFlavor, SingletonVariant, TickPageStore, TickWordCoverage, UniV2SoA, UniV4PoolKey,
    UniV4SoA,
};
#[cfg(test)]
use rkyv::Serialize;
use rkyv::{Archive, Deserialize};

// Keep field order and types aligned with the version 4 rkyv layout. Use the default
// for each column added after that version.
macro_rules! legacy_table {
    ($legacy:ident => $current:ident { $($field:ident: $ty:ty $(=> $convert:ident)?),* $(,)? } $(, $default:ident)?) => {
        #[derive(Archive, Deserialize)]
        #[cfg_attr(test, derive(Serialize, Default))]
        struct $legacy {
            $($field: $ty,)*
        }

        impl From<$legacy> for $current {
            fn from(legacy: $legacy) -> Self {
                Self {
                    $($field: legacy.$field$(.$convert())?,)*
                    $(..$default::default())?
                }
            }
        }
    };
}

legacy_table! { ClmmSoAV4 => ClmmSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    sqrt_price_x96: Vec<U256Bytes>,
    tick: Vec<i32>,
    liquidity: Vec<u128>,
    fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
    tick_spacing: Vec<i32>,
    tick_page_range: Vec<RangeU32>,
    hydrated_word_bounds: Vec<TickWordCoverage>,
    ticks: TickPageStore,
    flavor: Vec<ClmmFlavor>,
    fee_otz_ppm: Vec<u32>,
    ambient_liq: Vec<u128>,
    tick_spacing_ext: Vec<u32>,
}, ClmmSoA }

legacy_table! { UniV4SoAV4 => UniV4SoA {
    pool_keys: Vec<UniV4PoolKey>,
    hook_policy: Vec<HookPolicy>,
    clmm: ClmmSoAV4 => into,
    singleton_variant: Vec<SingletonVariant>,
    dynamic_lp_fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
}, UniV4SoA }

legacy_table! { ClmmSoAV5 => ClmmSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    sqrt_price_x96: Vec<U256Bytes>,
    tick: Vec<i32>,
    liquidity: Vec<u128>,
    fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
    tick_spacing: Vec<i32>,
    tick_page_range: Vec<RangeU32>,
    hydrated_word_bounds: Vec<TickWordCoverage>,
    ticks: TickPageStore,
    flavor: Vec<ClmmFlavor>,
    fee_otz_ppm: Vec<u32>,
    ambient_liq: Vec<u128>,
    tick_spacing_ext: Vec<u32>,
    pool_key_id: Vec<B256Bytes>,
    ambient_pool_idx: Vec<u128>,
    ekubo_extension: Vec<AddressBytes>,
    pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
}, ClmmSoA }

legacy_table! { UniV4SoAV5 => UniV4SoA {
    pool_keys: Vec<UniV4PoolKey>,
    hook_policy: Vec<HookPolicy>,
    clmm: ClmmSoAV5 => into,
    singleton_variant: Vec<SingletonVariant>,
    dynamic_lp_fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
}, UniV4SoA }

legacy_table! { DiscreteBinSoAV4 => DiscreteBinSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    pool_key_id: Vec<B256Bytes>,
    flavor: Vec<BinFlavor>,
    active_id: Vec<i32>,
    bin_step: Vec<u16>,
    base_factor: Vec<u16>,
    var_fee_ctl: Vec<u32>,
    vol_accum: Vec<u32>,
    fee_a_in_ppm: Vec<u32>,
    fee_b_in_ppm: Vec<u32>,
    bin_page_range: Vec<RangeU32>,
    bins: BinPageStore,
}, DiscreteBinSoA }

legacy_table! { ProactivePmmSoAV4 => ProactivePmmSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    flavor: Vec<PmmFlavor>,
    reserve0: Vec<U256Bytes>,
    reserve1: Vec<U256Bytes>,
    guide_price_e18: Vec<U256Bytes>,
    k_e18: Vec<U256Bytes>,
    b0: Vec<U256Bytes>,
    q0: Vec<U256Bytes>,
    r_state: Vec<u8>,
    lp_fee_e18: Vec<u64>,
    mt_fee_e18: Vec<u64>,
    spread_e18: Vec<u64>,
    coeff_e18: Vec<u64>,
    max_gamma_e18: Vec<u64>,
}, ProactivePmmSoA }

legacy_table! { ShiftedCpSoAV4 => ShiftedCpSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    flavor: Vec<ShiftedFlavor>,
    real_r0: Vec<U256Bytes>,
    real_r1: Vec<U256Bytes>,
    virtual_r0: Vec<U256Bytes>,
    virtual_r1: Vec<U256Bytes>,
    fee_ppm_01: Vec<u32>,
    fee_ppm_10: Vec<u32>,
}, ShiftedCpSoA }

legacy_table! { CurveCryptoSoAV6 => CurveCryptoSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    token_count: Vec<u8>,
    coin_range: Vec<RangeU32>,
    balances: Vec<U256Bytes>,
    price_scale: Vec<U256Bytes>,
    precisions: Vec<U256Bytes>,
    a: Vec<U256Bytes>,
    gamma: Vec<U256Bytes>,
    d: Vec<U256Bytes>,
    mid_fee: Vec<u64>,
    out_fee: Vec<u64>,
    fee_gamma: Vec<U256Bytes>,
    admin_fee: Vec<u64>,
}, CurveCryptoSoA }

legacy_table! { DiscreteBinSoAV6 => DiscreteBinSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    pool_key_id: Vec<B256Bytes>,
    flavor: Vec<BinFlavor>,
    active_id: Vec<i32>,
    bin_step: Vec<u16>,
    base_factor: Vec<u16>,
    var_fee_ctl: Vec<u32>,
    vol_accum: Vec<u32>,
    fee_a_in_ppm: Vec<u32>,
    fee_b_in_ppm: Vec<u32>,
    bin_page_range: Vec<RangeU32>,
    bins: BinPageStore,
    id_reference: Vec<i32>,
    volatility_reference: Vec<u32>,
    max_volatility_accumulator: Vec<u32>,
    pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
}, DiscreteBinSoA }

legacy_table! { ShiftedCpSoAV6 => ShiftedCpSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    flavor: Vec<ShiftedFlavor>,
    real_r0: Vec<U256Bytes>,
    real_r1: Vec<U256Bytes>,
    virtual_r0: Vec<U256Bytes>,
    virtual_r1: Vec<U256Bytes>,
    fee_ppm_01: Vec<u32>,
    fee_ppm_10: Vec<u32>,
    strategy_id: Vec<u64>,
    carbon_strategy_id: Vec<U256Bytes>,
    max_out_0: Vec<U256Bytes>,
    max_out_1: Vec<U256Bytes>,
}, ShiftedCpSoA }

legacy_table! { ClmmSoAV6 => ClmmSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    sqrt_price_x96: Vec<U256Bytes>,
    tick: Vec<i32>,
    liquidity: Vec<u128>,
    fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
    tick_spacing: Vec<i32>,
    tick_page_range: Vec<RangeU32>,
    hydrated_word_bounds: Vec<TickWordCoverage>,
    ticks: TickPageStore,
    flavor: Vec<ClmmFlavor>,
    fee_otz_ppm: Vec<u32>,
    ambient_liq: Vec<u128>,
    tick_spacing_ext: Vec<u32>,
    pool_key_id: Vec<B256Bytes>,
    ambient_pool_idx: Vec<u128>,
    ekubo_fee_q64: Vec<Option<u64>>,
    ekubo_extension: Vec<AddressBytes>,
    pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
}, ClmmSoA }

legacy_table! { UniV4SoAV6 => UniV4SoA {
    pool_keys: Vec<UniV4PoolKey>,
    hook_policy: Vec<HookPolicy>,
    clmm: ClmmSoAV6 => into,
    singleton_variant: Vec<SingletonVariant>,
    dynamic_lp_fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
}, UniV4SoA }

legacy_table! { ClmmSoAV7 => ClmmSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    sqrt_price_x96: Vec<U256Bytes>,
    tick: Vec<i32>,
    liquidity: Vec<u128>,
    fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
    tick_spacing: Vec<i32>,
    tick_page_range: Vec<RangeU32>,
    hydrated_word_bounds: Vec<TickWordCoverage>,
    ticks: TickPageStore,
    flavor: Vec<ClmmFlavor>,
    fee_otz_ppm: Vec<u32>,
    ambient_liq: Vec<u128>,
    tick_spacing_ext: Vec<u32>,
    pool_key_id: Vec<B256Bytes>,
    ambient_pool_idx: Vec<u128>,
    ambient_query: Vec<AddressBytes>,
    ekubo_fee_q64: Vec<Option<u64>>,
    ekubo_extension: Vec<AddressBytes>,
    pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
}, ClmmSoA }

legacy_table! { UniV4SoAV7 => UniV4SoA {
    pool_keys: Vec<UniV4PoolKey>,
    hook_policy: Vec<HookPolicy>,
    clmm: ClmmSoAV7 => into,
    singleton_variant: Vec<SingletonVariant>,
    dynamic_lp_fee_ppm: Vec<u32>,
    fee_cap_ppm: Vec<u32>,
}, UniV4SoA }

legacy_table! { DiscreteBinSoAV7 => DiscreteBinSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    pool_key_id: Vec<B256Bytes>,
    flavor: Vec<BinFlavor>,
    active_id: Vec<i32>,
    bin_step: Vec<u16>,
    base_factor: Vec<u16>,
    var_fee_ctl: Vec<u32>,
    vol_accum: Vec<u32>,
    fee_a_in_ppm: Vec<u32>,
    fee_b_in_ppm: Vec<u32>,
    bin_page_range: Vec<RangeU32>,
    bins: BinPageStore,
    id_reference: Vec<i32>,
    volatility_reference: Vec<u32>,
    max_volatility_accumulator: Vec<u32>,
    pancake_infinity_key: Vec<Option<PancakeInfinityPoolKey>>,
    filter_period: Vec<u16>,
    decay_period: Vec<u16>,
    reduction_factor: Vec<u16>,
    time_of_last_update: Vec<u64>,
}, DiscreteBinSoA }

legacy_table! { ShiftedCpSoAV7 => ShiftedCpSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    flavor: Vec<ShiftedFlavor>,
    real_r0: Vec<U256Bytes>,
    real_r1: Vec<U256Bytes>,
    virtual_r0: Vec<U256Bytes>,
    virtual_r1: Vec<U256Bytes>,
    fee_ppm_01: Vec<u32>,
    fee_ppm_10: Vec<u32>,
    strategy_id: Vec<u64>,
    carbon_strategy_id: Vec<U256Bytes>,
    max_out_0: Vec<U256Bytes>,
    max_out_1: Vec<U256Bytes>,
    carbon_orders: Vec<Option<[CarbonOrder; 2]>>,
    fluid_curves: Vec<Option<FluidDualCurve>>,
}, ShiftedCpSoA }

legacy_table! { CurveNgSoAV7 => CurveNgSoA {
    pool_ids: Vec<PoolId>,
    addresses: Vec<AddressBytes>,
    coin_range: Vec<RangeU32>,
    balances: Vec<U256Bytes>,
    stored_rates: Vec<U256Bytes>,
    initial_a: Vec<u64>,
    future_a: Vec<u64>,
    initial_a_time: Vec<u64>,
    future_a_time: Vec<u64>,
    fee: Vec<u64>,
    offpeg_fee_multiplier: Vec<u64>,
    admin_fee: Vec<u64>,
    flavor: Vec<CurveStableFlavor>,
    a_precision: Vec<u64>,
    base_pool_id: Vec<u32>,
    base_virtual_price: Vec<U256Bytes>,
}, CurveNgSoA }

macro_rules! legacy_snapshot {
    ($legacy:ident, $archived:ident, $decode:ident, $version:literal,
        $clmm:ty, $univ4:ty, $crypto:ty $(=> $crypto_convert:ident)?, $bins:ty $(=> $bins_convert:ident)?,
        $pmm:ty $(=> $pmm_convert:ident)?, $shifted:ty $(=> $shifted_convert:ident)?) => {
        #[derive(Archive, Deserialize)]
        #[cfg_attr(test, derive(Serialize))]
        struct $legacy {
            format_version: u32,
            header: PoolSnapshotHeader,
            tokens: Vec<TokenMeta>,
            csr: PoolGraphCsr,
            venue_meta: Vec<PoolVenueMeta>,
            uni_v2: UniV2SoA,
            aero_v2: AeroV2SoA,
            uni_v3: $clmm,
            aero_cl: $clmm,
            uni_v4: $univ4,
            curve_ng: CurveNgSoAV7,
            balancer: BalancerSoA,
            pendle: PendleLogitSoA,
            erc4626: Erc4626EdgeSoA,
            curve_crypto: $crypto,
            gyro: GyroSoA,
            discrete_bin: $bins,
            proactive_pmm: $pmm,
            shifted_cp: $shifted,
            active_pools_bytes: Vec<u8>,
            by_protocol_bytes: [Vec<u8>; PoolKindTag::COUNT],
            hook_safe_pools_bytes: Vec<u8>,
            liquid_tier_pools_bytes: Vec<u8>,
            touching_hubs_bytes: Vec<u8>,
        }

        fn $decode(bytes: &[u8]) -> Result<PoolSnapshotArchive, PoolStateError> {
            let raw = rkyv::access::<$archived, rkyv::rancor::Error>(bytes)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;
            let version = raw.format_version.to_native();
            if version != $version {
                return Err(PoolStateError::Archive(format!(
                    "unsupported snapshot format_version {version}"
                )));
            }
            let legacy = rkyv::deserialize::<$legacy, rkyv::rancor::Error>(raw)
                .map_err(|error| PoolStateError::Archive(error.to_string()))?;

            Ok(PoolSnapshotArchive {
                format_version: PoolSnapshot::FORMAT_VERSION,
                header: legacy.header,
                tokens: legacy.tokens,
                csr: legacy.csr,
                venue_meta: legacy.venue_meta,
                uni_v2: legacy.uni_v2,
                aero_v2: legacy.aero_v2,
                uni_v3: legacy.uni_v3.into(),
                aero_cl: legacy.aero_cl.into(),
                uni_v4: legacy.uni_v4.into(),
                curve_ng: legacy.curve_ng.into(),
                balancer: legacy.balancer,
                pendle: legacy.pendle,
                erc4626: legacy.erc4626,
                curve_crypto: legacy.curve_crypto$(.$crypto_convert())?,
                gyro: legacy.gyro,
                discrete_bin: legacy.discrete_bin$(.$bins_convert())?,
                proactive_pmm: legacy.proactive_pmm$(.$pmm_convert())?,
                shifted_cp: legacy.shifted_cp$(.$shifted_convert())?,
                active_pools_bytes: legacy.active_pools_bytes,
                by_protocol_bytes: legacy.by_protocol_bytes,
                hook_safe_pools_bytes: legacy.hook_safe_pools_bytes,
                liquid_tier_pools_bytes: legacy.liquid_tier_pools_bytes,
                touching_hubs_bytes: legacy.touching_hubs_bytes,
            })
        }
    };
}

legacy_snapshot!(
    SnapshotV4, ArchivedSnapshotV4, decode_v4, 4,
    ClmmSoAV4, UniV4SoAV4, CurveCryptoSoAV6 => into, DiscreteBinSoAV4 => into, ProactivePmmSoAV4 => into, ShiftedCpSoAV4 => into
);

legacy_snapshot!(
    SnapshotV5,
    ArchivedSnapshotV5,
    decode_v5,
    5,
    ClmmSoAV5,
    UniV4SoAV5,
    CurveCryptoSoAV6 => into,
    DiscreteBinSoAV6 => into,
    ProactivePmmSoA,
    ShiftedCpSoAV6 => into
);

legacy_snapshot!(
    SnapshotV6, ArchivedSnapshotV6, decode_v6, 6,
    ClmmSoAV6, UniV4SoAV6, CurveCryptoSoAV6 => into, DiscreteBinSoAV6 => into, ProactivePmmSoA, ShiftedCpSoAV6 => into
);

// A v7 archive can predate the per-row Ambient query address.
legacy_snapshot!(
    SnapshotV7WithoutAmbientQuery,
    ArchivedSnapshotV7WithoutAmbientQuery,
    decode_v7_without_ambient_query,
    7,
    ClmmSoAV6,
    UniV4SoAV6,
    CurveCryptoSoA,
    DiscreteBinSoAV7 => into,
    ProactivePmmSoA,
    ShiftedCpSoAV7 => into
);

legacy_snapshot!(
    SnapshotV7, ArchivedSnapshotV7, decode_v7, 7,
    ClmmSoAV7, UniV4SoAV7, CurveCryptoSoA, DiscreteBinSoAV7 => into, ProactivePmmSoA, ShiftedCpSoAV7 => into
);

pub(super) fn decode(bytes: &[u8]) -> Result<PoolSnapshotArchive, PoolStateError> {
    decode_v7(bytes)
        .or_else(|_| decode_v7_without_ambient_query(bytes))
        .or_else(|_| decode_v6(bytes))
        .or_else(|_| decode_v5(bytes))
        .or_else(|_| decode_v4(bytes))
}

pub(super) fn clear_incomplete_eligibility(snapshot: &mut PoolSnapshot) {
    let bitmaps = &mut snapshot.bitmaps;
    let mut clear = |id: PoolId| {
        bitmaps.active_pools.remove(id.0);
        bitmaps.liquid_tier_pools.remove(id.0);
    };
    for table in [&snapshot.uni_v3, &snapshot.aero_cl, &snapshot.uni_v4.clmm] {
        for (row, &id) in table.pool_ids.iter().enumerate() {
            if table.flavor_at(row) == Some(ClmmFlavor::EkuboQ128)
                && (table.ekubo_fee_q64_at(row).is_none()
                    || table
                        .tick_page_range
                        .get(row)
                        .is_none_or(|range| range.len == 0))
            {
                clear(id);
            }
        }
    }
    let shifted = &snapshot.shifted_cp;
    for (row, (&id, &flavor)) in shifted.pool_ids.iter().zip(&shifted.flavor).enumerate() {
        if (flavor == ShiftedFlavor::FluidDex && shifted.fluid_curves_at(row).is_none())
            || (flavor == ShiftedFlavor::CarbonAsym && shifted.carbon_orders_at(row).is_none())
            || flavor == ShiftedFlavor::SmardexFictitious
        {
            clear(id);
        }
    }
    snapshot.bump_state_revision();
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256};
    use hpm_domain::{BlockRef, Chain};

    use super::*;
    use crate::{
        CustodyKind, PoolBitmaps, PoolFlags, PoolLocator, TickWordCoverage, TokenFlags, TokenId,
    };

    #[test]
    fn reads_v7_archive_written_before_ambient_query_column() {
        let legacy = SnapshotV7WithoutAmbientQuery {
            format_version: 7,
            header: PoolSnapshotHeader::from_block_ref(BlockRef {
                chain: Chain::Base,
                number: 1,
                hash: B256::repeat_byte(1),
                parent_hash: B256::ZERO,
                state_root: B256::ZERO,
                timestamp: 1,
            }),
            tokens: Vec::new(),
            csr: PoolGraphCsr::build(0, &[], Vec::new()).unwrap(),
            venue_meta: Vec::new(),
            uni_v2: UniV2SoA::default(),
            aero_v2: AeroV2SoA::default(),
            uni_v3: ClmmSoAV6::default(),
            aero_cl: ClmmSoAV6::default(),
            uni_v4: UniV4SoAV6::default(),
            curve_ng: CurveNgSoAV7::default(),
            balancer: BalancerSoA::default(),
            pendle: PendleLogitSoA::default(),
            erc4626: Erc4626EdgeSoA::default(),
            curve_crypto: CurveCryptoSoA::default(),
            gyro: GyroSoA::default(),
            discrete_bin: DiscreteBinSoAV7::default(),
            proactive_pmm: ProactivePmmSoA::default(),
            shifted_cp: ShiftedCpSoAV7::default(),
            active_pools_bytes: Vec::new(),
            by_protocol_bytes: std::array::from_fn(|_| Vec::new()),
            hook_safe_pools_bytes: Vec::new(),
            liquid_tier_pools_bytes: Vec::new(),
            touching_hubs_bytes: Vec::new(),
        };
        let snapshot = PoolSnapshot::new(
            legacy.header,
            Vec::new(),
            legacy.csr.clone(),
            PoolBitmaps::default(),
        );
        let a = snapshot.to_archive_ref().unwrap();
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&SnapshotV7WithoutAmbientQuery {
            active_pools_bytes: a.active_pools_bytes,
            by_protocol_bytes: a.by_protocol_bytes,
            hook_safe_pools_bytes: a.hook_safe_pools_bytes,
            liquid_tier_pools_bytes: a.liquid_tier_pools_bytes,
            touching_hubs_bytes: a.touching_hubs_bytes,
            ..legacy
        })
        .unwrap();
        let restored = PoolSnapshot::from_rkyv_bytes(bytes.as_slice()).unwrap();
        assert_eq!(restored.header, snapshot.header);
        assert_eq!(restored.uni_v3.ambient_query, Vec::<AddressBytes>::new());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "checks two historical wire layouts and the current round trip"
    )]
    fn migrates_v4_and_v5_archives_and_round_trips_native_pool_identity() {
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 100,
        });
        let tokens = [1, 2].map(|byte| TokenMeta {
            address: AddressBytes::from(Address::repeat_byte(byte)),
            decimals: 18,
            flags: TokenFlags::default(),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        });
        let tokens = Vec::from(tokens);
        let csr = PoolGraphCsr::build(
            2,
            &[&[TokenId(0), TokenId(1)]],
            vec![PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: PoolFlags::default(),
                row_index: 0,
            }],
        )
        .unwrap();
        let bitmaps = PoolBitmaps::from_csr(&csr);
        let snapshot = PoolSnapshot::new(header, tokens, csr, bitmaps);
        let fixture = snapshot.to_archive_ref().unwrap();
        let legacy = SnapshotV4 {
            format_version: 4,
            header,
            tokens: fixture.tokens.clone(),
            csr: fixture.csr.clone(),
            venue_meta: Vec::new(),
            uni_v2: UniV2SoA::default(),
            aero_v2: AeroV2SoA::default(),
            uni_v3: ClmmSoAV4 {
                pool_ids: vec![PoolId(0)],
                addresses: vec![AddressBytes::from(Address::repeat_byte(3))],
                sqrt_price_x96: vec![U256Bytes::from(U256::ONE << 96)],
                tick: vec![0],
                liquidity: vec![10_000],
                fee_ppm: vec![500],
                tick_spacing: vec![10],
                tick_page_range: vec![RangeU32 { start: 0, len: 0 }],
                hydrated_word_bounds: vec![TickWordCoverage::None],
                ..ClmmSoAV4::default()
            },
            aero_cl: ClmmSoAV4::default(),
            uni_v4: UniV4SoAV4::default(),
            curve_ng: CurveNgSoAV7::default(),
            balancer: BalancerSoA::default(),
            pendle: PendleLogitSoA::default(),
            erc4626: Erc4626EdgeSoA::default(),
            curve_crypto: CurveCryptoSoAV6::default(),
            gyro: GyroSoA::default(),
            discrete_bin: DiscreteBinSoAV4::default(),
            proactive_pmm: ProactivePmmSoAV4::default(),
            shifted_cp: ShiftedCpSoAV4::default(),
            active_pools_bytes: fixture.active_pools_bytes,
            by_protocol_bytes: fixture.by_protocol_bytes,
            hook_safe_pools_bytes: fixture.hook_safe_pools_bytes,
            liquid_tier_pools_bytes: fixture.liquid_tier_pools_bytes,
            touching_hubs_bytes: fixture.touching_hubs_bytes,
        };
        let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy).unwrap();
        let mut new = PoolSnapshot::from_rkyv_bytes(&bytes).unwrap();
        assert_eq!(new.uni_v3.pool_ids, [PoolId(0)]);
        assert_eq!(new.uni_v3.pool_key_id, Vec::<B256Bytes>::new());
        assert_eq!(new.discrete_bin.id_reference, Vec::<i32>::new());
        assert_eq!(new.proactive_pmm.oracle_decimals, Vec::<u8>::new());
        assert_eq!(new.shifted_cp.strategy_id, Vec::<u64>::new());
        let old_pool_key_id = B256Bytes::from(B256::repeat_byte(21));
        let legacy_v5 = SnapshotV5 {
            format_version: 5,
            header: legacy.header,
            tokens: legacy.tokens,
            csr: legacy.csr,
            venue_meta: legacy.venue_meta,
            uni_v2: legacy.uni_v2,
            aero_v2: legacy.aero_v2,
            uni_v3: ClmmSoAV5 {
                pool_ids: legacy.uni_v3.pool_ids,
                addresses: legacy.uni_v3.addresses,
                sqrt_price_x96: legacy.uni_v3.sqrt_price_x96,
                tick: legacy.uni_v3.tick,
                liquidity: legacy.uni_v3.liquidity,
                fee_ppm: legacy.uni_v3.fee_ppm,
                tick_spacing: legacy.uni_v3.tick_spacing,
                tick_page_range: legacy.uni_v3.tick_page_range,
                hydrated_word_bounds: legacy.uni_v3.hydrated_word_bounds,
                pool_key_id: vec![old_pool_key_id],
                ..ClmmSoAV5::default()
            },
            aero_cl: ClmmSoAV5::default(),
            uni_v4: UniV4SoAV5::default(),
            curve_ng: legacy.curve_ng,
            balancer: legacy.balancer,
            pendle: legacy.pendle,
            erc4626: legacy.erc4626,
            curve_crypto: legacy.curve_crypto,
            gyro: legacy.gyro,
            discrete_bin: DiscreteBinSoAV6::default(),
            proactive_pmm: legacy.proactive_pmm.into(),
            shifted_cp: ShiftedCpSoAV6::default(),
            active_pools_bytes: legacy.active_pools_bytes,
            by_protocol_bytes: legacy.by_protocol_bytes,
            hook_safe_pools_bytes: legacy.hook_safe_pools_bytes,
            liquid_tier_pools_bytes: legacy.liquid_tier_pools_bytes,
            touching_hubs_bytes: legacy.touching_hubs_bytes,
        };
        let bytes_v5 = rkyv::to_bytes::<rkyv::rancor::Error>(&legacy_v5).unwrap();
        let migrated = PoolSnapshot::from_rkyv_bytes(&bytes_v5).unwrap();
        assert_eq!(migrated.uni_v3.pool_key_id, [old_pool_key_id]);
        assert_eq!(migrated.uni_v3.ekubo_fee_q64, Vec::<Option<u64>>::new());
        new.uni_v3
            .pool_key_id
            .push(B256Bytes::from(B256::repeat_byte(21)));
        new.uni_v3.ambient_pool_idx.push(42_000);
        new.uni_v3.ekubo_fee_q64.push(Some(938_473_732_491_555));
        new.uni_v3
            .ekubo_extension
            .push(AddressBytes::from(Address::repeat_byte(5)));
        new.uni_v3
            .pancake_infinity_key
            .push(Some(PancakeInfinityPoolKey {
                parameters: B256Bytes::from(B256::repeat_byte(10)),
                ..PancakeInfinityPoolKey::default()
            }));
        let bytes = new.to_rkyv_bytes().unwrap();
        let archive = PoolSnapshot::access_archived(&bytes).unwrap();
        assert_eq!(
            archive.format_version.to_native(),
            PoolSnapshot::FORMAT_VERSION
        );
        assert_eq!(
            PoolSnapshot::from_rkyv_bytes(&bytes).unwrap().uni_v3,
            new.uni_v3
        );

        new.uni_v3.ambient_pool_idx.push(0);
        assert!(new.validate_invariants().is_err());
        assert!(PoolSnapshot::access_archived(&new.to_rkyv_bytes().unwrap()).is_err());
    }
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "builds and loads all three historical wire layouts"
    )]
    fn clears_only_incomplete_execution_rows_on_historical_load() {
        let header = PoolSnapshotHeader::from_block_ref(BlockRef {
            chain: Chain::Base,
            number: 100,
            hash: B256::repeat_byte(1),
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 100,
        });
        let tokens = [1, 2].map(|byte| TokenMeta {
            address: Address::repeat_byte(byte).into(),
            decimals: 18,
            flags: TokenFlags::default(),
            custody_kind: CustodyKind::FungibleErc20,
            base_price_hint_e18: 0,
        });
        let pair = &[TokenId(0), TokenId(1)][..];
        let csr = PoolGraphCsr::build(
            2,
            &[pair; 5],
            [
                (PoolKindTag::UniV3, 0),
                (PoolKindTag::UniV3, 1),
                (PoolKindTag::UniV3, 2),
                (PoolKindTag::ShiftedCp, 0),
                (PoolKindTag::ShiftedCp, 1),
            ]
            .map(|(protocol_tag, row_index)| PoolLocator {
                protocol_tag,
                row_index,
                flags: PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH),
            })
            .to_vec(),
        )
        .unwrap();
        let mut bitmaps = PoolBitmaps::from_csr(&csr);
        bitmaps.liquid_tier_pools = bitmaps.active_pools.clone();
        assert_eq!(bitmaps.active_pools.len(), 5);
        let snapshot = PoolSnapshot::new(header, tokens.to_vec(), csr, bitmaps);
        let a = snapshot.to_archive_ref().unwrap();
        let mut ticks = TickPageStore::default();
        let filled = ticks.push_page(&[(-1000, 100), (1000, -100)]).unwrap();
        macro_rules! clmm {
            ($table:ident, $($field:ident: $value:expr),* $(,)?) => {
                $table {
                    pool_ids: vec![PoolId(0), PoolId(1), PoolId(2)],
                    addresses: vec![Address::repeat_byte(3).into(); 3],
                    sqrt_price_x96: vec![U256Bytes::from(U256::ONE << 128); 3],
                    tick: vec![0; 3],
                    liquidity: vec![100; 3],
                    fee_ppm: vec![500; 3],
                    tick_spacing: vec![1000; 3],
                    tick_page_range: vec![RangeU32::default(), filled, RangeU32::default()],
                    hydrated_word_bounds: vec![TickWordCoverage::None; 3],
                    ticks: ticks.clone(),
                    flavor: vec![ClmmFlavor::EkuboQ128, ClmmFlavor::EkuboQ128, ClmmFlavor::UniV3Q96],
                    $($field: $value,)*
                    ..$table::default()
                }
            };
        }
        macro_rules! shifted {
            ($table:ident, $($field:ident: $value:expr),* $(,)?) => {
                $table {
                    pool_ids: vec![PoolId(3), PoolId(4)],
                    addresses: vec![Address::repeat_byte(4).into(); 2],
                    flavor: vec![ShiftedFlavor::FluidDex, ShiftedFlavor::CarbonAsym],
                    real_r0: vec![U256Bytes::from(U256::from(100)); 2],
                    real_r1: vec![U256Bytes::from(U256::from(100)); 2],
                    virtual_r0: vec![U256Bytes::default(); 2],
                    virtual_r1: vec![U256Bytes::default(); 2],
                    fee_ppm_01: vec![0; 2],
                    fee_ppm_10: vec![0; 2],
                    $($field: $value,)*
                }
            };
        }
        macro_rules! archive {
            ($archive:ident, $ver:literal, $clmm:expr, $shifted:expr) => {{
                let fixture = $archive {
                    format_version: $ver,
                    header,
                    tokens: a.tokens.clone(),
                    csr: a.csr.clone(),
                    venue_meta: Vec::new(),
                    uni_v2: UniV2SoA::default(),
                    aero_v2: AeroV2SoA::default(),
                    uni_v3: $clmm,
                    aero_cl: Default::default(),
                    uni_v4: Default::default(),
                    curve_ng: CurveNgSoAV7::default(),
                    balancer: BalancerSoA::default(),
                    pendle: PendleLogitSoA::default(),
                    erc4626: Erc4626EdgeSoA::default(),
                    curve_crypto: Default::default(),
                    gyro: GyroSoA::default(),
                    discrete_bin: Default::default(),
                    proactive_pmm: Default::default(),
                    shifted_cp: $shifted,
                    active_pools_bytes: a.active_pools_bytes.clone(),
                    by_protocol_bytes: a.by_protocol_bytes.clone(),
                    hook_safe_pools_bytes: a.hook_safe_pools_bytes.clone(),
                    liquid_tier_pools_bytes: a.liquid_tier_pools_bytes.clone(),
                    touching_hubs_bytes: a.touching_hubs_bytes.clone(),
                };
                rkyv::to_bytes::<rkyv::rancor::Error>(&fixture).unwrap()
            }};
        }
        let bytes4 = archive!(SnapshotV4, 4, clmm!(ClmmSoAV4,), shifted!(ShiftedCpSoAV4,));
        let bytes5 = archive!(
            SnapshotV5,
            5,
            clmm!(ClmmSoAV5,),
            shifted!(ShiftedCpSoAV6,
                strategy_id: Vec::new(), carbon_strategy_id: Vec::new(),
                max_out_0: Vec::new(), max_out_1: Vec::new(),
            )
        );
        let bytes6 = archive!(
            SnapshotV6,
            6,
            clmm!(ClmmSoAV6, ekubo_fee_q64: vec![Some(0), Some(0), None]),
            shifted!(ShiftedCpSoAV6,
                strategy_id: Vec::new(),
                carbon_strategy_id: vec![U256Bytes::default(), U256::ONE.into()],
                max_out_0: vec![U256::from(100).into(), U256Bytes::default()],
                max_out_1: vec![U256::from(100).into(), U256Bytes::default()],
            )
        );
        let ambient_query = AddressBytes::from(Address::repeat_byte(9));
        let bytes7 = archive!(
            SnapshotV7,
            7,
            clmm!(ClmmSoAV7, ekubo_fee_q64: vec![Some(0), Some(0), None], ambient_query: vec![ambient_query; 3]),
            shifted!(ShiftedCpSoAV7,
                strategy_id: Vec::new(), carbon_strategy_id: Vec::new(),
                max_out_0: Vec::new(), max_out_1: Vec::new(),
                carbon_orders: Vec::new(), fluid_curves: Vec::new(),
            )
        );
        let v7 = PoolSnapshot::from_rkyv_bytes(&bytes7).unwrap();
        assert_eq!(v7.uni_v3.ambient_query, [ambient_query; 3]);
        assert_eq!(v7.uni_v3.protocol_take, Vec::<u8>::new());
        assert_eq!(v7.curve_ng.lp_total_supply, Vec::<U256Bytes>::new());
        for (bytes, expected) in [
            (&bytes4, &[2][..]),
            (&bytes5, &[2][..]),
            (&bytes6, &[1, 2][..]),
            (&bytes7, &[1, 2][..]),
        ] {
            let migrated = PoolSnapshot::from_rkyv_bytes(bytes).unwrap();
            assert_eq!(
                migrated.bitmaps.active_pools.iter().collect::<Vec<_>>(),
                expected
            );
            assert_eq!(
                migrated.bitmaps.liquid_tier_pools,
                migrated.bitmaps.active_pools
            );
            assert_eq!(migrated.shifted_cp.pool_ids, [PoolId(3), PoolId(4)]);
            assert_eq!(
                migrated.shifted_cp.fluid_curves,
                Vec::<Option<FluidDualCurve>>::new()
            );
            assert_eq!(
                migrated.shifted_cp.carbon_orders,
                Vec::<Option<[CarbonOrder; 2]>>::new()
            );
            assert_eq!(migrated.discrete_bin.filter_period, Vec::<u16>::new());
            assert_eq!(migrated.curve_crypto.future_a_gamma_time, Vec::<u64>::new());
            let round_trip =
                PoolSnapshot::from_rkyv_bytes(&migrated.to_rkyv_bytes().unwrap()).unwrap();
            assert_eq!(round_trip.bitmaps, migrated.bitmaps);
        }
    }
}

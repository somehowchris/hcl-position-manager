#![expect(
    clippy::indexing_slicing,
    clippy::panic,
    reason = "fixture-size assertions and variant diagnostics in tests"
)]

use alloy_primitives::{Address, B256, U256, Uint, address, keccak256};
use alloy_sol_types::{SolCall, SolValue};
use bytes::Bytes;
use hashbrown::HashMap;
use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
use hpm_pool_state::{
    AddressBytes, B256Bytes, ClmmFlavor, CurveStableFlavor, PancakeInfinityPoolKey, PoolVenueMeta,
    ShiftedFlavor, TokenId, WrapperMode,
};
use hpm_rpc::MulticallResult;

use super::{
    HydratedPoolData, HydrationStrictness, MulticallRequest, PoolAdmission, PoolSeed, TokenTables,
    append_pass1_calls, convex_ext, curve_ng_ext, decode_pass1_pool, erc20_abi, pmm_ext,
    resolve_pool_venue_meta, shifted_cp_ext, singleton_ext,
    tests::{T0, T1, decode},
};
use crate::store::ArchivedPoolSeedPayload;

const POOL: Address = address!("0200000000000000000000000000000000000000");
const ORACLE: Address = address!("0300000000000000000000000000000000000000");
const T2: Address = address!("0400000000000000000000000000000000000000");
const ADMISSION: PoolAdmission = PoolAdmission {
    strictness: HydrationStrictness::FailClosed,
    fee_cap_ppm: Some(30_000),
};

fn success(bytes: Vec<u8>) -> MulticallResult {
    MulticallResult {
        succeeded: true,
        return_data: Bytes::from(bytes),
    }
}

fn word(value: u128) -> MulticallResult {
    success(U256::from(value).abi_encode())
}

const fn revert() -> MulticallResult {
    MulticallResult {
        succeeded: false,
        return_data: Bytes::new(),
    }
}

#[test]
fn legacy_curve_uses_decimal_rates_and_pinned_amplification() {
    let seed = PoolSeed::CurveNg {
        address: POOL,
        coins: vec![T0, T1],
        expected_codehash: None,
    };
    let mut calls = Vec::<MulticallRequest>::new();
    append_pass1_calls(
        &seed,
        Chain::EthereumMainnet,
        ADMISSION.strictness,
        &mut calls,
    )
    .unwrap();
    assert_eq!(calls.len(), 16);
    assert!(calls.iter().any(|call| {
        call.call_data
            .starts_with(&curve_ng_ext::get_virtual_priceCall::SELECTOR)
    }));
    for (a_precise, expected_a, expected_precision) in
        [(revert(), 700, 1), (word(70_025), 70_025, 100)]
    {
        let result = decode(
            &seed,
            &[
                word(1_000_000),
                word(2_000_000),
                revert(),
                revert(),
                revert(),
                revert(),
                revert(),
                word(4_000_000),
                revert(),
                word(5_000_000_000),
                word(700),
                a_precise,
                word(1_000_000_000_000_000_000),
            ],
            ADMISSION,
        )
        .unwrap();
        let HydratedPoolData::CurveNg {
            flavor,
            a_precision,
            initial_a,
            future_a,
            ref stored_rates,
            ..
        } = result
        else {
            panic!("expected Curve StableSwap");
        };
        assert_eq!(flavor, CurveStableFlavor::V1Plain);
        assert_eq!(a_precision, expected_precision);
        assert_eq!([initial_a, future_a], [expected_a; 2]);
        assert_eq!(
            stored_rates.as_slice(),
            [
                U256::from(10).pow(U256::from(18)),
                U256::from(10).pow(U256::from(30))
            ]
        );
        let meta = result.with_verified_wire(PoolVenueMeta {
            protocol_id: ProtocolId::CurveStableSwapNg,
            version: ProtocolVersion::V1,
            wire_abi: SwapWireAbi::CurveNgReceiver,
            venue_anchor: AddressBytes::from(POOL),
            base_gas_units: 0,
            per_step_gas_units: 0,
            singleton_group: 0,
        });
        assert_eq!(meta.wire_abi, SwapWireAbi::CurveV1Int128);
    }
}

#[test]
fn woofi_keeps_raw_price_decimals_limits_and_second_base() {
    let seed = PoolSeed::WooFi {
        address: POOL,
        base: T0,
        quote: T1,
        second_base: Some(T2),
        oracle: ORACLE,
    };
    let mut calls = Vec::new();
    append_pass1_calls(&seed, Chain::Base, ADMISSION.strictness, &mut calls).unwrap();
    assert_eq!(
        calls[2].call_data.as_ref(),
        pmm_ext::stateCall { base: T0 }.abi_encode()
    );
    assert_eq!(
        calls[6].call_data.as_ref(),
        pmm_ext::decimalsCall { base: T2 }.abi_encode()
    );
    let info = |reserve, fee, max_gamma, max_notional| {
        success(pmm_ext::tokenInfosCall::abi_encode_returns(
            &pmm_ext::tokenInfosReturn {
                reserve: Uint::<192, 3>::from(reserve),
                feeRate: fee,
                maxGamma: max_gamma,
                maxNotionalSwap: max_notional,
            },
        ))
    };
    let state = |price, spread, coeff| {
        success(pmm_ext::stateCall::abi_encode_returns(
            &pmm_ext::stateReturn {
                price,
                spread,
                coeff,
                woFeasible: true,
            },
        ))
    };
    let map: HashMap<_, _> = [(T0, TokenId(0)), (T1, TokenId(1)), (T2, TokenId(2))]
        .into_iter()
        .collect();
    let decoded = decode_pass1_pool(
        &seed,
        &[
            info(500u128, 0, 0, 0),
            info(100, 40, 10_000, 50_000),
            state(230_000_000, 7, 9),
            success(pmm_ext::decimalsCall::abi_encode_returns(&8)),
            info(200, 25, 20_000, 60_000),
            state(10_000_000_000, 11, 13),
            success(pmm_ext::decimalsCall::abi_encode_returns(&9)),
        ],
        TokenTables {
            map: &map,
            metas: &[],
        },
        ADMISSION,
        100,
    )
    .unwrap();
    let HydratedPoolData::ProactivePmm {
        tokens,
        guide_price_e18,
        oracle_decimals,
        fee_rate_e5,
        max_gamma_e18,
        max_notional_swap,
        woofi_second_base: Some(secondary),
        ..
    } = decoded
    else {
        panic!("expected two-base WooFi state")
    };
    assert_eq!(tokens, [TokenId(0), TokenId(1), TokenId(2)]);
    assert_eq!(guide_price_e18, U256::from(230_000_000));
    assert_eq!(
        (oracle_decimals, fee_rate_e5, max_gamma_e18),
        (8, 40, 10_000)
    );
    assert_eq!(max_notional_swap.to_u256(), U256::from(50_000));
    assert_eq!(
        (
            secondary.oracle_decimals,
            secondary.fee_rate_e5,
            secondary.max_gamma_e18
        ),
        (9, 25, 20_000)
    );
    assert_eq!(secondary.max_notional_swap.to_u256(), U256::from(60_000));
}

fn shifted_seed(flavor: ShiftedFlavor) -> PoolSeed {
    PoolSeed::ShiftedCp {
        address: POOL,
        token0: T0,
        token1: T1,
        flavor,
        fee_ppm_01: 0,
        fee_ppm_10: 0,
        expected_codehash: None,
    }
}

#[test]
fn fluid_resolver_reserves_use_native_abi() {
    let mut calls = Vec::new();
    let fluid = shifted_seed(ShiftedFlavor::FluidDex);
    append_pass1_calls(&fluid, Chain::Base, ADMISSION.strictness, &mut calls).unwrap();
    assert_eq!(calls.len(), 2);
    assert!(
        calls[0]
            .call_data
            .starts_with(&shifted_cp_ext::getPoolReservesAdjustedCall::SELECTOR)
    );
    let limit = |available: u64| shifted_cp_ext::FluidTokenLimit {
        available: U256::from(available),
        expandsTo: U256::from(available),
        expandDuration: U256::ZERO,
    };
    let fluid_result = success(
        shifted_cp_ext::getPoolReservesAdjustedCall::abi_encode_returns(
            &shifted_cp_ext::FluidPoolReserves {
                pool: POOL,
                token0: T0,
                token1: T1,
                fee: U256::from(100),
                centerPrice: U256::from(1),
                collateral: shifted_cp_ext::FluidCollateralReserves {
                    real0: U256::from(1_000_000_000_000u64),
                    real1: U256::from(2_000_000_000_000u64),
                    imaginary0: U256::from(3_000_000_000_000u64),
                    imaginary1: U256::from(4_000_000_000_000u64),
                },
                debt: shifted_cp_ext::FluidDebtReserves {
                    debt0: U256::from(1),
                    debt1: U256::from(1),
                    real0: U256::from(1_000_000_000_000u64),
                    real1: U256::from(1_000_000_000_000u64),
                    imaginary0: U256::from(2_000_000_000_000u64),
                    imaginary1: U256::from(2_000_000_000_000u64),
                },
                limits: shifted_cp_ext::FluidDexLimits {
                    withdrawable0: limit(100),
                    withdrawable1: limit(200),
                    borrowable0: limit(300),
                    borrowable1: limit(400),
                },
            },
        ),
    );
    let HydratedPoolData::ShiftedCp {
        real_r0,
        real_r1,
        fluid_curves: Some(curves),
        ..
    } = decode(
        &fluid,
        &[fluid_result, word(3 | (100 << 2) | (15 << 19))],
        ADMISSION,
    )
    .unwrap()
    else {
        panic!("expected Fluid state")
    };
    assert_eq!(real_r0, U256::from(2_000_000_000_000_000_000u128));
    assert_eq!(real_r1, U256::from(3_000_000));
    assert_eq!(curves.col_r1.to_u256(), U256::from(4_000_000_000_000u64));
    assert_eq!(curves.debt_r1.to_u256(), U256::from(2_000_000_000_000u64));
    assert_eq!(curves.col_max_out_1.to_u256(), U256::from(200_000_000u64));
    assert_eq!(curves.debt_max_out_1.to_u256(), U256::from(400_000_000u64));
    assert_eq!(curves.revenue_cut_percent, 15);
    assert!(decode(&fluid, &[revert()], ADMISSION).is_err());
}

#[test]
fn carbon_strategy_uses_native_orders() {
    let carbon = shifted_seed(ShiftedFlavor::CarbonAsym);
    let id = (U256::from(9) << 128usize) | U256::from(17);
    let order = |y, z, a| shifted_cp_ext::CarbonOrder {
        y,
        z,
        A: a,
        B: 1 << 46,
    };
    let strategy = |id| {
        success(shifted_cp_ext::strategiesByPairCall::abi_encode_returns(
            &vec![shifted_cp_ext::CarbonStrategy {
                id,
                owner: POOL,
                tokens: [T1, T0],
                orders: [order(300, 500, 1 << 46), order(100, 400, 0)],
            }],
        ))
    };
    let HydratedPoolData::ShiftedCp {
        real_r0,
        real_r1,
        strategy_id,
        carbon_orders: Some(orders),
        ..
    } = decode(&carbon, &[strategy(id), word(4_000)], ADMISSION).unwrap()
    else {
        panic!("expected Carbon state")
    };
    assert_eq!(strategy_id, id);
    assert_eq!([orders[0].a, orders[0].b], [0, 1 << 46]);
    assert_eq!([real_r0, real_r1], [U256::from(100), U256::from(300)]);
    assert!(decode(&carbon, &[strategy(U256::ZERO), word(4_000)], ADMISSION).is_err());
}

#[test]
fn convex_booster_preserves_nonzero_pid_and_checks_pool_info() {
    let seed = PoolSeed::ConvexBooster {
        booster: POOL,
        pid: 42,
        lp_token: T0,
        deposit_token: T1,
        underlying_curve_pool: T2,
    };
    assert_eq!(ArchivedPoolSeedPayload::from_seed(&seed).into_seed(), seed);
    let mut calls = Vec::new();
    append_pass1_calls(
        &seed,
        Chain::EthereumMainnet,
        ADMISSION.strictness,
        &mut calls,
    )
    .unwrap();
    assert_eq!(
        calls[0].call_data.as_ref(),
        convex_ext::poolInfoCall {
            pid: U256::from(42)
        }
        .abi_encode()
    );
    assert_eq!(
        calls[1].call_data.as_ref(),
        erc20_abi::totalSupplyCall {}.abi_encode()
    );
    let pool_info = |shutdown| {
        success(convex_ext::poolInfoCall::abi_encode_returns(
            &convex_ext::poolInfoReturn {
                lptoken: T0,
                token: T1,
                gauge: POOL,
                crvRewards: ORACLE,
                stash: Address::ZERO,
                shutdown,
            },
        ))
    };
    assert!(matches!(
        decode(&seed, &[pool_info(false), word(1000)], ADMISSION).unwrap(),
        HydratedPoolData::Erc4626 {
            mode: WrapperMode::ConvexCurveBooster,
            booster_pid: 42,
            underlying_curve_pool: T2,
            ..
        }
    ));
    assert!(decode(&seed, &[pool_info(true), word(1000)], ADMISSION).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "checks each singleton ABI and its persisted identity"
)]
fn native_singletons_preserve_curve_flavor_and_exact_keys() {
    let ambient = PoolSeed::Ambient {
        dex: POOL,
        query: ORACLE,
        base: T0,
        quote: T1,
        pool_idx: 420,
    };
    let decoded = decode(
        &ambient,
        &[
            success((1u128 << 64, 10u128, 20u128, 0u64, 0u64).abi_encode()),
            word(30),
            word(0),
            success(singleton_ext::queryPoolParamsCall::abi_encode_returns(
                &singleton_ext::queryPoolParamsReturn {
                    schema: 1,
                    feeRate: 700,
                    protocolTake: 41,
                    tickSize: 1,
                    jitThresh: 0,
                    knockoutBits: 0,
                    oracleFlags: 0,
                },
            )),
        ],
        ADMISSION,
    )
    .unwrap();
    let HydratedPoolData::Clmm { identity, .. } = decoded else {
        panic!("expected Ambient CLMM")
    };
    assert_eq!(identity.flavor, ClmmFlavor::AmbientL);
    assert_eq!(identity.ambient_liq, 10);
    assert_eq!(identity.protocol_take, 41);
    assert_eq!(identity.ambient_pool_idx, 420);
    assert_eq!(
        identity.pool_id,
        keccak256((T0, T1, U256::from(420)).abi_encode())
    );
    let ekubo = PoolSeed::Ekubo {
        core: POOL,
        token0: T0,
        token1: T1,
        fee: 0,
        tick_spacing: 100,
        extension: ORACLE,
    };
    let packed =
        (U256::from(50) << 128usize) | (U256::from(1) << 95usize) | (U256::from(1) << 62usize);
    let decoded = decode(&ekubo, &[success(packed.abi_encode())], ADMISSION).unwrap();
    let HydratedPoolData::Clmm {
        identity,
        liquidity,
        ..
    } = decoded
    else {
        panic!("expected Ekubo CLMM")
    };
    assert_eq!(identity.flavor, ClmmFlavor::EkuboQ128);
    assert_eq!(identity.ekubo_extension, ORACLE);
    assert_eq!(liquidity, 50);
    assert_ne!(identity.pool_id, B256::ZERO);

    let key = PancakeInfinityPoolKey {
        currency0: AddressBytes::from(T0),
        currency1: AddressBytes::from(T1),
        pool_manager: AddressBytes::from(POOL),
        fee: 500,
        parameters: B256Bytes::from(B256::from(U256::from(10) << 16usize)),
        ..PancakeInfinityPoolKey::default()
    };
    let cl = PoolSeed::PancakeInfinityCl { key };
    let bin = PoolSeed::PancakeInfinityBin { key, bin_window: 0 };
    let cl_result = decode(
        &cl,
        &[
            success(
                (
                    U256::from(1u128 << 96),
                    0i32,
                    (0xbb8u32 << 12) | 0x20,
                    500u32,
                )
                    .abi_encode(),
            ),
            word(100),
        ],
        ADMISSION,
    )
    .unwrap();
    let bin_result = decode(
        &bin,
        &[success(
            singleton_ext::infinity_bin::getSlot0Call::abi_encode_returns(
                &singleton_ext::infinity_bin::getSlot0Return {
                    activeId: Uint::<24, 1>::from(8_388_608),
                    protocolFee: Uint::<24, 1>::from((0xbb8u32 << 12) | 0x20),
                    lpFee: Uint::<24, 1>::from(500),
                },
            ),
        )],
        ADMISSION,
    )
    .unwrap();
    assert!(
        matches!(cl_result, HydratedPoolData::Clmm { identity, .. } if identity.infinity_key == Some(key) && identity.protocol_fees == [32, 3_000])
    );
    assert!(
        matches!(bin_result, HydratedPoolData::DiscreteBin { pancake_infinity_key: Some(actual), protocol_fees: [32, 3_000], .. } if actual == key)
    );
    for seed in [ambient, ekubo, cl, bin] {
        assert_eq!(ArchivedPoolSeedPayload::from_seed(&seed).into_seed(), seed);
    }
}

#[test]
fn an_unprovenanced_v2_seed_has_no_brand() {
    let seed = PoolSeed::UniV2 {
        address: POOL,
        token0: T0,
        token1: T1,
        fee_bps: 30,
        gas_overhead: 80_000,
        expected_codehash: None,
    };
    assert_eq!(
        resolve_pool_venue_meta(Chain::EthereumMainnet, &seed, None),
        None
    );
}

#[test]
fn cow_bpool_requires_finalization_and_native_balances_weights_and_fee() {
    let seed = PoolSeed::CowBPool {
        address: POOL,
        tokens: vec![T0, T1],
    };
    let mut calls = Vec::new();
    append_pass1_calls(&seed, Chain::Base, ADMISSION.strictness, &mut calls).unwrap();
    assert_eq!(calls.len(), 7);
    assert_eq!(
        calls[0].call_data.as_ref(),
        super::balancer_ext::isFinalizedCall {}.abi_encode()
    );
    let mut results = [
        success(true.abi_encode()),
        success(vec![T0, T1].abi_encode()),
        word(3_000_000_000_000_000),
        word(1_000_000),
        word(500_000_000_000_000_000),
        word(2_000_000),
        word(500_000_000_000_000_000),
    ];
    let data = decode(&seed, &results, ADMISSION).unwrap();
    assert!(matches!(data, HydratedPoolData::Balancer {
        flavor: hpm_pool_state::BalancerFlavor::CowBPool, swap_fee_wad: 3_000_000_000_000_000,
        balances, ..
    } if balances == [U256::from(1_000_000), U256::from(2_000_000)]));
    results[0] = success(false.abi_encode());
    assert!(decode(&seed, &results, ADMISSION).is_err());
    let archived = ArchivedPoolSeedPayload::from_seed(&seed).into_seed();
    assert!(matches!(archived, PoolSeed::CowBPool { address: POOL, .. }));
}

#[test]
fn composable_stable_removes_phantom_bpt_from_balances_and_scale() {
    let seed = PoolSeed::Balancer {
        address: POOL,
        vault_binding: super::BalancerVaultBinding::V2 {
            vault: ORACLE,
            pool_id: B256::ZERO,
        },
        tokens: vec![T0, T1],
        expected_codehash: None,
    };
    let wad = U256::from(1_000_000_000_000_000_000_u128);
    let results = [
        success(
            (
                vec![T0, POOL, T1],
                vec![U256::from(20), U256::MAX, U256::from(30)],
                U256::ZERO,
            )
                .abi_encode_params(),
        ),
        revert(),
        success(vec![wad, U256::ZERO, wad * U256::from(10)].abi_encode()),
        word(1_000_000_000_000_000),
        success((U256::from(100_000), false, U256::from(1_000)).abi_encode()),
    ];
    let data = decode(&seed, &results, ADMISSION).unwrap();
    assert!(matches!(data, HydratedPoolData::Balancer {
        flavor: hpm_pool_state::BalancerFlavor::Stable, balances, scaling_factors, tokens, ..
    } if balances == [U256::from(20), U256::from(30)] && scaling_factors == [wad, wad * U256::from(10)] && tokens.len() == 2));
}

#[test]
fn convex_sidechain_pool_info_uses_reward_receipt() {
    let state = success((T0, POOL, T1, false, ORACLE).abi_encode());
    let seed = PoolSeed::ConvexBooster {
        booster: POOL,
        pid: 19,
        lp_token: T0,
        deposit_token: T1,
        underlying_curve_pool: ORACLE,
    };
    let data = decode(&seed, &[state, word(15_000)], ADMISSION).unwrap();
    assert!(matches!(data, HydratedPoolData::Erc4626 {
        mode: WrapperMode::ConvexCurveBooster, booster_pid: 19, total_supply, ..
    } if total_supply == U256::from(15_000)));
    let shutdown = success((T0, POOL, T1, true, ORACLE).abi_encode());
    assert!(decode(&seed, &[shutdown, word(15_000)], ADMISSION).is_err());
}

#[test]
fn native_v2_camelot_and_fraxswap_use_distinct_abi_and_fee_units() {
    use crate::abi_ext::specialized_v2;
    let seed = PoolSeed::UniV2 {
        address: POOL,
        token0: T0,
        token1: T1,
        fee_bps: 30,
        gas_overhead: 100_000,
        expected_codehash: None,
    };
    let map = HashMap::from([(T0, TokenId(0)), (T1, TokenId(1))]);
    let tables = TokenTables {
        map: &map,
        metas: &[],
    };
    let mut calls = Vec::new();
    assert!(super::native::append_pool_calls(
        &seed,
        Some(ProtocolId::Fraxswap),
        912,
        &mut calls
    ));
    assert_eq!(
        calls[2].call_data.as_ref(),
        shifted_cp_ext::getReserveAfterTwammCall {
            blockTimestamp: U256::from(912),
        }
        .abi_encode()
    );
    assert_eq!(
        calls[3].call_data.as_ref(),
        specialized_v2::feeCall {}.abi_encode()
    );
    let frax = super::native::decode_pool(
        &seed,
        Some(ProtocolId::Fraxswap),
        &[
            success(T0.abi_encode()),
            success(T1.abi_encode()),
            success((1_003u128, 2_005u128, U256::from(910), 9u128, 11u128).abi_encode()),
            word(9_977),
        ],
        tables,
        ADMISSION,
    )
    .unwrap();
    assert!(matches!(
        frax,
        HydratedPoolData::UniV2 {
            flavor: hpm_pool_state::UniV2Flavor::FraxswapTwamm,
            reserve0: 1_003,
            reserve1: 2_005,
            fees: [2_300, 2_300],
            fee_bps: 23,
            ..
        }
    ));
    let mut camelot_results = [
        success(T0.abi_encode()),
        success(T1.abi_encode()),
        success((1_003u128, 2_005u128, 1u32).abi_encode()),
        success(false.abi_encode()),
        word(250),
        word(360),
    ];
    let camelot = super::native::decode_pool(
        &seed,
        Some(ProtocolId::CamelotV2),
        &camelot_results,
        tables,
        ADMISSION,
    )
    .unwrap();
    assert!(matches!(
        camelot,
        HydratedPoolData::UniV2 {
            flavor: hpm_pool_state::UniV2Flavor::AsymmetricFee,
            fees: [2_500, 3_600],
            ..
        }
    ));
    camelot_results[3] = success(true.abi_encode());
    let stable = super::native::decode_pool(
        &seed,
        Some(ProtocolId::CamelotV2),
        &camelot_results,
        tables,
        ADMISSION,
    )
    .unwrap();
    assert!(matches!(
        stable,
        HydratedPoolData::UniV2 {
            flavor: hpm_pool_state::UniV2Flavor::AsymmetricFee,
            curve_supported: false,
            ..
        }
    ));
}

#[test]
fn algebra_global_state_preserves_directional_fees_and_integral_layout() {
    let price = U256::from(1u128 << 96);
    let directional = (price, -3i32, 315u16, 709u16, 0u16, 0u16, 0u16, true).abi_encode();
    assert_eq!(
        super::native::algebra_state(&directional).unwrap(),
        (price, -3, [315, 709])
    );
    let integral = (price, 4i32, 1233u16, 0u16, 0u16, true).abi_encode();
    assert_eq!(
        super::native::algebra_state(&integral).unwrap(),
        (price, 4, [1233; 2])
    );
    let locked = (price, 4i32, 1233u16, 0u16, 0u16, false).abi_encode();
    assert!(super::native::algebra_state(&locked).is_err());
}

#[test]
fn smardex_retains_fictitious_reserves_below_real_inventory() {
    let seed = shifted_seed(ShiftedFlavor::SmardexFictitious);
    let wide_reserve = U256::from_limbs([10_000, 0, 1, 0]);
    for (pair_fees, legacy_fees, expected_fee) in [
        (success((150u128, 10u128).abi_encode()), revert(), 160),
        (
            revert(),
            success((wide_reserve, U256::ONE).abi_encode()),
            700,
        ),
    ] {
        let data = decode(
            &seed,
            &[
                success((wide_reserve, U256::from(20_000)).abi_encode()),
                success((U256::from(7_000), U256::from(23_000)).abi_encode()),
                pair_fees,
                legacy_fees,
            ],
            ADMISSION,
        )
        .unwrap();
        assert!(matches!(data, HydratedPoolData::ShiftedCp {
            real_r0, fee_ppm_01, fee_ppm_10, smardex_fictitious: Some([first, second]), ..
        } if real_r0 == wide_reserve && fee_ppm_01 == expected_fee && fee_ppm_10 == expected_fee
            && first.to_u256() == U256::from(7_000) && second.to_u256() == U256::from(23_000)));
    }
}

#[test]
fn carbon_keeps_multiple_independent_strategy_rows() {
    let order = |inventory| shifted_cp_ext::CarbonOrder {
        y: inventory,
        z: 40,
        A: 0,
        B: 1,
    };
    let strategy = |id, inventory| shifted_cp_ext::CarbonStrategy {
        id: U256::from(id),
        owner: ORACLE,
        tokens: [T0, T1],
        orders: [order(inventory), order(0)],
    };
    let results = [
        success(vec![strategy(1u8, 10), strategy(2u8, 20), strategy(3u8, 0)].abi_encode()),
        word(100),
    ];
    let rows = super::carbon_candidates(&results, [T0, T1]).unwrap();
    let ids: Vec<_> = rows
        .iter()
        .map(|row| {
            let result = decode(&shifted_seed(ShiftedFlavor::CarbonAsym), row, ADMISSION).unwrap();
            let HydratedPoolData::ShiftedCp { strategy_id, .. } = result else {
                panic!("missing Carbon row")
            };
            strategy_id
        })
        .collect();
    assert_eq!(ids, [U256::from(2), U256::from(1)]);
}

#[test]
fn vault_spread_rejects_variable_fee_or_missing_preview() {
    let mut results = [
        word(100_000),
        word(99_850),
        word(200_000),
        word(199_000),
        word(1_000_000),
        word(998_500),
        word(2_000_000),
        word(1_990_000),
    ];
    assert_eq!(
        super::native::decode_vault_spreads(&results).unwrap(),
        [15, 50]
    );
    results[5] = word(991_500);
    assert!(super::native::decode_vault_spreads(&results).is_err());
    results[5] = revert();
    assert!(super::native::decode_vault_spreads(&results).is_err());
}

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

#[cfg(test)]
mod parallel_hydration_regression_tests {
    use std::collections::{BTreeMap, HashMap};
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use alloy_primitives::{
        Address, B256, Bytes as AlloyBytes, I256, Signed, U256, Uint, address, keccak256,
    };
    use alloy_sol_types::{SolCall, SolValue};
    use hpm_domain::{Chain, ProtocolId, ProtocolVersion, SwapWireAbi};
    use hpm_pool_state::{
        AddressBytes, BinFlavor, CustodyKind, HookPolicy, PoolId, PoolKindTag, PoolVenueMeta,
        ShiftedFlavor, TickWordCoverage, TokenFlags, UniV4PoolKey,
    };
    use hpm_protocols::abi::{
        erc20 as erc20_abi, uniswap_v3 as uni_v3_abi, uniswap_v4 as uni_v4_abi,
    };
    use hpm_protocols::amm_registry::venues_for_pool_kind;
    use hpm_rpc::multicall::{Result3, aggregate3Call};
    use hpm_rpc::{
        ErpcClient, ErpcConfig, ErpcEndpointPolicy, MULTICALL3_ADDRESS, PathValidationMode,
        SnapshotHeader,
    };
    use parking_lot::RwLock;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    use crate::abi_ext::{
        balancer_ext, curve_legacy, curve_ng_ext, discrete_bin_ext, shifted_cp_ext, slipstream_ext,
        univ3_ext,
    };
    use crate::hydration::{
        BalancerVaultBinding, BytecodeCheckPolicy, HubTokenClass, HydrationConfig,
        HydrationRequest, HydrationStrictness, LazyPageCache, PoolFeeCapKey, PoolSeed,
        TickHydrationMode, TokenSeed, compute_univ4_pool_id, curve, fee_caps_from_keys,
        hydrate_candidate_pages, hydrate_pool_snapshot_with_store, native,
        singleton::ekubo_pool_key,
    };

    const WETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
    const USDC: Address = address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    const BNT: Address = address!("1F573D6Fb3F13d689FF844B4cE37794d79a7FF1C");
    const BANCOR_NET: Address = address!("eEF417e1D5CC832e619ae18D2F140De2999dD4fB");
    const TEST_TS: u64 = 1_795_000_000;
    const CODE: [u8; 6] = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];

    fn make_header(block_number: u64, salt: &[u8]) -> SnapshotHeader {
        SnapshotHeader {
            chain: Chain::EthereumMainnet,
            block_number,
            block_hash: keccak256(salt),
            parent_hash: B256::repeat_byte(0x09),
            state_root: B256::repeat_byte(0x22),
            timestamp: TEST_TS,
            base_fee_per_gas: 1_000_000,
            excess_blob_gas: None,
            prevrandao: None,
        }
    }

    fn ekubo_sload_call(slot: B256) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        out.extend([0x38, 0x0e, 0xb4, 0xe0]);
        out.extend(slot.as_slice());
        out
    }

    fn ekubo_bitmap_slot(id: B256, word: i32) -> B256 {
        let root = keccak256((id, U256::from(7)).abi_encode());
        keccak256((U256::from(word.unsigned_abs()), root).abi_encode())
    }

    fn ekubo_tick_slot(id: B256, tick: i32) -> B256 {
        let root = keccak256((id, U256::from(5)).abi_encode());
        keccak256((I256::unchecked_from(tick), root).abi_encode())
    }

    fn encode_ekubo_tick_word(net: i128, gross: u128) -> Vec<u8> {
        let mut raw = [0u8; 32];
        raw[..16].copy_from_slice(&gross.to_be_bytes());
        raw[16..].copy_from_slice(&net.to_be_bytes());
        raw.to_vec()
    }

    type AnswerMap = HashMap<(Address, Vec<u8>), Vec<u8>>;
    type SelectorAnswerMap = HashMap<(Address, [u8; 4]), Vec<u8>>;

    struct ConcurrencyMockRpc {
        header: RwLock<SnapshotHeader>,
        reorg_hash: B256,
        reorg_active: AtomicBool,
        overlap_gate_target: AtomicUsize,
        overlap_gate_notify: Notify,
        header_reads: AtomicUsize,
        multicall_chunks: AtomicUsize,
        multicall_subcalls: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        answers: RwLock<AnswerMap>,
        selector_answers: RwLock<SelectorAnswerMap>,
        codes: RwLock<HashMap<Address, Vec<u8>>>,
        target_calls: RwLock<HashMap<Address, usize>>,
    }

    impl ConcurrencyMockRpc {
        fn new(header: SnapshotHeader) -> Self {
            Self {
                header: RwLock::new(header),
                reorg_hash: keccak256(b"reorged-canonical-head"),
                reorg_active: AtomicBool::new(false),
                overlap_gate_target: AtomicUsize::new(0),
                overlap_gate_notify: Notify::new(),
                header_reads: AtomicUsize::new(0),
                multicall_chunks: AtomicUsize::new(0),
                multicall_subcalls: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                answers: RwLock::new(HashMap::new()),
                selector_answers: RwLock::new(HashMap::new()),
                codes: RwLock::new(HashMap::new()),
                target_calls: RwLock::new(HashMap::new()),
            }
        }

        fn set_canonical_header(&self, header: SnapshotHeader) {
            *self.header.write() = header;
        }

        fn set_code(&self, target: Address, bytecode: Vec<u8>) {
            self.codes.write().insert(target, bytecode);
        }

        fn target_call_count(&self, target: Address) -> usize {
            self.target_calls
                .read()
                .get(&target)
                .copied()
                .unwrap_or_default()
        }

        fn reset_counts(&self) {
            self.header_reads.store(0, Ordering::SeqCst);
            self.multicall_chunks.store(0, Ordering::SeqCst);
            self.multicall_subcalls.store(0, Ordering::SeqCst);
            self.max_in_flight.store(0, Ordering::SeqCst);
            self.target_calls.write().clear();
        }

        fn answer(&self, target: Address, calldata: Vec<u8>, ret: Vec<u8>) {
            self.answers.write().insert((target, calldata), ret);
        }

        fn remove_answer(&self, target: Address, calldata: &[u8]) {
            self.answers.write().remove(&(target, calldata.to_vec()));
        }

        fn answer_selector(&self, target: Address, sel: [u8; 4], ret: Vec<u8>) {
            self.selector_answers.write().insert((target, sel), ret);
        }

        fn resolve(&self, target: Address, calldata: &[u8]) -> Result3 {
            *self.target_calls.write().entry(target).or_insert(0) += 1;
            if let Some(d) = self.answers.read().get(&(target, calldata.to_vec())) {
                return Result3 {
                    success: true,
                    returnData: AlloyBytes::from(d.clone()),
                };
            }
            if calldata.len() >= 4 {
                let mut sel = [0u8; 4];
                sel.copy_from_slice(&calldata[..4]);
                if let Some(d) = self.selector_answers.read().get(&(target, sel)) {
                    return Result3 {
                        success: true,
                        returnData: AlloyBytes::from(d.clone()),
                    };
                }
            }
            Result3 {
                success: false,
                returnData: AlloyBytes::new(),
            }
        }

        fn respond(&self, method: &str, params: &[Value]) -> Option<Value> {
            match method {
                "eth_getBlockByNumber" => {
                    self.header_reads.fetch_add(1, Ordering::SeqCst);
                    let hdr = *self.header.read();
                    let hash = if self.reorg_active.load(Ordering::SeqCst) {
                        self.reorg_hash
                    } else {
                        hdr.block_hash
                    };
                    Some(json!({
                        "number": format!("{:#x}", hdr.block_number),
                        "hash": format!("{:#x}", hash),
                        "parentHash": format!("{:#x}", hdr.parent_hash),
                        "nonce": "0x0000000000000000",
                        "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
                        "logsBloom": format!("0x{}", "00".repeat(256)),
                        "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "stateRoot": format!("{:#x}", hdr.state_root),
                        "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
                        "miner": "0x0000000000000000000000000000000000000000",
                        "mixHash": "0x4444444444444444444444444444444444444444444444444444444444444444",
                        "difficulty": "0x0",
                        "extraData": "0x",
                        "gasLimit": "0x1c9c380",
                        "gasUsed": "0x0",
                        "timestamp": format!("{:#x}", hdr.timestamp),
                        "baseFeePerGas": format!("{:#x}", hdr.base_fee_per_gas),
                        "transactions": [],
                        "uncles": []
                    }))
                }
                "eth_getCode" => {
                    let addr = params
                        .first()
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<Address>().ok());
                    let bytes = addr
                        .and_then(|a| self.codes.read().get(&a).cloned())
                        .unwrap_or_else(|| CODE.to_vec());
                    Some(json!(AlloyBytes::from(bytes)))
                }
                "eth_call" => {
                    let tx = params.first()?;
                    let to: Address = tx.get("to").and_then(Value::as_str)?.parse().ok()?;
                    let input: AlloyBytes = tx
                        .get("input")
                        .or_else(|| tx.get("data"))?
                        .as_str()?
                        .parse()
                        .ok()?;
                    if to == MULTICALL3_ADDRESS {
                        self.multicall_chunks.fetch_add(1, Ordering::SeqCst);
                        let calls = aggregate3Call::abi_decode(&input).ok()?.calls;
                        self.multicall_subcalls
                            .fetch_add(calls.len(), Ordering::SeqCst);
                        let res: Vec<Result3> = calls
                            .iter()
                            .map(|c| self.resolve(c.target, c.callData.as_ref()))
                            .collect();
                        Some(json!(AlloyBytes::from(aggregate3Call::abi_encode_returns(
                            &res
                        ))))
                    } else {
                        let r = self.resolve(to, input.as_ref());
                        r.success.then(|| json!(r.returnData))
                    }
                }
                _ => None,
            }
        }
    }

    fn respond_jsonrpc(rpc: &ConcurrencyMockRpc, body: &[u8]) -> Value {
        let respond_one = |call: &Value| -> Value {
            let method = call.get("method").and_then(Value::as_str).unwrap_or("");
            let params = call
                .get("params")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let id = call.get("id").cloned().unwrap_or_else(|| json!(1));
            rpc.respond(method, params).map_or_else(
                || {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": "not mocked" }
                    })
                },
                |result| json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            )
        };
        let parsed: Value = serde_json::from_slice(body).unwrap();
        match &parsed {
            Value::Array(items) => Value::Array(items.iter().map(respond_one).collect()),
            single => respond_one(single),
        }
    }

    async fn serve_mock(rpc: Arc<ConcurrencyMockRpc>) -> ErpcClient {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let rpc = Arc::clone(&rpc);
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(8192);
                    let mut tmp = [0u8; 4096];
                    loop {
                        let body = loop {
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head_end = pos + 4;
                                let head_str = String::from_utf8_lossy(&buf[..pos]);
                                let content_len: usize = head_str
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= head_end + content_len {
                                    let body = buf[head_end..head_end + content_len].to_vec();
                                    buf.drain(..head_end + content_len);
                                    break body;
                                }
                            }
                            match stream.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        };
                        let cur = rpc.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        let prev_max = rpc.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                        let target = rpc.overlap_gate_target.load(Ordering::SeqCst);
                        if target > 0 {
                            if prev_max.max(cur) >= target {
                                rpc.overlap_gate_notify.notify_waiters();
                            } else {
                                let mut notified = pin!(rpc.overlap_gate_notify.notified());
                                notified.as_mut().enable();
                                if rpc.max_in_flight.load(Ordering::SeqCst) < target {
                                    let _ =
                                        tokio::time::timeout(Duration::from_millis(200), notified)
                                            .await;
                                }
                            }
                        }
                        let resp_body = respond_jsonrpc(&rpc, &body);
                        rpc.in_flight.fetch_sub(1, Ordering::SeqCst);
                        let payload = serde_json::to_vec(&resp_body).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n",
                            payload.len()
                        );
                        let mut resp = Vec::with_capacity(header.len() + payload.len());
                        resp.extend_from_slice(header.as_bytes());
                        resp.extend_from_slice(&payload);
                        if stream.write_all(&resp).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let url = url::Url::parse(&format!(
            "http://127.0.0.1:{port}/main/evm/{}",
            Chain::EthereumMainnet.chain_id().0
        ))
        .unwrap();
        let cfg = ErpcConfig::from_endpoints(
            BTreeMap::from([(Chain::EthereumMainnet, url)]),
            ErpcEndpointPolicy::LoopbackOrClusterInternal,
            PathValidationMode::RequireErpcChainPath,
        )
        .unwrap();
        ErpcClient::new(cfg).unwrap()
    }

    fn test_tokens(extra: &[Address]) -> Vec<TokenSeed> {
        let mut out = vec![
            TokenSeed {
                address: WETH,
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 2_500_000_000_000_000_000_000,
                hub_class: HubTokenClass::Hub,
            },
            TokenSeed {
                address: USDC,
                decimals: 6,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
                hub_class: HubTokenClass::Hub,
            },
            TokenSeed {
                address: BNT,
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
                hub_class: HubTokenClass::Standard,
            },
        ];
        for &a in extra {
            out.push(TokenSeed {
                address: a,
                decimals: 18,
                flags: TokenFlags::NONE,
                custody_kind: CustodyKind::FungibleErc20,
                base_price_hint_e18: 1_000_000_000_000_000_000,
                hub_class: HubTokenClass::Standard,
            });
        }
        out
    }

    #[expect(
        clippy::too_many_lines,
        reason = "wires 4-family candidate RPC fixtures (Ekubo, UniV3, AeroCl, DiscreteBin)"
    )]
    fn seed_candidate_rpc(
        rpc: &ConcurrencyMockRpc,
        ekubo_core: Address,
        p_v3: Address,
        p_cl: Address,
        p_bin: Address,
    ) -> (Vec<PoolSeed>, BTreeMap<Address, u32>) {
        let ekubo_packed = (U256::from(100_000u128) << 128usize)
            | (U256::from(1u8) << 95usize)
            | (U256::from(1u8) << 62usize);
        let ekubo_fee = 1_234u64;
        let ekubo_spacing = 60u32;
        let ek_id = ekubo_pool_key(WETH, USDC, ekubo_fee, ekubo_spacing, Address::ZERO);
        let state_slot = keccak256((ek_id, U256::from(2)).abi_encode());
        rpc.answer_selector(
            ekubo_core,
            [0x38, 0x0e, 0xb4, 0xe0],
            U256::ZERO.abi_encode(),
        );
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(state_slot),
            ekubo_packed.abi_encode(),
        );
        let offset = hpm_protocols::math::clmm::EKUBO_BITMAP_OFFSET;
        let ek_word = offset.div_euclid(256);
        let ek_bit0 = usize::try_from(offset.rem_euclid(256)).unwrap();
        let ek_bm = (U256::from(1u8) << ek_bit0) | (U256::from(1u8) << (ek_bit0 + 1));
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(ekubo_bitmap_slot(ek_id, ek_word)),
            ek_bm.abi_encode(),
        );
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(ekubo_tick_slot(ek_id, 0)),
            encode_ekubo_tick_word(50_000, 50_000),
        );
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(ekubo_tick_slot(ek_id, 60)),
            encode_ekubo_tick_word(-50_000, 50_000),
        );

        let sqrt_p = Uint::<160, 3>::from(1u128 << 96);
        let v3_slot0 = uni_v3_abi::slot0Call::abi_encode_returns(&uni_v3_abi::slot0Return {
            sqrtPriceX96: sqrt_p,
            tick: Signed::<24, 1>::ZERO,
            observationIndex: 0,
            observationCardinality: 1,
            observationCardinalityNext: 1,
            feeProtocol: 0,
            unlocked: true,
        });
        let cl_slot0 =
            slipstream_ext::slot0Call::abi_encode_returns(&slipstream_ext::slot0Return {
                sqrtPriceX96: sqrt_p,
                tick: Signed::<24, 1>::ZERO,
                observationIndex: 0,
                observationCardinality: 1,
                observationCardinalityNext: 1,
                unlocked: true,
            });
        let tick_pos = univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 100_000,
            liquidityNet: 100_000,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        });
        let tick_neg = univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 100_000,
            liquidityNet: -100_000,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        });

        rpc.answer(p_v3, uni_v3_abi::slot0Call {}.abi_encode(), v3_slot0);
        rpc.answer(
            p_v3,
            univ3_ext::liquidityCall {}.abi_encode(),
            1_000_000u128.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::feeCall {}.abi_encode(),
            500u32.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            Signed::<24, 1>::try_from(10i32).unwrap().abi_encode(),
        );
        rpc.answer_selector(
            p_v3,
            univ3_ext::tickBitmapCall::SELECTOR,
            U256::ZERO.abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
            U256::from(0b11u64).abi_encode(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::ZERO,
            }
            .abi_encode(),
            tick_pos.clone(),
        );
        rpc.answer(
            p_v3,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(10i32).unwrap(),
            }
            .abi_encode(),
            tick_neg.clone(),
        );

        rpc.answer(p_cl, slipstream_ext::slot0Call {}.abi_encode(), cl_slot0);
        rpc.answer(
            p_cl,
            univ3_ext::liquidityCall {}.abi_encode(),
            1_000_000u128.abi_encode(),
        );
        rpc.answer(
            p_cl,
            univ3_ext::feeCall {}.abi_encode(),
            400u32.abi_encode(),
        );
        rpc.answer(
            p_cl,
            univ3_ext::tickSpacingCall {}.abi_encode(),
            Signed::<24, 1>::try_from(50i32).unwrap().abi_encode(),
        );
        rpc.answer_selector(
            p_cl,
            univ3_ext::tickBitmapCall::SELECTOR,
            U256::ZERO.abi_encode(),
        );
        rpc.answer(
            p_cl,
            univ3_ext::tickBitmapCall { wordPosition: 0 }.abi_encode(),
            U256::from(0b11u64).abi_encode(),
        );
        rpc.answer(
            p_cl,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::ZERO,
            }
            .abi_encode(),
            tick_pos,
        );
        rpc.answer(
            p_cl,
            univ3_ext::ticksCall {
                tick: Signed::<24, 1>::try_from(50i32).unwrap(),
            }
            .abi_encode(),
            tick_neg,
        );

        let active_id = 8_388_608u32;
        rpc.answer(
            p_bin,
            discrete_bin_ext::getActiveIdCall {}.abi_encode(),
            Uint::<24, 1>::from(active_id).abi_encode(),
        );
        rpc.answer(
            p_bin,
            discrete_bin_ext::getBinStepCall {}.abi_encode(),
            10u16.abi_encode(),
        );
        rpc.answer(
            p_bin,
            discrete_bin_ext::getStaticFeeParametersCall {}.abi_encode(),
            discrete_bin_ext::getStaticFeeParametersCall::abi_encode_returns(
                &discrete_bin_ext::getStaticFeeParametersReturn {
                    baseFactor: 5_000,
                    filterPeriod: 30,
                    decayPeriod: 600,
                    reductionFactor: 5_000,
                    variableFeeControl: Uint::<24, 1>::from(5_000u32),
                    protocolShare: 1_000,
                    maxVolatilityAccumulator: Uint::<24, 1>::from(350_000u32),
                },
            ),
        );
        rpc.answer(
            p_bin,
            discrete_bin_ext::getVariableFeeParametersCall {}.abi_encode(),
            discrete_bin_ext::getVariableFeeParametersCall::abi_encode_returns(
                &discrete_bin_ext::getVariableFeeParametersReturn {
                    volatilityAccumulator: Uint::<24, 1>::ZERO,
                    volatilityReference: Uint::<24, 1>::ZERO,
                    idReference: Uint::<24, 1>::from(active_id),
                    timeOfLastUpdate: Uint::<40, 1>::from(TEST_TS),
                },
            ),
        );
        rpc.answer_selector(
            p_bin,
            discrete_bin_ext::getBinCall::SELECTOR,
            discrete_bin_ext::getBinCall::abi_encode_returns(&discrete_bin_ext::getBinReturn {
                binReserveX: 500_000,
                binReserveY: 500_000,
            }),
        );

        let ek_seed = PoolSeed::Ekubo {
            core: ekubo_core,
            token0: WETH,
            token1: USDC,
            fee: ekubo_fee,
            tick_spacing: ekubo_spacing,
            extension: Address::ZERO,
        };
        let caps = BTreeMap::from([
            (ek_seed.fee_cap_key().unwrap(), 50_000),
            (PoolFeeCapKey::Contract(p_v3), 5_000),
            (PoolFeeCapKey::Contract(p_cl), 5_000),
            (PoolFeeCapKey::Contract(p_bin), 50_000),
        ]);
        let seeds = vec![
            ek_seed,
            PoolSeed::UniV3 {
                address: p_v3,
                token0: WETH,
                token1: USDC,
                fee_ppm: 500,
                tick_spacing: 10,
                tick_window_words: 2,
                expected_codehash: None,
            },
            PoolSeed::AeroCl {
                address: p_cl,
                token0: WETH,
                token1: USDC,
                fee_ppm: 400,
                tick_spacing: 50,
                tick_window_words: 2,
                expected_codehash: None,
            },
            PoolSeed::DiscreteBin {
                address: p_bin,
                token0: WETH,
                token1: USDC,
                flavor: BinFlavor::LiquidityBook,
                bin_step: 10,
                pool_key_id: B256::ZERO,
                bin_window: 2,
                expected_codehash: None,
            },
        ];
        (seeds, fee_caps_from_keys(&caps))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies cold parallel waterfall, warm 0-RPC fast path, and fail-closed reorg rejection end to end"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn candidate_pages_warm_hit_fast_path_parallel_cold_waterfall_and_reorg_fail_closed() {
        let hdr = make_header(23_000_001, b"cand-parallel-reorg");
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let ekubo_core = address!("9100000000000000000000000000000000000001");
        let p_v3 = address!("9100000000000000000000000000000000000002");
        let p_cl = address!("9100000000000000000000000000000000000003");
        let p_bin = address!("9100000000000000000000000000000000000004");
        let (seeds, fee_caps) = seed_candidate_rpc(&rpc, ekubo_core, p_v3, p_cl, p_bin);
        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HeaderOnly,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let tier1 = hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
            .await
            .unwrap();
        assert_eq!(tier1.hydrated_pools, 4);
        let base_snap = Arc::unwrap_or_clone(tier1.snapshot);
        let cands = [PoolId(0), PoolId(1), PoolId(2), PoolId(3)];

        // 1. Cold miss: verify parallel execution across Ekubo || CLMM || DiscreteBin || canonicality.
        rpc.overlap_gate_target.store(3, Ordering::SeqCst);
        rpc.reset_counts();
        let cache = LazyPageCache::new();
        let mut parallel_snap = base_snap.clone();
        let t0 = Instant::now();
        let cold_rep =
            hydrate_candidate_pages(&client, &hdr, &mut parallel_snap, &cands, &cache, 2, 2)
                .await
                .unwrap();
        let cold_elapsed = t0.elapsed();
        assert_eq!(cold_rep.cache_hits, 0);
        assert_eq!(cold_rep.hydrated_clmm_pools, 3);
        assert_eq!(cold_rep.hydrated_bin_pools, 1);
        // 2 Ekubo + 1 Bin + 5 CLMM (TickLens probe falls back on this mock to bitmap+ticks alongside direct AeroCL).
        assert_eq!(cold_rep.rpc_multicalls, 8);
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 1);
        assert!(
            rpc.max_in_flight.load(Ordering::SeqCst) >= 3,
            "expected concurrent Ekubo || CLMM || DiscreteBin || canonicality requests, saw max_in_flight={}",
            rpc.max_in_flight.load(Ordering::SeqCst)
        );
        assert!(
            cold_elapsed < Duration::from_millis(200),
            "expected ~2 RTTs (~80ms) vs serial 6 RTTs (240ms), got {cold_elapsed:?}"
        );

        // Bit-exact parity against hydrating each candidate pool one-by-one sequentially.
        rpc.overlap_gate_target.store(0, Ordering::SeqCst);
        let seq_cache = LazyPageCache::new();
        let mut seq_snap = base_snap.clone();
        for &pid in &cands {
            hydrate_candidate_pages(&client, &hdr, &mut seq_snap, &[pid], &seq_cache, 2, 2)
                .await
                .unwrap();
        }
        assert_eq!(
            parallel_snap.to_rkyv_bytes().unwrap().as_slice(),
            seq_snap.to_rkyv_bytes().unwrap().as_slice(),
            "parallel cold candidate hydration must match sequential baseline bit-for-bit"
        );

        // 2. Snapshot-resident warm hit: 0 Multicall3 RPCs, live canonicality check preserved.
        rpc.reset_counts();
        let warm_rep =
            hydrate_candidate_pages(&client, &hdr, &mut parallel_snap, &cands, &cache, 2, 2)
                .await
                .unwrap();
        assert_eq!(warm_rep.cache_hits, 0);
        assert_eq!(warm_rep.hydrated_clmm_pools, 0);
        assert_eq!(warm_rep.hydrated_bin_pools, 0);
        assert_eq!(warm_rep.rpc_multicalls, 0);
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 1);
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 0);

        // 3. Reorg fail-closed on LazyPageCache hit: must error, evict cache, leave snapshot untouched.
        assert_eq!(cache.len(), 4);
        rpc.reorg_active.store(true, Ordering::SeqCst);
        let mut reorg_cache_snap = base_snap.clone();
        let reorg_cache_err =
            hydrate_candidate_pages(&client, &hdr, &mut reorg_cache_snap, &cands, &cache, 2, 2)
                .await
                .unwrap_err();
        assert!(
            matches!(
                reorg_cache_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == rpc.reorg_hash
            ),
            "reorged block must fail closed with ReorgDetected on LazyPageCache hit, got {reorg_cache_err:?}"
        );
        assert!(cache.is_empty(), "reorg must evict cached pages");
        assert_eq!(
            reorg_cache_snap.to_rkyv_bytes().unwrap().as_slice(),
            base_snap.to_rkyv_bytes().unwrap().as_slice(),
            "reorged LazyPageCache hit must not mutate snapshot"
        );

        // 4. Reorg fail-closed on Cold Miss with overlapped Multicall3 probes: discard all fetched pages.
        let cold_reorg_cache = LazyPageCache::new();
        let mut reorg_cold_snap = base_snap.clone();
        let reorg_cold_err = hydrate_candidate_pages(
            &client,
            &hdr,
            &mut reorg_cold_snap,
            &cands,
            &cold_reorg_cache,
            2,
            2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                reorg_cold_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == rpc.reorg_hash
            ),
            "reorged block must fail closed even when Multicall3 probes succeed concurrently, got {reorg_cold_err:?}"
        );
        assert!(
            cold_reorg_cache.is_empty(),
            "reorged cold miss must not populate cache"
        );
        assert_eq!(
            reorg_cold_snap.to_rkyv_bytes().unwrap().as_slice(),
            base_snap.to_rkyv_bytes().unwrap().as_slice(),
            "reorged cold miss must discard all overlapped Multicall3 results fail-closed"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "reproduces reorg on already-hydrated resident snapshot pages, cache invalidation, and cross-request tombstone rejection"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn candidate_pages_rejects_reorged_snapshot_resident_pages_and_tombstones_orphaned_block()
    {
        let hdr = make_header(23_000_005, b"cand-resident-reorg-p1");
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let ekubo_core = address!("9500000000000000000000000000000000000001");
        let p_v3 = address!("9500000000000000000000000000000000000002");
        let p_cl = address!("9500000000000000000000000000000000000003");
        let p_bin = address!("9500000000000000000000000000000000000004");
        let (seeds, fee_caps) = seed_candidate_rpc(&rpc, ekubo_core, p_v3, p_cl, p_bin);
        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HeaderOnly,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let base_snap = Arc::unwrap_or_clone(
            hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
                .await
                .unwrap()
                .snapshot,
        );
        let cands = [PoolId(0), PoolId(1), PoolId(2), PoolId(3)];

        // 1. Hydrate all candidate pages into `resident_snap` and `cache` at canonical block B.
        let cache = LazyPageCache::new();
        let mut resident_snap = base_snap.clone();
        let first =
            hydrate_candidate_pages(&client, &hdr, &mut resident_snap, &cands, &cache, 2, 2)
                .await
                .unwrap();
        assert_eq!(first.hydrated_clmm_pools, 3);
        assert_eq!(first.hydrated_bin_pools, 1);
        assert_eq!(cache.len(), 4);

        // 2. Reorg block B (`hash_a` -> `hash_b`) after candidate pages are already resident.
        rpc.reorg_active.store(true, Ordering::SeqCst);
        rpc.reset_counts();

        // 3. Re-calling `hydrate_candidate_pages` with already-hydrated `resident_snap` MUST
        //    fail closed with `ReorgDetected` and evict the orphaned entries from `cache`.
        let err = hydrate_candidate_pages(&client, &hdr, &mut resident_snap, &cands, &cache, 2, 2)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == rpc.reorg_hash
            ),
            "reorged resident snapshot must fail closed with ReorgDetected, got {err:?}"
        );
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 1);
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 0);
        assert!(
            cache.is_empty(),
            "reorg detection on resident snapshot must invalidate orphaned LazyPageCache entries"
        );

        // 4. Subsequent resident call on the same tombstoned cache fails closed immediately (0 RPCs).
        rpc.reset_counts();
        let mut resident_repeat = resident_snap.clone();
        let repeat_err =
            hydrate_candidate_pages(&client, &hdr, &mut resident_repeat, &cands, &cache, 2, 2)
                .await
                .unwrap_err();
        assert!(
            matches!(
                repeat_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == rpc.reorg_hash
            ),
            "tombstoned reorged block must fail closed immediately, got {repeat_err:?}"
        );
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 0);
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 0);

        // 5. Cross-request tombstone: when another request detects the reorg on `shared_cache`,
        //    a resident snapshot sharing `shared_cache` is immediately rejected without RPCs.
        //    Run the unhydrated concurrent-fetch reorg on a dedicated mock RPC server so any
        //    cancelled in-flight Multicall3 TCP requests dropped by `tokio::try_join!` cannot
        //    arrive asynchronously and perturb `rpc`'s counters in the assertions below.
        let shared_cache = LazyPageCache::new();
        let unhydrated_rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let _ = seed_candidate_rpc(&unhydrated_rpc, ekubo_core, p_v3, p_cl, p_bin);
        unhydrated_rpc.reorg_active.store(true, Ordering::SeqCst);
        let unhydrated_client = serve_mock(Arc::clone(&unhydrated_rpc)).await;
        let mut unhydrated_req = base_snap.clone();
        let unhydrated_err = hydrate_candidate_pages(
            &unhydrated_client,
            &hdr,
            &mut unhydrated_req,
            &cands,
            &shared_cache,
            2,
            2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                unhydrated_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == unhydrated_rpc.reorg_hash
            ),
            "unhydrated concurrent fetch must fail closed with ReorgDetected and tombstone shared_cache, got {unhydrated_err:?}"
        );
        rpc.reset_counts();
        let mut resident_cross = resident_snap.clone();
        let cross_err = hydrate_candidate_pages(
            &client,
            &hdr,
            &mut resident_cross,
            &cands,
            &shared_cache,
            2,
            2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                cross_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == rpc.reorg_hash
            ),
            "cross-request tombstone must reject resident snapshot fail-closed, got {cross_err:?}"
        );
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 0);
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 0);

        // 6. Fresh empty cache (no tombstone yet) with resident CLMM/Ekubo snapshot pages STILL
        //    verifies live canonicality on the resident warm path and fails closed with `ReorgDetected`.
        //    Use a dedicated mock RPC server to keep counter assertions strictly isolated.
        let fresh_cache = LazyPageCache::new();
        let fresh_rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let _ = seed_candidate_rpc(&fresh_rpc, ekubo_core, p_v3, p_cl, p_bin);
        fresh_rpc.reorg_active.store(true, Ordering::SeqCst);
        let fresh_client = serve_mock(Arc::clone(&fresh_rpc)).await;
        let mut resident_fresh = resident_snap.clone();
        let clmm_cands = [PoolId(0), PoolId(1), PoolId(2)];
        let fresh_err = hydrate_candidate_pages(
            &fresh_client,
            &hdr,
            &mut resident_fresh,
            &clmm_cands,
            &fresh_cache,
            2,
            2,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                fresh_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr.block_hash && observed == fresh_rpc.reorg_hash
            ),
            "resident CLMM snapshot with fresh cache must verify canonicality and fail closed, got {fresh_err:?}"
        );
        assert_eq!(fresh_rpc.header_reads.load(Ordering::SeqCst), 1);
        assert_eq!(fresh_rpc.multicall_chunks.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn candidate_pages_incremental_validation_rejects_corrupt_mutated_pool_state() {
        let hdr = make_header(23_000_002, b"cand-inc-validate");
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let ekubo_core = address!("9200000000000000000000000000000000000001");
        let p_v3 = address!("9200000000000000000000000000000000000002");
        let p_cl = address!("9200000000000000000000000000000000000003");
        let p_bin = address!("9200000000000000000000000000000000000004");
        let (seeds, fee_caps) = seed_candidate_rpc(&rpc, ekubo_core, p_v3, p_cl, p_bin);
        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HeaderOnly,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let mut valid = Arc::unwrap_or_clone(
            hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
                .await
                .unwrap()
                .snapshot,
        );
        let cands = [PoolId(0), PoolId(1), PoolId(2), PoolId(3)];
        let cache = LazyPageCache::new();
        hydrate_candidate_pages(&client, &hdr, &mut valid, &cands, &cache, 2, 2)
            .await
            .unwrap();

        // Corrupt 1: by_protocol missing touched pool
        let mut bad_proto = valid.clone();
        bad_proto.bitmaps.by_protocol[PoolKindTag::UniV3.index()].remove(1);
        assert!(
            hydrate_candidate_pages(&client, &hdr, &mut bad_proto, &[PoolId(1)], &cache, 2, 2)
                .await
                .is_err(),
            "incremental validation must reject missing by_protocol membership"
        );

        // Corrupt 2: invalid hydrated_word_bounds (min > max)
        let mut bad_bounds = valid.clone();
        bad_bounds.uni_v3.hydrated_word_bounds[1] = TickWordCoverage::InclusiveWords(5, -5);
        assert!(
            hydrate_candidate_pages(&client, &hdr, &mut bad_bounds, &[PoolId(1)], &cache, 2, 2)
                .await
                .is_err(),
            "incremental validation must reject inverted hydrated_word_bounds"
        );

        // Corrupt 3: non-ascending ticks in mutated UniV3 page
        let mut bad_tick_order = valid.clone();
        let v3_range = bad_tick_order.uni_v3.tick_page_range[1];
        let s = usize::try_from(v3_range.start).unwrap();
        bad_tick_order.uni_v3.ticks.tick_idx[s] = 100;
        bad_tick_order.uni_v3.ticks.tick_idx[s + 1] = 100;
        assert!(
            hydrate_candidate_pages(
                &client,
                &hdr,
                &mut bad_tick_order,
                &[PoolId(1)],
                &cache,
                2,
                2
            )
            .await
            .is_err(),
            "incremental validation must reject non-ascending tick page"
        );

        // Corrupt 4: zero liquidity_gross in hydrated tick store
        let mut bad_gross = valid.clone();
        bad_gross.uni_v3.ticks.liquidity_gross[s] = 0;
        assert!(
            hydrate_candidate_pages(&client, &hdr, &mut bad_gross, &[PoolId(1)], &cache, 2, 2)
                .await
                .is_err(),
            "incremental validation must reject zero liquidity_gross tick"
        );

        // Corrupt 5: non-ascending bin_id in mutated DiscreteBin page
        let mut bad_bins = valid.clone();
        let b_range = bad_bins.discrete_bin.bin_page_range[0];
        let bs = usize::try_from(b_range.start).unwrap();
        bad_bins.discrete_bin.bins.bin_id[bs] = 9_999_999;
        assert!(
            hydrate_candidate_pages(&client, &hdr, &mut bad_bins, &[PoolId(3)], &cache, 2, 2)
                .await
                .is_err(),
            "incremental validation must reject non-ascending bin page"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "wires 8-family mixed parallel vs sequential parity and fail-closed fallback fixture"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixed_eight_family_parallel_hydration_matches_sequential_baseline_bit_exact() {
        let hdr = make_header(23_000_003, b"mixed-8-family-parity");
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let ekubo_core = address!("9300000000000000000000000000000000000001");
        let p_v3 = address!("9300000000000000000000000000000000000002");
        let p_cl = address!("9300000000000000000000000000000000000003");
        let p_bin = address!("9300000000000000000000000000000000000004");
        let p_curve = address!("9300000000000000000000000000000000000005");
        let p_bal = address!("9300000000000000000000000000000000000006");
        let bal_vault = address!("9300000000000000000000000000000000000007");
        let surge_hook = address!("9300000000000000000000000000000000000008");
        let bancor_tok = address!("9300000000000000000000000000000000000009");
        let bancor_col_1 = address!("930000000000000000000000000000000000000A");
        let bancor_col_2 = address!("930000000000000000000000000000000000000B");

        let (mut seeds, mut fee_caps) = seed_candidate_rpc(&rpc, ekubo_core, p_v3, p_cl, p_bin);
        let wad = U256::from(1_000_000_000_000_000_000u128);

        // Add UniV4
        let v4_venue = venues_for_pool_kind(Chain::EthereumMainnet, PoolKindTag::UniV4)
            .find(|v| v.lens_or_quoter.is_some())
            .unwrap();
        let v4_mgr = v4_venue.factory_or_vault;
        let v4_view = v4_venue.lens_or_quoter.unwrap();
        let v4_key = UniV4PoolKey {
            currency0: AddressBytes::from(WETH),
            currency1: AddressBytes::from(USDC),
            fee: 3_000,
            tick_spacing: 60,
            hooks: AddressBytes::from(Address::ZERO),
        };
        let v4_pid = compute_univ4_pool_id(&v4_key).unwrap();
        rpc.answer(
            v4_view,
            uni_v4_abi::getSlot0Call { poolId: v4_pid }.abi_encode(),
            (
                U256::from(1u128 << 96),
                I256::ZERO,
                U256::ZERO,
                U256::from(3_000u32),
            )
                .abi_encode(),
        );
        rpc.answer(
            v4_view,
            uni_v4_abi::getLiquidityCall { poolId: v4_pid }.abi_encode(),
            1_000_000u128.abi_encode(),
        );
        rpc.answer_selector(
            v4_view,
            uni_v4_abi::getTickBitmapCall::SELECTOR,
            U256::ZERO.abi_encode(),
        );
        rpc.answer(
            v4_view,
            uni_v4_abi::getTickBitmapCall {
                poolId: v4_pid,
                tick: 0,
            }
            .abi_encode(),
            U256::from(0b11u64).abi_encode(),
        );
        rpc.answer_selector(
            v4_view,
            uni_v4_abi::getTickInfoCall::SELECTOR,
            uni_v4_abi::getTickInfoCall::abi_encode_returns(&uni_v4_abi::getTickInfoReturn {
                liquidityGross: 100_000,
                liquidityNet: 10_000,
                feeGrowthOutside0X128: U256::ZERO,
                feeGrowthOutside1X128: U256::ZERO,
            }),
        );
        seeds.push(PoolSeed::UniV4 {
            state_view: v4_view,
            pool_manager: v4_mgr,
            pool_key: v4_key,
            hook_policy: HookPolicy::Hookless,
            tick_window_words: 2,
            expected_codehash: None,
        });
        fee_caps.insert(
            PoolFeeCapKey::UniV4PoolId(v4_pid).to_fee_cap_address(),
            5_000,
        );

        // Add CurveNg (plain StableSwap-NG)
        rpc.answer(
            p_curve,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::stored_ratesCall {}.abi_encode(),
            vec![wad, wad].abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::initial_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::future_ACall {}.abi_encode(),
            U256::from(200u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::initial_A_timeCall {}.abi_encode(),
            U256::from(TEST_TS - 1_000).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::future_A_timeCall {}.abi_encode(),
            U256::from(TEST_TS - 1_000).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::feeCall {}.abi_encode(),
            U256::from(4_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
            U256::from(20_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::admin_feeCall {}.abi_encode(),
            U256::from(5_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            (wad * U256::from(500u64)).abi_encode(),
        );
        seeds.push(PoolSeed::CurveNg {
            address: p_curve,
            coins: vec![WETH, USDC],
            expected_codehash: None,
        });
        fee_caps.insert(p_curve, 5_000);

        // Add BancorV3
        rpc.answer(
            BANCOR_NET,
            shifted_cp_ext::collectionByPoolCall { pool: bancor_tok }.abi_encode(),
            bancor_col_1.abi_encode(),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::poolLiquidityCall { pool: bancor_tok }.abi_encode(),
            shifted_cp_ext::poolLiquidityCall::abi_encode_returns(
                &shifted_cp_ext::poolLiquidityReturn {
                    bntTradingLiquidity: 400_000_000_000_000_000_000,
                    baseTokenTradingLiquidity: 600_000_000_000_000_000_000,
                    stakedBalance: U256::from(1_000_000_000_000_000_000_000u128),
                },
            ),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::tradingFeePPMCall { pool: bancor_tok }.abi_encode(),
            2_000u32.abi_encode(),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::tradingEnabledCall { pool: bancor_tok }.abi_encode(),
            true.abi_encode(),
        );
        seeds.push(PoolSeed::ShiftedCp {
            address: BANCOR_NET,
            token0: bancor_tok,
            token1: BNT,
            flavor: ShiftedFlavor::BancorV3,
            fee_ppm_01: 2_000,
            fee_ppm_10: 2_000,
            expected_codehash: None,
        });
        fee_caps.insert(BANCOR_NET, 5_000);

        // Add BalancerV3 StableSurge
        rpc.answer(
            bal_vault,
            balancer_ext::getPoolTokenInfoCall { pool: p_bal }.abi_encode(),
            balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                &balancer_ext::getPoolTokenInfoReturn {
                    tokens: vec![WETH, USDC],
                    tokenInfo: vec![
                        balancer_ext::TokenInfo {
                            tokenType: 0,
                            rateProvider: Address::ZERO,
                            paysYieldFees: false,
                        },
                        balancer_ext::TokenInfo {
                            tokenType: 0,
                            rateProvider: Address::ZERO,
                            paysYieldFees: false,
                        },
                    ],
                    balancesRaw: vec![wad * U256::from(10u64), U256::from(25_000_000_000u64)],
                    lastBalancesLiveScaled18: vec![
                        wad * U256::from(10u64),
                        wad * U256::from(25_000u64),
                    ],
                },
            ),
        );
        rpc.answer(
            bal_vault,
            balancer_ext::getPoolTokenRatesCall { pool: p_bal }.abi_encode(),
            balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                &balancer_ext::getPoolTokenRatesReturn {
                    decimalScalingFactors: vec![U256::from(1u64), U256::from(1_000_000_000_000u64)],
                    tokenRates: vec![wad, wad],
                },
            ),
        );
        rpc.answer(
            bal_vault,
            balancer_ext::getStaticSwapFeePercentageCall { pool: p_bal }.abi_encode(),
            U256::from(1_000_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_bal,
            balancer_ext::getAmplificationParameterCall {}.abi_encode(),
            balancer_ext::getAmplificationParameterCall::abi_encode_returns(
                &balancer_ext::getAmplificationParameterReturn {
                    value: U256::from(250_000u64),
                    isUpdating: false,
                    precision: U256::from(1_000u64),
                },
            ),
        );
        rpc.answer(
            bal_vault,
            balancer_ext::getHooksConfigCall { pool: p_bal }.abi_encode(),
            (
                false, false, false, true, false, false, false, false, false, false, surge_hook,
            )
                .abi_encode(),
        );
        rpc.answer(
            surge_hook,
            balancer_ext::getMaxSurgeFeePercentageCall { pool: p_bal }.abi_encode(),
            U256::from(2_000_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            surge_hook,
            balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal }.abi_encode(),
            U256::from(300_000_000_000_000_000u64).abi_encode(),
        );
        seeds.push(PoolSeed::Balancer {
            address: p_bal,
            vault_binding: BalancerVaultBinding::V3 { vault: bal_vault },
            tokens: vec![WETH, USDC],
            expected_codehash: None,
        });
        fee_caps.insert(p_bal, 5_000);

        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[bancor_tok]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HydrateActiveWindow,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };

        // Run 1 (Cold hints): all 8 families hydrate cleanly.
        rpc.reset_counts();
        let cold_rep = hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
            .await
            .unwrap();
        assert_eq!(
            cold_rep.hydrated_pools, 8,
            "rejected: {:?}",
            cold_rep.rejected_pools
        );
        let cold_subcalls = rpc.multicall_subcalls.load(Ordering::SeqCst);

        // Run 2 (Warm hints): CurveNg slim probes, BancorV3 & BalancerV3 speculative Round-1
        // must produce a 100% bit-identical PoolSnapshot with fewer subcalls and 1-RTT HeaderOnly.
        rpc.reset_counts();
        let warm_rep = hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
            .await
            .unwrap();
        assert_eq!(warm_rep.hydrated_pools, 8);
        let warm_subcalls = rpc.multicall_subcalls.load(Ordering::SeqCst);
        assert!(
            warm_subcalls < cold_subcalls,
            "warm slim CurveNg probes must send fewer subcalls ({warm_subcalls} < {cold_subcalls})"
        );
        assert_eq!(
            cold_rep.snapshot.to_rkyv_bytes().unwrap().as_slice(),
            warm_rep.snapshot.to_rkyv_bytes().unwrap().as_slice(),
            "parallel cold and warm-hint 8-family snapshots must be 100% bit-identical"
        );

        // Compare against sequential single-family hydration: every family's SoA state must match!
        for seed in &seeds {
            let single_req = HydrationRequest {
                pools: std::slice::from_ref(seed),
                ..req
            };
            let single = hydrate_pool_snapshot_with_store(&client, &hdr, &single_req, None, None)
                .await
                .unwrap();
            assert_eq!(single.hydrated_pools, 1);
            match seed.kind_tag() {
                PoolKindTag::AeroCl => assert_eq!(
                    warm_rep.snapshot.aero_cl.ticks,
                    single.snapshot.aero_cl.ticks
                ),
                PoolKindTag::UniV4 => assert_eq!(
                    warm_rep.snapshot.uni_v4.clmm.ticks,
                    single.snapshot.uni_v4.clmm.ticks
                ),
                PoolKindTag::DiscreteBin => assert_eq!(
                    warm_rep.snapshot.discrete_bin.bins,
                    single.snapshot.discrete_bin.bins
                ),
                PoolKindTag::CurveNg => assert_eq!(
                    warm_rep.snapshot.curve_ng.balances,
                    single.snapshot.curve_ng.balances
                ),
                PoolKindTag::ShiftedCp => assert_eq!(
                    warm_rep.snapshot.shifted_cp.real_r0,
                    single.snapshot.shifted_cp.real_r0
                ),
                PoolKindTag::Balancer => assert_eq!(
                    warm_rep.snapshot.balancer.max_surge_fee_wad,
                    single.snapshot.balancer.max_surge_fee_wad
                ),
                _ => {}
            }
        }

        // Verify fail-closed fallback on Bancor PoolCollection migration AND CurveNg slim revert!
        rpc.answer(
            BANCOR_NET,
            shifted_cp_ext::collectionByPoolCall { pool: bancor_tok }.abi_encode(),
            bancor_col_2.abi_encode(),
        );
        rpc.answer(
            bancor_col_2,
            shifted_cp_ext::poolLiquidityCall { pool: bancor_tok }.abi_encode(),
            shifted_cp_ext::poolLiquidityCall::abi_encode_returns(
                &shifted_cp_ext::poolLiquidityReturn {
                    bntTradingLiquidity: 777_000_000_000_000_000_000,
                    baseTokenTradingLiquidity: 888_000_000_000_000_000_000,
                    stakedBalance: U256::from(2_000_000_000_000_000_000_000u128),
                },
            ),
        );
        rpc.answer(
            bancor_col_2,
            shifted_cp_ext::tradingFeePPMCall { pool: bancor_tok }.abi_encode(),
            1_500u32.abi_encode(),
        );
        rpc.answer(
            bancor_col_2,
            shifted_cp_ext::tradingEnabledCall { pool: bancor_tok }.abi_encode(),
            true.abi_encode(),
        );
        // Simulate CurveNg slim probe reverting on stored_rates() -> must fall back to full V1 probe!
        rpc.remove_answer(p_curve, &curve_ng_ext::stored_ratesCall {}.abi_encode());
        rpc.answer(
            p_curve,
            curve_ng_ext::ACall {}.abi_encode(),
            U256::from(100u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
            wad.abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_legacy::balancesCall { index: 0 }.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve,
            curve_legacy::balancesCall { index: 1 }.abi_encode(),
            U256::from(5_000_000u64).abi_encode(),
        );

        let fallback_rep = hydrate_pool_snapshot_with_store(&client, &hdr, &req, None, None)
            .await
            .unwrap();
        assert_eq!(
            fallback_rep.hydrated_pools, 8,
            "Bancor migration & Curve slim-probe fallback must succeed cleanly: {:?}",
            fallback_rep.rejected_pools
        );
        assert_eq!(
            fallback_rep.snapshot.shifted_cp.real_r0[0].to_u256(),
            U256::from(888_000_000_000_000_000_000u128)
        );
        assert_eq!(
            fallback_rep.snapshot.curve_ng.flavor[0],
            hpm_pool_state::CurveStableFlavor::V1Plain
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn curve_metadata_folds_pool_total_supply_into_round_one_and_preserves_metapool_fallback()
    {
        let hdr = make_header(23_000_004, b"curve-meta-round1");
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr));
        let plain_pool = address!("9400000000000000000000000000000000000001");
        let meta_pool = address!("9400000000000000000000000000000000000002");
        let base_pool = address!("9400000000000000000000000000000000000003");
        let separate_lp = address!("9400000000000000000000000000000000000004");
        let registry = address!("9400000000000000000000000000000000000005");
        let wad = U256::from(1_000_000_000_000_000_000u128);

        rpc.answer(
            plain_pool,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            (wad * U256::from(42u64)).abi_encode(),
        );
        let client = serve_mock(Arc::clone(&rpc)).await;

        // Plain pool (registry = None) -> strictly 1 Multicall3 round (0 Round-2 RPCs), 4 subcalls!
        rpc.reset_counts();
        let plain_meta = curve::read_curve_metadata(&client, &hdr, [(plain_pool, None)])
            .await
            .unwrap();
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 1);
        assert_eq!(rpc.multicall_subcalls.load(Ordering::SeqCst), 4);
        assert_eq!(
            plain_meta.get(&plain_pool).unwrap().lp_total_supply,
            Some(wad * U256::from(42u64))
        );

        // Metapool with separate LP token & stale base cache -> Round 2 fetches LP totalSupply + base VP!
        rpc.answer(
            meta_pool,
            curve_ng_ext::base_poolCall {}.abi_encode(),
            base_pool.abi_encode(),
        );
        rpc.answer(
            registry,
            curve_ng_ext::get_base_poolCall { pool: meta_pool }.abi_encode(),
            base_pool.abi_encode(),
        );
        rpc.answer(
            registry,
            curve_ng_ext::get_lp_tokenCall { pool: meta_pool }.abi_encode(),
            separate_lp.abi_encode(),
        );
        rpc.answer(
            separate_lp,
            erc20_abi::totalSupplyCall {}.abi_encode(),
            (wad * U256::from(99u64)).abi_encode(),
        );
        rpc.answer(
            base_pool,
            curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
            (wad * U256::from(2u64)).abi_encode(),
        );
        rpc.reset_counts();
        let meta_res = curve::read_curve_metadata(&client, &hdr, [(meta_pool, Some(registry))])
            .await
            .unwrap();
        assert_eq!(rpc.multicall_chunks.load(Ordering::SeqCst), 2);
        let entry = meta_res.get(&meta_pool).unwrap();
        assert_eq!(entry.base_pool, base_pool);
        assert_eq!(entry.base_virtual_price, wad * U256::from(2u64));
        assert_eq!(entry.lp_total_supply, Some(wad * U256::from(99u64)));

        // Suppress unused-import warning when native module is tested through hydration above.
        let _ = (
            native::bancor_key(&PoolSeed::UniV2 {
                address: plain_pool,
                token0: WETH,
                token1: USDC,
                fee_bps: 30,
                gas_overhead: 80_000,
                expected_codehash: None,
            }),
            PoolVenueMeta {
                protocol_id: ProtocolId::CurveStableSwapNg,
                version: ProtocolVersion::V1,
                wire_abi: SwapWireAbi::CurveNgReceiver,
                venue_anchor: AddressBytes::from(registry),
                base_gas_units: 165_000,
                per_step_gas_units: 0,
                singleton_group: 0,
            },
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies same-height reorg with changed block_hash across cold, cache-hit, and resident warm candidate paths"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn candidate_pages_same_height_reorg_with_changed_block_hash_never_serves_stale_warm_pages()
     {
        let block_height = 23_000_010;
        let hdr_a = make_header(block_height, b"same-height-fork-a");
        let hdr_b = make_header(block_height, b"same-height-fork-b");
        assert_eq!(hdr_a.block_number, hdr_b.block_number);
        assert_ne!(hdr_a.block_hash, hdr_b.block_hash);

        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr_a));
        let ekubo_core = address!("9600000000000000000000000000000000000001");
        let p_v3 = address!("9600000000000000000000000000000000000002");
        let p_cl = address!("9600000000000000000000000000000000000003");
        let p_bin = address!("9600000000000000000000000000000000000004");
        let (seeds, fee_caps) = seed_candidate_rpc(&rpc, ekubo_core, p_v3, p_cl, p_bin);
        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HeaderOnly,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };
        let cands = [PoolId(0), PoolId(1), PoolId(2), PoolId(3)];

        // 1. Hydrate fork A at (N, hash_A) and warm `cache`.
        let mut snap_a = Arc::unwrap_or_clone(
            hydrate_pool_snapshot_with_store(&client, &hdr_a, &req, None, None)
                .await
                .unwrap()
                .snapshot,
        );
        let cache = LazyPageCache::new();
        let rep_a = hydrate_candidate_pages(&client, &hdr_a, &mut snap_a, &cands, &cache, 2, 2)
            .await
            .unwrap();
        assert_eq!(rep_a.hydrated_clmm_pools, 3);
        assert_eq!(rep_a.hydrated_bin_pools, 1);
        assert_eq!(cache.len(), 4);

        // 2. Reorg at the EXACT same block height `N` to `hdr_b` (`hash_B != hash_A`) with
        //    mutated on-chain tick & bin liquidity so any stale cache hit is immediately visible.
        rpc.set_canonical_header(hdr_b);
        let ek_id = ekubo_pool_key(WETH, USDC, 1_234u64, 60u32, Address::ZERO);
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(ekubo_tick_slot(ek_id, 0)),
            encode_ekubo_tick_word(77_777, 77_777),
        );
        rpc.answer(
            ekubo_core,
            ekubo_sload_call(ekubo_tick_slot(ek_id, 60)),
            encode_ekubo_tick_word(-77_777, 77_777),
        );
        let fork_b_tick_pos = univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 333_333,
            liquidityNet: 333_333,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        });
        let fork_b_tick_neg = univ3_ext::ticksCall::abi_encode_returns(&univ3_ext::ticksReturn {
            liquidityGross: 333_333,
            liquidityNet: -333_333,
            feeGrowthOutside0X128: U256::ZERO,
            feeGrowthOutside1X128: U256::ZERO,
            tickCumulativeOutside: Signed::<56, 1>::ZERO,
            secondsPerLiquidityOutsideX128: Uint::<160, 3>::ZERO,
            secondsOutside: 0,
            initialized: true,
        });
        for (pool, spacing) in [(p_v3, 10i32), (p_cl, 50i32)] {
            rpc.answer(
                pool,
                univ3_ext::ticksCall {
                    tick: Signed::<24, 1>::ZERO,
                }
                .abi_encode(),
                fork_b_tick_pos.clone(),
            );
            rpc.answer(
                pool,
                univ3_ext::ticksCall {
                    tick: Signed::<24, 1>::try_from(spacing).unwrap(),
                }
                .abi_encode(),
                fork_b_tick_neg.clone(),
            );
        }
        rpc.answer(
            p_bin,
            discrete_bin_ext::getBinCall {
                id: Uint::<24, 1>::try_from(8_388_608u32).unwrap(),
            }
            .abi_encode(),
            discrete_bin_ext::getBinCall::abi_encode_returns(&discrete_bin_ext::getBinReturn {
                binReserveX: 999_000_000,
                binReserveY: 888_000_000,
            }),
        );

        // 3. Hydrate Tier-1 `snap_b` at `(N, hash_B)` against the SAME `cache` warm with `(N, hash_A)`:
        //    must NEVER hit stale fork-A cache entries, must fetch fork-B state, and must evict fork A.
        let base_snap_b = Arc::unwrap_or_clone(
            hydrate_pool_snapshot_with_store(&client, &hdr_b, &req, None, None)
                .await
                .unwrap()
                .snapshot,
        );
        let mut snap_b = base_snap_b.clone();
        let rep_b = hydrate_candidate_pages(&client, &hdr_b, &mut snap_b, &cands, &cache, 2, 2)
            .await
            .unwrap();
        assert_eq!(
            rep_b.cache_hits, 0,
            "same-height reorg with changed block_hash must never serve stale fork-A cache hits"
        );
        assert_eq!(rep_b.hydrated_clmm_pools, 3);
        assert_eq!(rep_b.hydrated_bin_pools, 1);
        assert_eq!(
            cache.len(),
            4,
            "fork-A entries must be evicted when fork B commits at the same height"
        );
        assert_ne!(
            snap_a.uni_v3.ticks.liquidity_gross, snap_b.uni_v3.ticks.liquidity_gross,
            "fork B UniV3/Ekubo ticks must reflect post-reorg liquidity"
        );
        assert!(snap_b.uni_v3.ticks.liquidity_gross.contains(&77_777));
        assert!(snap_b.uni_v3.ticks.liquidity_gross.contains(&333_333));
        assert!(snap_b.aero_cl.ticks.liquidity_gross.contains(&333_333));
        assert!(snap_b.discrete_bin.bins.reserve_x.contains(&999_000_000));
        assert!(snap_b.discrete_bin.bins.reserve_y.contains(&888_000_000));

        // 4. Subsequent request for orphaned `(N, hash_A)` must fail closed with ReorgDetected.
        let orphan_err =
            hydrate_candidate_pages(&client, &hdr_a, &mut snap_a, &cands, &cache, 2, 2)
                .await
                .unwrap_err();
        assert!(
            matches!(
                orphan_err,
                crate::error::IndexerError::Rpc(hpm_rpc::RpcError::ReorgDetected {
                    chain: Chain::EthereumMainnet,
                    expected,
                    observed,
                }) if expected == hdr_a.block_hash && observed == hdr_b.block_hash
            ),
            "orphaned fork-A header must fail closed with ReorgDetected(hash_A -> hash_B), got {orphan_err:?}"
        );

        // 5. Resident warm-hit same-height eviction: if `cache2` held fork-A entries and an
        //    already-hydrated fork-B snapshot hits the resident warm path, live canonicality
        //    confirmation must immediately evict stale fork-A entries from `cache2`.
        let cache2 = LazyPageCache::new();
        rpc.set_canonical_header(hdr_a);
        let mut snap_a_for_cache2 = Arc::unwrap_or_clone(
            hydrate_pool_snapshot_with_store(&client, &hdr_a, &req, None, None)
                .await
                .unwrap()
                .snapshot,
        );
        hydrate_candidate_pages(
            &client,
            &hdr_a,
            &mut snap_a_for_cache2,
            &cands,
            &cache2,
            2,
            2,
        )
        .await
        .unwrap();
        assert_eq!(cache2.len(), 4);

        rpc.set_canonical_header(hdr_b);
        rpc.reset_counts();
        let mut resident_b = snap_b.clone();
        let clmm_only = [PoolId(0), PoolId(1), PoolId(2)];
        let resident_rep =
            hydrate_candidate_pages(&client, &hdr_b, &mut resident_b, &clmm_only, &cache2, 2, 2)
                .await
                .unwrap();
        assert_eq!(resident_rep.rpc_multicalls, 0);
        assert_eq!(rpc.header_reads.load(Ordering::SeqCst), 1);
        assert!(
            cache2.is_empty(),
            "confirmed canonical fork-B resident warm hit must evict orphaned same-height fork-A cache entries"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Curve, Balancer V3, and Bancor V3 hint invalidation, reorg isolation, and unrelated pool parity"
    )]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn curve_balancer_bancor_hints_invalidate_cleanly_on_reorg_code_and_hook_changes_without_cross_pool_poisoning()
     {
        let block_height = 23_000_011;
        let hdr_a = make_header(block_height, b"hints-reorg-fork-a");
        let hdr_b = make_header(block_height, b"hints-reorg-fork-b");
        let wad = U256::from(1_000_000_000_000_000_000u128);
        let rpc = Arc::new(ConcurrencyMockRpc::new(hdr_a));

        let p_curve_1 = address!("9700000000000000000000000000000000000001");
        let p_curve_2 = address!("9700000000000000000000000000000000000002");
        let bal_vault = address!("9700000000000000000000000000000000000003");
        let p_bal_1 = address!("9700000000000000000000000000000000000004");
        let p_bal_2 = address!("9700000000000000000000000000000000000005");
        let initial_hook = address!("9700000000000000000000000000000000000006");
        let migrated_hook = address!("9700000000000000000000000000000000000007");
        let peer_hook = address!("9700000000000000000000000000000000000008");
        let bancor_tok = address!("9700000000000000000000000000000000000009");
        let bancor_col_1 = address!("970000000000000000000000000000000000000a");

        // Seed two independent StableSwap-NG pools (`p_curve_1`, `p_curve_2`).
        for (pool, bal) in [(p_curve_1, 5_000_000u64), (p_curve_2, 7_000_000u64)] {
            rpc.answer(
                pool,
                curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
                U256::from(bal).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::balancesCall {
                    i: U256::from(1u64),
                }
                .abi_encode(),
                U256::from(bal).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::stored_ratesCall {}.abi_encode(),
                vec![wad, wad].abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::initial_ACall {}.abi_encode(),
                U256::from(200u64).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::future_ACall {}.abi_encode(),
                U256::from(200u64).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::initial_A_timeCall {}.abi_encode(),
                U256::from(TEST_TS - 1_000).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::future_A_timeCall {}.abi_encode(),
                U256::from(TEST_TS - 1_000).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::feeCall {}.abi_encode(),
                U256::from(4_000_000u64).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::offpeg_fee_multiplierCall {}.abi_encode(),
                U256::from(20_000_000_000u64).abi_encode(),
            );
            rpc.answer(
                pool,
                curve_ng_ext::admin_feeCall {}.abi_encode(),
                U256::from(5_000_000_000u64).abi_encode(),
            );
            rpc.answer(
                pool,
                erc20_abi::totalSupplyCall {}.abi_encode(),
                (wad * U256::from(500u64)).abi_encode(),
            );
        }

        // Seed two independent Balancer V3 pools (`p_bal_1` with `initial_hook`, `p_bal_2` with `peer_hook`).
        for (pool, hook, max_surge, threshold) in [
            (
                p_bal_1,
                initial_hook,
                2_000_000_000_000_000u64,
                300_000_000_000_000_000u64,
            ),
            (
                p_bal_2,
                peer_hook,
                3_000_000_000_000_000u64,
                250_000_000_000_000_000u64,
            ),
        ] {
            rpc.answer(
                bal_vault,
                balancer_ext::getPoolTokenInfoCall { pool }.abi_encode(),
                balancer_ext::getPoolTokenInfoCall::abi_encode_returns(
                    &balancer_ext::getPoolTokenInfoReturn {
                        tokens: vec![WETH, USDC],
                        tokenInfo: vec![
                            balancer_ext::TokenInfo {
                                tokenType: 0,
                                rateProvider: Address::ZERO,
                                paysYieldFees: false,
                            },
                            balancer_ext::TokenInfo {
                                tokenType: 0,
                                rateProvider: Address::ZERO,
                                paysYieldFees: false,
                            },
                        ],
                        balancesRaw: vec![wad * U256::from(10u64), U256::from(25_000_000_000u64)],
                        lastBalancesLiveScaled18: vec![
                            wad * U256::from(10u64),
                            wad * U256::from(25_000u64),
                        ],
                    },
                ),
            );
            rpc.answer(
                bal_vault,
                balancer_ext::getPoolTokenRatesCall { pool }.abi_encode(),
                balancer_ext::getPoolTokenRatesCall::abi_encode_returns(
                    &balancer_ext::getPoolTokenRatesReturn {
                        decimalScalingFactors: vec![
                            U256::from(1u64),
                            U256::from(1_000_000_000_000u64),
                        ],
                        tokenRates: vec![wad, wad],
                    },
                ),
            );
            rpc.answer(
                bal_vault,
                balancer_ext::getStaticSwapFeePercentageCall { pool }.abi_encode(),
                U256::from(1_000_000_000_000_000u64).abi_encode(),
            );
            rpc.answer(
                pool,
                balancer_ext::getAmplificationParameterCall {}.abi_encode(),
                balancer_ext::getAmplificationParameterCall::abi_encode_returns(
                    &balancer_ext::getAmplificationParameterReturn {
                        value: U256::from(250_000u64),
                        isUpdating: false,
                        precision: U256::from(1_000u64),
                    },
                ),
            );
            rpc.answer(
                bal_vault,
                balancer_ext::getHooksConfigCall { pool }.abi_encode(),
                (
                    false, false, false, true, false, false, false, false, false, false, hook,
                )
                    .abi_encode(),
            );
            rpc.answer(
                hook,
                balancer_ext::getMaxSurgeFeePercentageCall { pool }.abi_encode(),
                U256::from(max_surge).abi_encode(),
            );
            rpc.answer(
                hook,
                balancer_ext::getSurgeThresholdPercentageCall { pool }.abi_encode(),
                U256::from(threshold).abi_encode(),
            );
        }

        // Seed Bancor V3 pool (`bancor_tok` -> `bancor_col_1`).
        rpc.answer(
            BANCOR_NET,
            shifted_cp_ext::collectionByPoolCall { pool: bancor_tok }.abi_encode(),
            bancor_col_1.abi_encode(),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::poolLiquidityCall { pool: bancor_tok }.abi_encode(),
            shifted_cp_ext::poolLiquidityCall::abi_encode_returns(
                &shifted_cp_ext::poolLiquidityReturn {
                    bntTradingLiquidity: 400_000_000_000_000_000_000,
                    baseTokenTradingLiquidity: 600_000_000_000_000_000_000,
                    stakedBalance: U256::from(1_000_000_000_000_000_000_000u128),
                },
            ),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::tradingFeePPMCall { pool: bancor_tok }.abi_encode(),
            2_000u32.abi_encode(),
        );
        rpc.answer(
            bancor_col_1,
            shifted_cp_ext::tradingEnabledCall { pool: bancor_tok }.abi_encode(),
            true.abi_encode(),
        );

        let seeds = vec![
            PoolSeed::CurveNg {
                address: p_curve_1,
                coins: vec![WETH, USDC],
                expected_codehash: None,
            },
            PoolSeed::CurveNg {
                address: p_curve_2,
                coins: vec![WETH, USDC],
                expected_codehash: None,
            },
            PoolSeed::Balancer {
                address: p_bal_1,
                vault_binding: BalancerVaultBinding::V3 { vault: bal_vault },
                tokens: vec![WETH, USDC],
                expected_codehash: None,
            },
            PoolSeed::Balancer {
                address: p_bal_2,
                vault_binding: BalancerVaultBinding::V3 { vault: bal_vault },
                tokens: vec![WETH, USDC],
                expected_codehash: None,
            },
            PoolSeed::ShiftedCp {
                address: BANCOR_NET,
                token0: bancor_tok,
                token1: BNT,
                flavor: ShiftedFlavor::BancorV3,
                fee_ppm_01: 2_000,
                fee_ppm_10: 2_000,
                expected_codehash: None,
            },
        ];
        let mut fee_caps = BTreeMap::new();
        fee_caps.insert(p_curve_1, 5_000);
        fee_caps.insert(p_curve_2, 5_000);
        fee_caps.insert(p_bal_1, 10_000);
        fee_caps.insert(p_bal_2, 10_000);
        fee_caps.insert(BANCOR_NET, 5_000);

        let client = serve_mock(Arc::clone(&rpc)).await;
        let tokens = test_tokens(&[bancor_tok]);
        let req = HydrationRequest {
            config: HydrationConfig {
                tick_mode: TickHydrationMode::HeaderOnly,
                bytecode_policy: BytecodeCheckPolicy::VerifyNonEmptyAndPinned,
                ..HydrationConfig::new(Chain::EthereumMainnet)
            },
            strictness: HydrationStrictness::FailClosed,
            tokens: &tokens,
            pools: &seeds,
            fee_caps: &fee_caps,
            registry: None,
        };

        // 1. Warm all hints across two passes on fork A.
        let cold_a = hydrate_pool_snapshot_with_store(&client, &hdr_a, &req, None, None)
            .await
            .unwrap();
        assert_eq!(cold_a.hydrated_pools, 5);
        let warm_a = hydrate_pool_snapshot_with_store(&client, &hdr_a, &req, None, None)
            .await
            .unwrap();
        assert_eq!(warm_a.hydrated_pools, 5);
        assert_eq!(
            cold_a.snapshot.to_rkyv_bytes().unwrap().as_slice(),
            warm_a.snapshot.to_rkyv_bytes().unwrap().as_slice()
        );

        // 2. Same-height reorg `(N, hash_A) -> (N, hash_B)`:
        //    - `p_curve_1` changes runtime bytecode (different codehash) & exposes V1 legacy ABI;
        //      `p_curve_2` remains StableSwap-NG with updated balances.
        //    - `p_bal_1` migrates its hook from `hook_1a` to `hook_1b` with new surge fees;
        //      `p_bal_2` keeps `hook_2` with updated surge fees.
        //    - `bancor_tok` is delisted (`collectionByPool == Address::ZERO`).
        rpc.set_canonical_header(hdr_b);
        rpc.set_code(p_curve_1, vec![0x60, 0x01, 0x60, 0x00, 0xf3]);
        rpc.remove_answer(p_curve_1, &curve_ng_ext::stored_ratesCall {}.abi_encode());
        rpc.answer(
            p_curve_1,
            curve_ng_ext::ACall {}.abi_encode(),
            U256::from(150u64).abi_encode(),
        );
        rpc.answer(
            p_curve_1,
            curve_ng_ext::get_virtual_priceCall {}.abi_encode(),
            wad.abi_encode(),
        );
        rpc.answer(
            p_curve_1,
            curve_legacy::balancesCall { index: 0 }.abi_encode(),
            U256::from(9_111_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve_1,
            curve_legacy::balancesCall { index: 1 }.abi_encode(),
            U256::from(9_222_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve_1,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            U256::from(9_111_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve_1,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            U256::from(9_222_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve_2,
            curve_ng_ext::balancesCall { i: U256::ZERO }.abi_encode(),
            U256::from(8_888_000u64).abi_encode(),
        );
        rpc.answer(
            p_curve_2,
            curve_ng_ext::balancesCall {
                i: U256::from(1u64),
            }
            .abi_encode(),
            U256::from(8_999_000u64).abi_encode(),
        );

        rpc.answer(
            bal_vault,
            balancer_ext::getHooksConfigCall { pool: p_bal_1 }.abi_encode(),
            (
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                false,
                migrated_hook,
            )
                .abi_encode(),
        );
        rpc.answer(
            migrated_hook,
            balancer_ext::getMaxSurgeFeePercentageCall { pool: p_bal_1 }.abi_encode(),
            U256::from(4_500_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            migrated_hook,
            balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal_1 }.abi_encode(),
            U256::from(120_000_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            peer_hook,
            balancer_ext::getMaxSurgeFeePercentageCall { pool: p_bal_2 }.abi_encode(),
            U256::from(4_000_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            peer_hook,
            balancer_ext::getSurgeThresholdPercentageCall { pool: p_bal_2 }.abi_encode(),
            U256::from(180_000_000_000_000_000u64).abi_encode(),
        );
        rpc.answer(
            BANCOR_NET,
            shifted_cp_ext::collectionByPoolCall { pool: bancor_tok }.abi_encode(),
            Address::ZERO.abi_encode(),
        );

        let reorg_rep = hydrate_pool_snapshot_with_store(&client, &hdr_b, &req, None, None)
            .await
            .unwrap();
        assert_eq!(reorg_rep.hydrated_pools, 4);
        assert_eq!(reorg_rep.rejected_pools.len(), 1);
        assert_eq!(reorg_rep.rejected_pools[0].address, BANCOR_NET);

        // Verify exact Curve parity & cross-pool isolation.
        let curve_row = |addr: Address| {
            reorg_rep
                .snapshot
                .curve_ng
                .addresses
                .iter()
                .position(|a| a.to_address() == addr)
                .unwrap()
        };
        let c1 = curve_row(p_curve_1);
        let c2 = curve_row(p_curve_2);
        assert_eq!(
            reorg_rep.snapshot.curve_ng.flavor[c1],
            hpm_pool_state::CurveStableFlavor::V1Plain
        );
        assert_eq!(
            reorg_rep.snapshot.curve_ng.flavor[c2],
            hpm_pool_state::CurveStableFlavor::StableNg
        );
        let c1_start = usize::try_from(reorg_rep.snapshot.curve_ng.coin_range[c1].start).unwrap();
        let c2_start = usize::try_from(reorg_rep.snapshot.curve_ng.coin_range[c2].start).unwrap();
        assert_eq!(
            reorg_rep.snapshot.curve_ng.balances[c1_start].to_u256(),
            U256::from(9_111_000u64)
        );
        assert_eq!(
            reorg_rep.snapshot.curve_ng.balances[c2_start].to_u256(),
            U256::from(8_888_000u64)
        );

        // Verify exact Balancer V3 hook migration & unrelated pool parity.
        let bal_row = |addr: Address| {
            reorg_rep
                .snapshot
                .balancer
                .addresses
                .iter()
                .position(|a| a.to_address() == addr)
                .unwrap()
        };
        let b1 = bal_row(p_bal_1);
        let b2 = bal_row(p_bal_2);
        assert_eq!(
            reorg_rep.snapshot.balancer.max_surge_fee_wad[b1],
            4_500_000_000_000_000
        );
        assert_eq!(
            reorg_rep.snapshot.balancer.surge_threshold_wad[b1],
            120_000_000_000_000_000
        );
        assert_eq!(
            reorg_rep.snapshot.balancer.max_surge_fee_wad[b2],
            4_000_000_000_000_000
        );
        assert_eq!(
            reorg_rep.snapshot.balancer.surge_threshold_wad[b2],
            180_000_000_000_000_000
        );

        // 3. Disable `p_bal_1`'s dynamic fee hook (`hooksContract == ZERO`) and hydrate twice:
        //    stale hints for `hook_1a`, `hook_1b`, and `bancor_col_1` must all be evicted so
        //    subsequent hydrations send 0 speculative RPC calls to those dead targets while
        //    `p_bal_2` keeps hitting `hook_2` with exact parity.
        rpc.answer(
            bal_vault,
            balancer_ext::getHooksConfigCall { pool: p_bal_1 }.abi_encode(),
            (
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                Address::ZERO,
            )
                .abi_encode(),
        );
        let disabled_first = hydrate_pool_snapshot_with_store(&client, &hdr_b, &req, None, None)
            .await
            .unwrap();
        assert_eq!(disabled_first.hydrated_pools, 4);

        rpc.reset_counts();
        let disabled_second = hydrate_pool_snapshot_with_store(&client, &hdr_b, &req, None, None)
            .await
            .unwrap();
        assert_eq!(disabled_second.hydrated_pools, 4);
        assert_eq!(
            rpc.target_call_count(initial_hook),
            0,
            "evicted Balancer initial_hook must receive zero speculative calls"
        );
        assert_eq!(
            rpc.target_call_count(migrated_hook),
            0,
            "disabled Balancer migrated_hook must be evicted and receive zero speculative calls"
        );
        assert_eq!(
            rpc.target_call_count(bancor_col_1),
            0,
            "delisted Bancor collection hint must be evicted and receive zero speculative calls"
        );
        assert_eq!(
            rpc.target_call_count(peer_hook),
            2,
            "unrelated Balancer pool p_bal_2 must keep its live peer_hook speculative reads"
        );
        let b1_disabled = disabled_second
            .snapshot
            .balancer
            .addresses
            .iter()
            .position(|a| a.to_address() == p_bal_1)
            .unwrap();
        assert_eq!(
            disabled_second.snapshot.balancer.max_surge_fee_wad[b1_disabled],
            0
        );
        assert_eq!(
            disabled_second.snapshot.balancer.surge_threshold_wad[b1_disabled],
            0
        );
    }
}

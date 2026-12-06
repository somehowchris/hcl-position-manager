//! Wave 2C Generalized 14-Partition AMM Router & Conic Split Optimality Tests.
//!
//! Proves all 6 optimality & correctness invariants across the 29-protocol taxonomy:
//! 1. Stage-1 USD/decimal-normalized scoring: 6-dec deep USDC beats 18-dec dust DAI.
//! 2. Multi-protocol split across `CurveCrypto` + `UniV3` + `GyroElliptic` + `DiscreteBin` +
//!    `ShiftedCp` + `ProactivePmm` strictly beats every single-venue route net-of-gas and
//!    conserves exact `U256` sequential replay output.
//! 3. Singleton flash-accounting warm-gas discount (`UniV4` / `Balancer V3` / `Ekubo`) +
//!    wire-ABI L1 DA calldata byte parameterization beats equivalent cold-gas venues.
//! 4. 5–8 coin `Balancer` (`GenPowerConeT`) and `CurveNg` (`DirectedHypograph`) pools optimize
//!    cleanly through `clarabel`.
//! 5. `RouteRequest::exclude_protocol_ids` excludes one fork (`SushiSwapV2`) while still routing
//!    through `UniswapV2` under the same `PoolKindTag::UniV2`.
//! 6. `Top-3` parallel `(mid -> dst)` hub edges enable optimal 2nd-hop multi-pool splits on a
//!    2-hop trade.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "integration test suite constructs multi-family snapshots and uses plain integer arithmetic"
)]

use std::collections::BTreeSet;

use alloy_primitives::{Address, B256, I256, U256};
use hpm_domain::{
    AssetId, BlockRef, Chain, ProtocolId, ProtocolIdMask, ProtocolVersion, SwapWireAbi,
};
use hpm_pool_state::{
    AddressBytes, B256Bytes, BinFlavor, CustodyKind, GyroFlavor, HookPolicy, I256Bytes, PmmFlavor,
    PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag, PoolLocator, PoolSnapshot,
    PoolSnapshotHeader, PoolVenueMeta, RangeU32, ShiftedFlavor, SolidlyCurveKind,
    SubgraphFilterFlags, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
};
use hpm_protocols::amm_registry::{
    SINGLETON_GROUP_BALANCER_V3, SINGLETON_GROUP_EKUBO, SINGLETON_GROUP_NONE,
    SINGLETON_GROUP_UNIV4, gas_profile_for_wire_abi,
};
use hpm_protocols::math::{
    PoolOverlay, curve_crypto::newton_d, gyro::derive_eclp_params, quote_pool_swap,
};
use hpm_routing::{
    BASE_TX_GAS_UNITS, ConvexBackendUsed, ConvexRouter, GasContext, PathFamilies, ProtocolMask,
    RouteRequest, RoutingScratchpad, SolveBudget, TokenDemand, WAD, clmm_sqrt_ratio_at_tick,
    compute_discontinuous_gas_cost_for_legs, extract_candidate_subgraph, filter_eligible_pools,
    normalized_pool_score, solve_clarabel_conic,
};

const fn sample_block(chain: Chain) -> BlockRef {
    BlockRef {
        chain,
        number: 25_000_000,
        hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0xA9),
        state_root: B256::repeat_byte(0xA8),
        timestamp: 1_795_000_000,
    }
}

const fn synth_addr(byte: u8) -> Address {
    Address::repeat_byte(byte)
}

fn make_token(
    addr: Address,
    decimals: u8,
    base_price_hint_e18: u128,
    custody_kind: CustodyKind,
) -> TokenMeta {
    TokenMeta {
        address: AddressBytes::from(addr),
        decimals,
        flags: TokenFlags::NONE,
        custody_kind,
        base_price_hint_e18,
    }
}

const fn default_pool_flags() -> PoolFlags {
    PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE)
}

fn venue_meta_for(
    protocol_id: ProtocolId,
    version: ProtocolVersion,
    wire_abi: SwapWireAbi,
    anchor: Address,
    singleton_group: u16,
) -> PoolVenueMeta {
    let profile = gas_profile_for_wire_abi(wire_abi);
    PoolVenueMeta {
        protocol_id,
        version,
        wire_abi,
        venue_anchor: AddressBytes::from(anchor),
        base_gas_units: profile.base_gas_units,
        per_step_gas_units: profile.per_step_gas_units,
        singleton_group,
    }
}

const fn wad_i128(units: i128) -> i128 {
    units.saturating_mul(1_000_000_000_000_000_000)
}

fn push_clmm_row(
    clmm: &mut hpm_pool_state::ClmmSoA,
    pid: PoolId,
    addr: Address,
    liquidity: u128,
    fee_ppm: u32,
    tick_spacing: i32,
    ticks: &[(i32, i128)],
) {
    let start = u32::try_from(clmm.ticks.tick_idx.len()).expect("tick start");
    for &(t, ln) in ticks {
        clmm.ticks.tick_idx.push(t);
        clmm.ticks.liquidity_net.push(ln);
        clmm.ticks.liquidity_gross.push(ln.unsigned_abs().max(1));
    }
    let len = u32::try_from(ticks.len()).expect("tick len");
    let sqrt_p0 = clmm_sqrt_ratio_at_tick(0).expect("sqrt_p0");
    clmm.pool_ids.push(pid);
    clmm.addresses.push(AddressBytes::from(addr));
    clmm.sqrt_price_x96.push(U256Bytes::from(sqrt_p0));
    clmm.tick.push(0);
    clmm.liquidity.push(liquidity);
    clmm.fee_ppm.push(fee_ppm);
    clmm.tick_spacing.push(tick_spacing);
    clmm.tick_page_range.push(RangeU32 { start, len });
    clmm.hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-16, 16));
}

#[test]
fn stage1_deep_6dec_usdc_pool_beats_18dec_dust_dai_pool_in_candidate_ranking() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    // T0 = WETH (18 dec, $3,000), T1 = WBTC (8 dec, $60,000),
    // T2 = USDC (6 dec, $1), T3 = DAI (18 dec, $1), T4 = Native ETH (18 dec, $3,000)
    let tokens_priced = vec![
        make_token(
            synth_addr(0x10),
            18,
            3_000 * WAD,
            CustodyKind::FungibleErc20,
        ),
        make_token(
            synth_addr(0x11),
            8,
            60_000 * WAD,
            CustodyKind::FungibleErc20,
        ),
        make_token(synth_addr(0x12), 6, WAD, CustodyKind::FungibleErc20),
        make_token(synth_addr(0x13), 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];

    // 4 UniV2 pools forming two competing 2-hop paths: WETH -> USDC -> WBTC vs WETH -> DAI -> WBTC.
    // - Pool 0: WETH <-> USDC ($100M TVL: 33_333 ETH / 100_000_000 USDC = 1e14 raw!)
    // - Pool 1: USDC <-> WBTC ($100M TVL: 100_000_000 USDC = 1e14 raw / 1_666.66 WBTC = 1.66666e11 raw!)
    // - Pool 2: WETH <-> DAI  ($1k dust TVL: 0.333 ETH = 3.33e17 / 1_000 DAI = 1e21 raw — 1e7x larger raw!)
    // - Pool 3: DAI  <-> WBTC ($1k dust TVL: 1_000 DAI = 1e21 / 0.0166 WBTC = 1.66e6 raw)
    let pairs: [&[TokenId]; 4] = [
        &[TokenId(0), TokenId(2)],
        &[TokenId(2), TokenId(1)],
        &[TokenId(0), TokenId(3)],
        &[TokenId(3), TokenId(1)],
    ];
    let locators: Vec<PoolLocator> = (0u32..4)
        .map(|row_index| PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index,
        })
        .collect();
    let csr = PoolGraphCsr::build(5, &pairs, locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..4);

    let mut snap = PoolSnapshot::new(header, tokens_priced, csr, bitmaps);
    let reserves: [(u128, u128); 4] = [
        (33_333 * WAD, 100_000_000 * 1_000_000u128), // Pool 0: WETH/USDC ($100M)
        (100_000_000 * 1_000_000u128, 166_666_666_666u128), // Pool 1: USDC/WBTC ($100M)
        (333_333_333_333_333_333u128, 1_000 * WAD),  // Pool 2: WETH/DAI ($1k dust)
        (1_000 * WAD, 1_666_666u128),                // Pool 3: DAI/WBTC ($1k dust)
    ];
    for (idx, &(r0, r1)) in reserves.iter().enumerate() {
        let pid = PoolId(u32::try_from(idx).expect("pid"));
        snap.uni_v2.pool_ids.push(pid);
        snap.uni_v2.addresses.push(AddressBytes::from(synth_addr(
            0x30 + u8::try_from(idx).expect("u8"),
        )));
        snap.uni_v2.reserve0.push(r0);
        snap.uni_v2.reserve1.push(r1);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(105_000);
    }
    snap.validate_invariants().expect("valid snapshot");

    // 1. Direct score check with price hints: deep 6-dec USDC pool MUST strictly outrank 18-dec dust DAI pool!
    let usdc_pool_score = normalized_pool_score(&snap, PoolId(0));
    let dai_dust_score = normalized_pool_score(&snap, PoolId(2));
    assert!(
        usdc_pool_score > dai_dust_score,
        "deep $100M 6-dec USDC pool ({usdc_pool_score}) MUST beat $1k 18-dec dust DAI pool ({dai_dust_score})"
    );

    // 2. Stage-1 candidate path ranking for WETH -> WBTC MUST put USDC hub ahead of DAI dust!
    let eligible = filter_eligible_pools(
        &snap,
        ProtocolMask::NONE,
        SubgraphFilterFlags::DEFAULT_ROUTING,
        None,
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph = extract_candidate_subgraph(
        &snap,
        &eligible,
        TokenId(0),
        TokenId(1),
        2,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    assert!(subgraph.paths.len() >= 2);
    let top_path = subgraph.paths.first().expect("top path");
    assert_eq!(
        top_path.hops.first().expect("hop0").token_out,
        TokenId(2),
        "Stage-1 top candidate path must route via deep 6-dec USDC hub, not 18-dec dust DAI"
    );

    // 3. Even when `base_price_hint_e18 == 0` (hints absent), decimal-normalized fallback MUST still
    //    rank 100M 6-dec USDC ahead of 1k 18-dec DAI!
    let mut snap_unpriced = snap.clone();
    for tok in &mut snap_unpriced.tokens {
        tok.base_price_hint_e18 = 0;
    }
    let usdc_unpriced = normalized_pool_score(&snap_unpriced, PoolId(0));
    let dai_unpriced = normalized_pool_score(&snap_unpriced, PoolId(2));
    assert!(
        usdc_unpriced > dai_unpriced,
        "even without price hints, decimal-normalized 6-dec USDC ({usdc_unpriced}) MUST beat 18-dec dust DAI ({dai_unpriced})"
    );
}

#[test]
fn multi_protocol_split_across_six_new_families_beats_every_single_venue_net_of_gas() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    let tok0_addr = synth_addr(0x20);
    let tok1_addr = synth_addr(0x21);
    let tokens = vec![
        make_token(tok0_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(tok1_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];

    // 6 parallel direct pools on (T0, T1) spanning all 5 new PoolKindTags + UniV3:
    // 0: CurveCrypto (TwoCrypto-NG)
    // 1: UniV3 (CLMM)
    // 2: GyroElliptic (GyroE E-CLP)
    // 3: DiscreteBin (LiquidityBook)
    // 4: ShiftedCp (FluidDex)
    // 5: ProactivePmm (WooFiSpmm)
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::CurveCrypto,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::GyroElliptic,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::DiscreteBin,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::ShiftedCp,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::ProactivePmm,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let pairs: [&[TokenId]; 6] = [&[TokenId(0), TokenId(1)]; 6];
    let csr = PoolGraphCsr::build(3, &pairs, locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..6);

    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.venue_meta = vec![
        venue_meta_for(
            ProtocolId::CurveCryptoSwap,
            ProtocolVersion::Ng,
            SwapWireAbi::CurveV2Uint256,
            synth_addr(0x60),
            SINGLETON_GROUP_NONE,
        ),
        venue_meta_for(
            ProtocolId::UniswapV3,
            ProtocolVersion::V3,
            SwapWireAbi::UniV3Router02,
            synth_addr(0x61),
            SINGLETON_GROUP_NONE,
        ),
        venue_meta_for(
            ProtocolId::Gyroscope,
            ProtocolVersion::V3,
            SwapWireAbi::BalancerV3Router,
            synth_addr(0x62),
            SINGLETON_GROUP_BALANCER_V3,
        ),
        venue_meta_for(
            ProtocolId::TraderJoeLb,
            ProtocolVersion::V2_2,
            SwapWireAbi::LiquidityBook,
            synth_addr(0x63),
            SINGLETON_GROUP_NONE,
        ),
        venue_meta_for(
            ProtocolId::FluidDex,
            ProtocolVersion::V1,
            SwapWireAbi::FluidDex,
            synth_addr(0x64),
            SINGLETON_GROUP_NONE,
        ),
        venue_meta_for(
            ProtocolId::WooFi,
            ProtocolVersion::Spmm,
            SwapWireAbi::WooFiRouter,
            synth_addr(0x65),
            SINGLETON_GROUP_NONE,
        ),
    ];

    // Pool 0: CurveCrypto (2-coin TwoCrypto-NG)
    let cc_bal = U256::from(2_000u128 * WAD);
    let cc_a = U256::from(400_000u64);
    let cc_gamma = U256::from(145_000_000_000_000u64);
    let cc_d = newton_d(cc_a, cc_gamma, &[cc_bal, cc_bal]).expect("newton_d");
    snap.curve_crypto.pool_ids.push(PoolId(0));
    snap.curve_crypto
        .addresses
        .push(AddressBytes::from(synth_addr(0x70)));
    snap.curve_crypto.token_count.push(2);
    snap.curve_crypto
        .coin_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.curve_crypto.balances.push(U256Bytes::from(cc_bal));
    snap.curve_crypto.balances.push(U256Bytes::from(cc_bal));
    snap.curve_crypto
        .price_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_crypto
        .price_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_crypto
        .precisions
        .push(U256Bytes::from(U256::from(1u64)));
    snap.curve_crypto
        .precisions
        .push(U256Bytes::from(U256::from(1u64)));
    snap.curve_crypto.a.push(U256Bytes::from(cc_a));
    snap.curve_crypto.gamma.push(U256Bytes::from(cc_gamma));
    snap.curve_crypto.d.push(U256Bytes::from(cc_d));
    snap.curve_crypto.mid_fee.push(26_000_000);
    snap.curve_crypto.out_fee.push(45_000_000);
    snap.curve_crypto
        .fee_gamma
        .push(U256Bytes::from(U256::from(230_000_000_000_000u64)));
    snap.curve_crypto.admin_fee.push(5_000_000_000);

    // Pool 1: UniV3 CLMM
    let clmm_ticks = [(-2_000, wad_i128(2_500)), (2_000, -wad_i128(2_500))];
    push_clmm_row(
        &mut snap.uni_v3,
        PoolId(1),
        synth_addr(0x71),
        2_500 * WAD,
        500,
        10,
        &clmm_ticks,
    );

    // Pool 2: GyroElliptic (E-CLP symmetric around 1.0, [0.5, 2.0])
    let c = I256::try_from(707_106_781_186_547_524i128).expect("c");
    let s = I256::try_from(707_106_781_186_547_524i128).expect("s");
    let alpha = I256::try_from(500_000_000_000_000_000i128).expect("alpha");
    let beta = I256::try_from(2_000_000_000_000_000_000i128).expect("beta");
    let lambda = I256::try_from(2_000_000_000_000_000_000i128).expect("lambda");
    let gyro_p = derive_eclp_params(c, s, alpha, beta, lambda).expect("gyro eclp");
    snap.gyro.pool_ids.push(PoolId(2));
    snap.gyro
        .addresses
        .push(AddressBytes::from(synth_addr(0x72)));
    snap.gyro.flavor.push(GyroFlavor::GyroE);
    snap.gyro.token_range.push(RangeU32 { start: 0, len: 2 });
    snap.gyro
        .balances
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.gyro
        .balances
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.gyro
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.gyro
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.gyro.swap_fee_wad.push(1_000_000_000_000_000); // 10 bps
    snap.gyro.vault_version.push(3);
    snap.gyro.v2_pool_id.push(B256Bytes::default());
    snap.gyro.c.push(I256Bytes::from(gyro_p.c));
    snap.gyro.s.push(I256Bytes::from(gyro_p.s));
    snap.gyro.alpha.push(I256Bytes::from(gyro_p.alpha));
    snap.gyro.beta.push(I256Bytes::from(gyro_p.beta));
    snap.gyro.lambda.push(I256Bytes::from(gyro_p.lambda));
    snap.gyro
        .tau_alpha_x
        .push(I256Bytes::from(gyro_p.tau_alpha_x));
    snap.gyro
        .tau_alpha_y
        .push(I256Bytes::from(gyro_p.tau_alpha_y));
    snap.gyro
        .tau_beta_x
        .push(I256Bytes::from(gyro_p.tau_beta_x));
    snap.gyro
        .tau_beta_y
        .push(I256Bytes::from(gyro_p.tau_beta_y));
    snap.gyro.u.push(I256Bytes::from(gyro_p.u));
    snap.gyro.v.push(I256Bytes::from(gyro_p.v));
    snap.gyro.w.push(I256Bytes::from(gyro_p.w));
    snap.gyro.z.push(I256Bytes::from(gyro_p.z));
    snap.gyro.d_sq.push(I256Bytes::from(gyro_p.d_sq));

    // Pool 3: DiscreteBin (LFJ LiquidityBook v2.2 centered at bin 8_388_608 = price 1.0)
    let active_bin: i32 = 8_388_608;
    let bin_page = snap
        .discrete_bin
        .bins
        .push_page(&[
            (active_bin - 2, 0, 200 * WAD),
            (active_bin - 1, 0, 200 * WAD),
            (active_bin, 200 * WAD, 200 * WAD),
            (active_bin + 1, 200 * WAD, 0),
            (active_bin + 2, 200 * WAD, 0),
        ])
        .expect("bin page");
    snap.discrete_bin.pool_ids.push(PoolId(3));
    snap.discrete_bin
        .addresses
        .push(AddressBytes::from(synth_addr(0x73)));
    snap.discrete_bin.pool_key_id.push(B256Bytes::default());
    snap.discrete_bin.flavor.push(BinFlavor::LiquidityBook);
    snap.discrete_bin.active_id.push(active_bin);
    snap.discrete_bin.bin_step.push(25); // 25 bps per bin -> creates concavity across bins
    snap.discrete_bin.base_factor.push(5_000);
    snap.discrete_bin.var_fee_ctl.push(0);
    snap.discrete_bin.vol_accum.push(0);
    snap.discrete_bin.fee_a_in_ppm.push(1_000);
    snap.discrete_bin.fee_b_in_ppm.push(1_000);
    snap.discrete_bin.bin_page_range.push(bin_page);

    // Pool 4: ShiftedCp (Fluid DEX shifted constant product)
    snap.shifted_cp.pool_ids.push(PoolId(4));
    snap.shifted_cp
        .addresses
        .push(AddressBytes::from(synth_addr(0x74)));
    snap.shifted_cp.flavor.push(ShiftedFlavor::FluidDex);
    let imaginary = U256Bytes::from(U256::from(3_000_000_000_000_000u64));
    let cap = U256Bytes::from(U256::from(1_500_000_000_000_000u64));
    snap.shifted_cp
        .fluid_curves
        .push(Some(hpm_pool_state::FluidDualCurve {
            col_r0: imaginary,
            col_r1: imaginary,
            col_max_out_0: cap,
            col_max_out_1: cap,
            flags: hpm_pool_state::FluidDualCurve::COLLATERAL_ENABLED,
            ..hpm_pool_state::FluidDualCurve::default()
        }));
    snap.shifted_cp
        .real_r0
        .push(U256Bytes::from(U256::from(1_500u128 * WAD)));
    snap.shifted_cp
        .real_r1
        .push(U256Bytes::from(U256::from(1_500u128 * WAD)));
    snap.shifted_cp
        .virtual_r0
        .push(U256Bytes::from(U256::from(1_500u128 * WAD)));
    snap.shifted_cp
        .virtual_r1
        .push(U256Bytes::from(U256::from(1_500u128 * WAD)));
    snap.shifted_cp.fee_ppm_01.push(500);
    snap.shifted_cp.fee_ppm_10.push(500);

    // Pool 5: ProactivePmm (WooFi sPMM)
    snap.proactive_pmm.pool_ids.push(PoolId(5));
    snap.proactive_pmm
        .addresses
        .push(AddressBytes::from(synth_addr(0x75)));
    snap.proactive_pmm.flavor.push(PmmFlavor::WooFiSpmm);
    snap.proactive_pmm
        .reserve0
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.proactive_pmm
        .reserve1
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.proactive_pmm
        .guide_price_e18
        .push(U256Bytes::from(U256::from(WAD)));
    snap.proactive_pmm.k_e18.push(U256Bytes::from(U256::ZERO));
    snap.proactive_pmm
        .b0
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.proactive_pmm
        .q0
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.proactive_pmm.r_state.push(0);
    snap.proactive_pmm.lp_fee_e18.push(500_000_000_000_000); // 5 bps
    snap.proactive_pmm.mt_fee_e18.push(0);
    snap.proactive_pmm.spread_e18.push(500_000_000_000_000); // 5 bps spread
    snap.proactive_pmm.coeff_e18.push(100_000_000_000_000); // 1e-4 per WAD (5% impact at 500 WAD)
    snap.proactive_pmm
        .max_gamma_e18
        .push(500_000_000_000_000_000); // 50% cap

    snap.validate_invariants()
        .expect("6-family snapshot must pass all structural invariants");

    // Verify every single one of the 6 families quotes cleanly on its own!
    let probe = U256::from(50u128 * WAD);
    for pid in 0u32..6 {
        let q = quote_pool_swap(&snap, PoolId(pid), TokenId(0), TokenId(1), probe)
            .expect("each of the 6 pools must quote cleanly");
        assert!(q.amount_out > U256::ZERO, "pool {pid} must output > 0");
    }

    let a0 = AssetId::erc20(chain, tok0_addr);
    let a1 = AssetId::erc20(chain, tok1_addr);
    let amount_in = U256::from(1_200u128 * WAD);
    let gas_price_wei = 10_000_000u128; // 0.01 gwei Base L2
    let l1_base_fee_wei = Some(1_000_000_000u128);

    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a1, amount_in, U256::from(1u64)),
        a1,
        gas_price_wei,
    );
    req.l1_base_fee_wei = l1_base_fee_wei;
    req.max_hops = 1;
    req.max_splits = 6;
    req.top_m_candidates = 3;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let multi = router.route(&snap, &req).expect("multi-family split route");
    assert!(
        multi.best.legs.len() >= 3,
        "1,200 WAD across 6 finite-depth venues must split across >= 3 distinct venues, got {}",
        multi.best.legs.len()
    );

    // Exact input conservation + exact PoolOverlay U256 replay conservation + venue brand identity!
    let mut overlay = PoolOverlay::new(&snap);
    let mut sum_in = U256::ZERO;
    let mut sum_out = U256::ZERO;
    for leg in &multi.best.legs {
        sum_in += leg.amount_in;
        let expected_proto = snap
            .venue_meta(leg.pool_id)
            .expect("venue meta")
            .protocol_id;
        assert_eq!(
            leg.protocol_id, expected_proto,
            "SwapLeg.protocol_id must match venue_meta for pool {:?}",
            leg.pool_id
        );
        let replayed = overlay
            .apply_swap(leg.pool_id, TokenId(0), TokenId(1), leg.amount_in)
            .expect("overlay replay");
        assert_eq!(
            replayed.amount_out, leg.expected_amount_out,
            "exact U256 replay parity on pool {:?}",
            leg.pool_id
        );
        sum_out += replayed.amount_out;
    }
    assert_eq!(sum_in, amount_in, "exact U256 input conservation");
    assert_eq!(
        sum_out,
        multi.best.net_out_by_token.first().expect("net out").1,
        "exact U256 output conservation"
    );

    // Compare against best single-venue route (max_splits = 1) AND every individual pool alone!
    let mut single_req = req.clone();
    single_req.max_splits = 1;
    let single = router.route(&snap, &single_req).expect("single venue");
    assert!(
        multi.best.net_output_after_gas > single.best.net_output_after_gas,
        "6-family multi-protocol split net ({}) MUST strictly beat best single-venue route net ({})",
        multi.best.net_output_after_gas,
        single.best.net_output_after_gas
    );

    for pid in 0u32..6 {
        let mut only_one = single_req.clone();
        let mut allow = roaring::RoaringBitmap::new();
        allow.insert(pid);
        only_one.allowed_pools = Some(allow);
        if let Ok(one_res) = router.route(&snap, &only_one) {
            assert!(
                multi.best.net_output_after_gas > one_res.best.net_output_after_gas,
                "multi-family split net ({}) must beat pool {pid} alone ({})",
                multi.best.net_output_after_gas,
                one_res.best.net_output_after_gas
            );
        }
    }
}

#[test]
fn singleton_flash_accounting_warm_gas_beats_equivalent_cold_venues() {
    let chain = Chain::EthereumMainnet;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    let t0_addr = synth_addr(0x30);
    let t1_addr = synth_addr(0x31);
    let t2_addr = synth_addr(0x32);
    let tokens = vec![
        make_token(t0_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(t1_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(t2_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];

    // Two mathematically identical 2-hop paths T0 -> T1 -> T2:
    // - Cold path: Pool 0 (UniV3, T0->T1) -> Pool 1 (UniV3, T1->T2), singleton_group = 0, cold base = 112_000
    // - Warm singleton path: Pool 2 (UniV4, T0->T1) -> Pool 3 (UniV4, T1->T2), singleton_group = UNIV4,
    //   cold base = 112_000 on leg 1, warm base = 45_000 on leg 2!
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 1,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: default_pool_flags(),
            row_index: 1,
        },
    ];
    let pairs: [&[TokenId]; 4] = [
        &[TokenId(0), TokenId(1)],
        &[TokenId(1), TokenId(2)],
        &[TokenId(0), TokenId(1)],
        &[TokenId(1), TokenId(2)],
    ];
    let csr = PoolGraphCsr::build(4, &pairs, locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..4);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Give UniV3 cold legs the exact same base_gas_units (112_000) & per_step (30_000) as UniV4
    // so the ONLY difference is the singleton flash-accounting warm-gas discount on hop 2!
    let cold_meta = PoolVenueMeta {
        protocol_id: ProtocolId::UniswapV3,
        version: ProtocolVersion::V3,
        wire_abi: SwapWireAbi::UniV3Router02,
        venue_anchor: AddressBytes::from(synth_addr(0x80)),
        base_gas_units: 112_000,
        per_step_gas_units: 30_000,
        singleton_group: SINGLETON_GROUP_NONE,
    };
    let warm_meta = PoolVenueMeta {
        protocol_id: ProtocolId::UniswapV4,
        version: ProtocolVersion::V4,
        wire_abi: SwapWireAbi::UniV4Singleton,
        venue_anchor: AddressBytes::from(synth_addr(0x81)),
        base_gas_units: 112_000,
        per_step_gas_units: 30_000,
        singleton_group: SINGLETON_GROUP_UNIV4,
    };
    snap.venue_meta = vec![cold_meta, cold_meta, warm_meta, warm_meta];

    let ticks = [(-1_000, wad_i128(10_000)), (1_000, -wad_i128(10_000))];
    push_clmm_row(
        &mut snap.uni_v3,
        PoolId(0),
        synth_addr(0x90),
        10_000 * WAD,
        500,
        10,
        &ticks,
    );
    push_clmm_row(
        &mut snap.uni_v3,
        PoolId(1),
        synth_addr(0x91),
        10_000 * WAD,
        500,
        10,
        &ticks,
    );

    for (pid, addr_byte, c0, c1) in [
        (PoolId(2), 0x92u8, t0_addr, t1_addr),
        (PoolId(3), 0x93u8, t1_addr, t2_addr),
    ] {
        snap.uni_v4.pool_keys.push(UniV4PoolKey {
            currency0: AddressBytes::from(c0),
            currency1: AddressBytes::from(c1),
            fee: 500,
            tick_spacing: 10,
            hooks: AddressBytes::from(Address::ZERO),
        });
        snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
        push_clmm_row(
            &mut snap.uni_v4.clmm,
            pid,
            synth_addr(addr_byte),
            10_000 * WAD,
            500,
            10,
            &ticks,
        );
    }
    snap.validate_invariants().expect("valid singleton snap");

    let a0 = AssetId::erc20(chain, t0_addr);
    let a2 = AssetId::erc20(chain, t2_addr);
    let amount_in = U256::from(500u128 * WAD);
    let gas_price_wei = 20_000_000_000u128; // 20 gwei mainnet

    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a2, amount_in, U256::from(1u64)),
        a2,
        gas_price_wei,
    );
    req.max_hops = 2;
    req.max_splits = 1;
    req.top_m_candidates = 2;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let best_res = router.route(&snap, &req).expect("singleton route");
    assert_eq!(best_res.best.legs.len(), 2);
    let leg0 = best_res.best.legs.first().expect("leg0");
    let leg1 = best_res.best.legs.get(1).expect("leg1");
    assert_eq!(
        leg0.protocol_tag,
        PoolKindTag::UniV4,
        "shared UniV4 singleton must beat identical cold-gas UniV3 venues"
    );
    assert_eq!(leg1.protocol_tag, PoolKindTag::UniV4);
    assert_eq!(leg0.protocol_id, ProtocolId::UniswapV4);
    assert_eq!(leg1.protocol_id, ProtocolId::UniswapV4);
    assert_eq!(
        leg0.estimated_gas, 112_000,
        "1st singleton leg pays cold base"
    );
    assert_eq!(
        leg1.estimated_gas, 45_000,
        "2nd singleton leg receives warm flash-accounting discount (45k vs 112k)"
    );
    assert_eq!(
        best_res.best.expected_gas_units,
        2 * BASE_TX_GAS_UNITS + 24_000 + 25_000 + 3 * 35_000 + 112_000 + 45_000
    );

    // Compare explicitly against forcing the cold UniV3 path (Pools 0 & 1).
    let mut cold_req = req.clone();
    let mut cold_only = roaring::RoaringBitmap::new();
    cold_only.insert(0);
    cold_only.insert(1);
    cold_req.allowed_pools = Some(cold_only);
    let cold_res = router.route(&snap, &cold_req).expect("cold route");
    assert_eq!(
        cold_res.best.expected_gas_units,
        2 * BASE_TX_GAS_UNITS + 24_000 + 3 * 25_000 + 35_000 + 2 * 112_000
    );
    assert!(
        best_res.best.net_output_after_gas > cold_res.best.net_output_after_gas,
        "singleton warm-gas net ({}) MUST strictly beat cold-gas net ({})",
        best_res.best.net_output_after_gas,
        cold_res.best.net_output_after_gas
    );

    let direct_gas = GasContext {
        atomic_tx_batching: false,
        ..GasContext::new(0, None, a2, TokenId(2))
    };
    let (separate_gas, _, _) =
        compute_discontinuous_gas_cost_for_legs(&snap, direct_gas, &best_res.best.legs)
            .expect("direct holder gas");
    assert_eq!(separate_gas, 4 * BASE_TX_GAS_UNITS + 2 * (112_000 + 35_000));
    router.set_atomic_tx_batching(false);
    let mut singleton_only = req.clone();
    singleton_only.allowed_pools = Some([2, 3].into_iter().collect());
    let direct = router
        .route(&snap, &singleton_only)
        .expect("direct holder route");
    assert_eq!(direct.best.expected_gas_units, separate_gas);
    assert!(
        direct
            .best
            .legs
            .iter()
            .all(|leg| leg.estimated_gas == 112_000)
    );

    // Also verify wire-ABI L1 DA calldata byte parameterization & Ekubo singleton warm gas:
    let mut ekubo_snap = snap.clone();
    let ekubo_meta = venue_meta_for(
        ProtocolId::Ekubo,
        ProtocolVersion::V1,
        SwapWireAbi::EkuboCore,
        synth_addr(0x82),
        SINGLETON_GROUP_EKUBO,
    );
    if let Some(slot) = ekubo_snap.venue_meta.get_mut(2) {
        *slot = ekubo_meta;
    }
    if let Some(slot) = ekubo_snap.venue_meta.get_mut(3) {
        *slot = ekubo_meta;
    }
    let gas_ctx_l2 = GasContext::new(1_000_000, Some(50_000_000_000), a2, TokenId(2));
    let (ekubo_gas, _, ekubo_da_cost) =
        compute_discontinuous_gas_cost_for_legs(&ekubo_snap, gas_ctx_l2, &best_res.best.legs)
            .expect("ekubo legs gas");
    let (univ4_gas, _, univ4_da_cost) =
        compute_discontinuous_gas_cost_for_legs(&snap, gas_ctx_l2, &best_res.best.legs)
            .expect("univ4 legs gas");
    // EkuboCore (90k cold + 38k warm, 196B L1 DA) < UniV4Singleton (112k cold + 45k warm, 1156B L1 DA).
    assert_eq!(
        ekubo_gas,
        2 * BASE_TX_GAS_UNITS + 24_000 + 3 * 25_000 + 35_000 + 90_000 + 38_000
    );
    assert_eq!(
        univ4_gas,
        2 * BASE_TX_GAS_UNITS + 24_000 + 25_000 + 3 * 35_000 + 112_000 + 45_000
    );
    assert!(
        ekubo_da_cost < univ4_da_cost,
        "smaller SwapWireAbi l1_calldata_bytes (Ekubo 196B) must yield strictly lower L1 DA fee than UniV4 (1156B)"
    );
}

#[test]
fn five_to_eight_coin_curve_and_balancer_pools_optimize_through_clarabel() {
    let chain = Chain::EthereumMainnet;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    // 8 ERC-20 tokens (TokenId 0..8) + Native ETH (TokenId 8)
    let mut tokens = Vec::with_capacity(9);
    for i in 0u8..8 {
        tokens.push(make_token(
            synth_addr(0x40 + i),
            18,
            WAD,
            CustodyKind::FungibleErc20,
        ));
    }
    tokens.push(make_token(
        Address::ZERO,
        18,
        3_000 * WAD,
        CustodyKind::Native,
    ));

    // Pool 0: 6-coin Balancer Weighted pool (tokens 0..6, GenPowerConeT(6, 1))
    // Pool 1: 8-coin CurveNg StableSwap-NG pool (tokens 0..8, DirectedHypograph)
    let bal_toks: [TokenId; 6] = [
        TokenId(0),
        TokenId(1),
        TokenId(2),
        TokenId(3),
        TokenId(4),
        TokenId(5),
    ];
    let curve_toks: [TokenId; 8] = [
        TokenId(0),
        TokenId(1),
        TokenId(2),
        TokenId(3),
        TokenId(4),
        TokenId(5),
        TokenId(6),
        TokenId(7),
    ];
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::Balancer,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::CurveNg,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let csr = PoolGraphCsr::build(9, &[&bal_toks, &curve_toks], locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..2);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Populate 6-coin Balancer weighted pool (weights sum to exact WAD).
    snap.balancer.pool_ids.push(PoolId(0));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_addr(0xA0)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 6 });
    let base_w = WAD / 6;
    let rem_w = WAD - base_w * 5;
    for i in 0..6 {
        snap.balancer
            .balances
            .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
        let w = if i == 5 { rem_w } else { base_w };
        snap.balancer
            .weights_wad
            .push(U256Bytes::from(U256::from(w)));
        snap.balancer
            .scaling_factors
            .push(U256Bytes::from(U256::from(WAD)));
    }
    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000); // 10 bps
    snap.balancer.amplification.push(0);

    // Populate 8-coin CurveNg StableSwap-NG pool.
    snap.curve_ng.pool_ids.push(PoolId(1));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(synth_addr(0xA1)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 8 });
    for _ in 0..8 {
        snap.curve_ng
            .balances
            .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
        snap.curve_ng
            .stored_rates
            .push(U256Bytes::from(U256::from(WAD)));
    }
    snap.curve_ng.initial_a.push(5_000);
    snap.curve_ng.future_a.push(5_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(0);
    snap.curve_ng.admin_fee.push(0);

    snap.validate_invariants()
        .expect("6-coin Balancer + 8-coin CurveNg snapshot must be valid");

    // 1. Direct Stage-2 Clarabel conic solve MUST accept both the 6-coin & 8-coin pools!
    let eligible = filter_eligible_pools(
        &snap,
        ProtocolMask::NONE,
        SubgraphFilterFlags::DEFAULT_ROUTING,
        None,
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph = extract_candidate_subgraph(
        &snap,
        &eligible,
        TokenId(0),
        TokenId(5),
        1,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    assert_eq!(subgraph.pools.len(), 2);

    let amount_in = U256::from(1_500u128 * WAD);
    let conic = solve_clarabel_conic(
        &snap,
        &subgraph,
        amount_in,
        SolveBudget::DETERMINISTIC,
        &mut scratch,
    )
    .expect("clarabel MUST solve 6-coin Balancer + 8-coin CurveNg cleanly");
    assert_eq!(conic.backend, ConvexBackendUsed::ClarabelConic);
    assert_eq!(
        conic.paths.len(),
        2,
        "clarabel should split across both 6-coin Balancer and 8-coin CurveNg pools"
    );

    // 2. End-to-end ConvexRouter::route beats either 6-coin or 8-coin pool alone!
    let a0 = AssetId::erc20(chain, synth_addr(0x40));
    let a5 = AssetId::erc20(chain, synth_addr(0x45));
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a5, amount_in, U256::from(1u64)),
        a5,
        0,
    );
    req.max_hops = 1;
    req.max_splits = 2;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let split_res = router.route(&snap, &req).expect("split route");
    let mut single_req = req;
    single_req.max_splits = 1;
    let single_res = router.route(&snap, &single_req).expect("single route");

    assert_eq!(split_res.best.legs.len(), 2);
    assert!(
        split_res.best.net_output_after_gas > single_res.best.net_output_after_gas,
        "splitting across 6-coin Balancer + 8-coin CurveNg ({}) must strictly beat either alone ({})",
        split_res.best.net_output_after_gas,
        single_res.best.net_output_after_gas
    );
}

#[test]
fn exclude_protocol_ids_excludes_sushiswap_v2_while_routing_uniswap_v2() {
    let chain = Chain::EthereumMainnet;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    let t0_addr = synth_addr(0x50);
    let t1_addr = synth_addr(0x51);
    let tokens = vec![
        make_token(t0_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(t1_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];

    // Two PoolKindTag::UniV2 pools on (T0, T1):
    // Pool 0: SushiSwapV2 (deeper & lower fee -> preferred by default!)
    // Pool 1: UniswapV2   (smaller -> chosen when SushiSwapV2 is excluded by ProtocolIdMask!)
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 1,
        },
    ];
    let csr = PoolGraphCsr::build(
        3,
        &[&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]],
        locators,
    )
    .expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..2);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    snap.venue_meta = vec![
        venue_meta_for(
            ProtocolId::SushiSwapV2,
            ProtocolVersion::V2,
            SwapWireAbi::UniV2,
            synth_addr(0xB0),
            SINGLETON_GROUP_NONE,
        ),
        venue_meta_for(
            ProtocolId::UniswapV2,
            ProtocolVersion::V2,
            SwapWireAbi::UniV2,
            synth_addr(0xB1),
            SINGLETON_GROUP_NONE,
        ),
    ];

    // Pool 0 (SushiSwapV2): 50,000 WAD reserves, 25 bps fee
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xC0)));
    snap.uni_v2.reserve0.push(50_000 * WAD);
    snap.uni_v2.reserve1.push(50_000 * WAD);
    snap.uni_v2.fee_bps.push(25);
    snap.uni_v2.gas_overhead.push(105_000);

    // Pool 1 (UniswapV2): 10,000 WAD reserves, 30 bps fee
    snap.uni_v2.pool_ids.push(PoolId(1));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xC1)));
    snap.uni_v2.reserve0.push(10_000 * WAD);
    snap.uni_v2.reserve1.push(10_000 * WAD);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(105_000);
    snap.validate_invariants().expect("valid fork snap");

    let a0 = AssetId::erc20(chain, t0_addr);
    let a1 = AssetId::erc20(chain, t1_addr);
    let amount_in = U256::from(100u128 * WAD);

    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a1, amount_in, U256::from(1u64)),
        a1,
        1_000_000,
    );
    req.max_hops = 1;
    req.max_splits = 1;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let default_res = router.route(&snap, &req).expect("default route");
    let default_leg = default_res.best.legs.first().expect("leg");
    assert_eq!(default_leg.pool_id, PoolId(0));
    assert_eq!(default_leg.protocol_tag, PoolKindTag::UniV2);
    assert_eq!(
        default_leg.protocol_id,
        ProtocolId::SushiSwapV2,
        "unfiltered route must preserve SushiSwapV2 brand identity from venue_meta"
    );

    // Exclude ONLY SushiSwapV2 via exclude_protocol_ids while keeping PoolKindTag::UniV2 allowed!
    let mut filtered_req = req;
    filtered_req.exclude_protocol_ids = ProtocolIdMask::from_protocol(ProtocolId::SushiSwapV2);
    let filtered_res = router
        .route(&snap, &filtered_req)
        .expect("filtered route via UniswapV2");
    let filtered_leg = filtered_res.best.legs.first().expect("filtered leg");
    assert_eq!(filtered_leg.pool_id, PoolId(1));
    assert_eq!(filtered_leg.protocol_tag, PoolKindTag::UniV2);
    assert_eq!(
        filtered_leg.protocol_id,
        ProtocolId::UniswapV2,
        "exclude_protocol_ids(SushiSwapV2) must route cleanly through UniswapV2"
    );
}

#[test]
fn top3_hub_edges_enable_optimal_second_hop_multi_pool_split() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    let t0_addr = synth_addr(0x60);
    let hub_addr = synth_addr(0x61);
    let t2_addr = synth_addr(0x62);
    let tokens = vec![
        make_token(t0_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(hub_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(t2_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];

    // 2-hop topology T0 -> HUB -> T2 with ZERO direct T0 <-> T2 pool:
    // - Pool 0 (UniV2):   T0  <-> HUB (deep: 100,000 WAD each, 5 bps)
    // - Pool 1 (UniV2):   HUB <-> T2  (3,000 WAD each, 30 bps)
    // - Pool 2 (AeroV2):  HUB <-> T2  (3,000 WAD each, 30 bps)
    // - Pool 3 (ShiftedCp): HUB <-> T2 (2,000 real + 1,000 virtual each, 30 bps)
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 1,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::ShiftedCp,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let pairs: [&[TokenId]; 4] = [
        &[TokenId(0), TokenId(1)],
        &[TokenId(1), TokenId(2)],
        &[TokenId(1), TokenId(2)],
        &[TokenId(1), TokenId(2)],
    ];
    let csr = PoolGraphCsr::build(4, &pairs, locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..4);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Pool 0: deep T0 -> HUB
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xD0)));
    snap.uni_v2.reserve0.push(100_000 * WAD);
    snap.uni_v2.reserve1.push(100_000 * WAD);
    snap.uni_v2.fee_bps.push(5);
    snap.uni_v2.gas_overhead.push(105_000);

    // Pool 1: HUB -> T2 (UniV2)
    snap.uni_v2.pool_ids.push(PoolId(1));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xD1)));
    snap.uni_v2.reserve0.push(3_000 * WAD);
    snap.uni_v2.reserve1.push(3_000 * WAD);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(105_000);

    // Pool 2: HUB -> T2 (AeroV2 Volatile)
    snap.aero_v2.pool_ids.push(PoolId(2));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xD2)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(3_000u128 * WAD)));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(3_000u128 * WAD)));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2.fee_ppm.push(3_000);

    // Pool 3: HUB -> T2 (ShiftedCp)
    snap.shifted_cp.pool_ids.push(PoolId(3));
    snap.shifted_cp
        .addresses
        .push(AddressBytes::from(synth_addr(0xD3)));
    snap.shifted_cp.flavor.push(ShiftedFlavor::FluidDex);
    let imaginary = U256Bytes::from(U256::from(3_000_000_000_000_000u64));
    let cap = U256Bytes::from(U256::from(1_500_000_000_000_000u64));
    snap.shifted_cp
        .fluid_curves
        .push(Some(hpm_pool_state::FluidDualCurve {
            col_r0: imaginary,
            col_r1: imaginary,
            col_max_out_0: cap,
            col_max_out_1: cap,
            flags: hpm_pool_state::FluidDualCurve::COLLATERAL_ENABLED,
            ..hpm_pool_state::FluidDualCurve::default()
        }));
    snap.shifted_cp
        .real_r0
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.shifted_cp
        .real_r1
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.shifted_cp
        .virtual_r0
        .push(U256Bytes::from(U256::from(1_000u128 * WAD)));
    snap.shifted_cp
        .virtual_r1
        .push(U256Bytes::from(U256::from(1_000u128 * WAD)));
    snap.shifted_cp.fee_ppm_01.push(3_000);
    snap.shifted_cp.fee_ppm_10.push(3_000);

    snap.validate_invariants().expect("valid top3 hub snap");

    // 1. Stage-1 Top-3 `best_to_dst` MUST retain all 3 parallel 2nd-hop paths!
    let eligible = filter_eligible_pools(
        &snap,
        ProtocolMask::NONE,
        SubgraphFilterFlags::DEFAULT_ROUTING,
        None,
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph = extract_candidate_subgraph(
        &snap,
        &eligible,
        TokenId(0),
        TokenId(2),
        2,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    assert_eq!(
        subgraph.paths.len(),
        3,
        "Top-3 best_to_dst must preserve all 3 parallel (HUB -> T2) paths"
    );
    let second_hop_pools: BTreeSet<PoolId> = subgraph
        .paths
        .iter()
        .filter_map(|p| p.hops.get(1).map(|h| h.pool_id))
        .collect();
    assert_eq!(
        second_hop_pools,
        BTreeSet::from([PoolId(1), PoolId(2), PoolId(3)]),
        "all 3 parallel 2nd-hop pools must survive Stage-1"
    );

    // 2. End-to-end 2-hop trade splits across multiple 2nd-hop pools and strictly beats single-path!
    let a0 = AssetId::erc20(chain, t0_addr);
    let a2 = AssetId::erc20(chain, t2_addr);
    let amount_in = U256::from(1_000u128 * WAD);
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a2, amount_in, U256::from(1u64)),
        a2,
        10_000_000,
    );
    req.max_hops = 2;
    req.max_splits = 3;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let split_res = router.route(&snap, &req).expect("2-hop split route");
    let used_second_hops: BTreeSet<PoolId> = split_res
        .best
        .legs
        .iter()
        .filter(|l| l.token_out == a2)
        .map(|l| l.pool_id)
        .collect();
    assert!(
        used_second_hops.len() >= 2,
        "2-hop trade must split across >= 2 parallel 2nd-hop pools, got {used_second_hops:?}"
    );

    let mut single_req = req;
    single_req.max_splits = 1;
    let single_res = router
        .route(&snap, &single_req)
        .expect("single 2-hop route");
    assert!(
        split_res.best.net_output_after_gas > single_res.best.net_output_after_gas,
        "2nd-hop multi-pool split net ({}) MUST strictly beat single 2-hop path net ({})",
        split_res.best.net_output_after_gas,
        single_res.best.net_output_after_gas
    );
}

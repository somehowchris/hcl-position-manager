//! Reproducible 2-vCPU Criterion benchmarks for `hpm-routing` over a realistic 10,000-pool
//! synthetic CSR/SoA/Roaring snapshot (`SPEC-06 §7`, `ADR-021`).

use std::hint::black_box;

use alloy_primitives::{Address, B256, U256};
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{AssetId, AssetKind, BlockRef, Chain};
use hpm_pool_state::{
    AddressBytes, CustodyKind, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId, PoolKindTag,
    PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SolidlyCurveKind, SubgraphFilterFlags,
    TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes,
};
use hpm_routing::{
    BudgetGate, ConvexRouter, GasContext, NettingMode, PathFamilies, ProtocolMask, RouteRequest,
    RoutedTrade, RoutingResultV2, RoutingScratchpad, SolveBudget, SolveClock, TokenDemand,
    TradeOutcome, clmm_sqrt_ratio_at_tick, extract_candidate_subgraph, filter_eligible_pools,
    quantize_split_amounts_u256, replay_split_sequential, select_active_sets_with_fixed_gas,
    solve_clarabel_conic, solve_exact_in_for_out, solve_fast_convex_split,
};

const fn synth_address(id: u32) -> Address {
    let mut bytes = [0u8; 20];
    let le = id.to_le_bytes();
    bytes[0] = 0xAA;
    bytes[16] = le[0];
    bytes[17] = le[1];
    bytes[18] = le[2];
    bytes[19] = le[3];
    Address::new(bytes)
}

/// Builds a realistic 10,000-pool synthetic CSR/SoA/Roaring snapshot with high-degree hub tokens
/// (`WETH` / `USDC` touching > 2,000 indexed pools) and mixed `UniV2` / `AeroV2` / `UniV3` / Balancer
/// liquidity on the primary benchmark pair `(TokenId(0) -> TokenId(1))`.
#[expect(
    clippy::too_many_lines,
    reason = "self-contained deterministic 10k-pool benchmark fixture setup"
)]
fn build_10k_pool_benchmark_snapshot() -> Option<(PoolSnapshot, BlockRef)> {
    const NUM_TOKENS: u32 = 1_024;
    const NUM_POOLS: u32 = 10_000;

    let mut tokens = Vec::with_capacity(usize::try_from(NUM_TOKENS).ok()?);
    for i in 0..NUM_TOKENS {
        let (decimals, price_hint, custody) = match i {
            0 => (
                18u8,
                3_000_000_000_000_000_000_000u128,
                CustodyKind::FungibleErc20,
            ), // synthetic WETH ($3k)
            1 | 2 => (
                6u8,
                1_000_000_000_000_000_000u128,
                CustodyKind::FungibleErc20,
            ), // synthetic USDC / USDT ($1)
            3 => (
                8u8,
                90_000_000_000_000_000_000_000u128,
                CustodyKind::FungibleErc20,
            ), // synthetic WBTC ($90k)
            4 => (
                18u8,
                3_500_000_000_000_000_000_000u128,
                CustodyKind::VaultShare,
            ), // synthetic wstETH
            5 => (
                18u8,
                1_000_000_000_000_000_000u128,
                CustodyKind::FungibleErc20,
            ), // synthetic DAI
            6 => (18u8, 3_000_000_000_000_000_000_000u128, CustodyKind::Native), // native ETH
            _ => (
                18u8,
                10_000_000_000_000_000_000u128,
                CustodyKind::FungibleErc20,
            ),
        };
        let addr = if i == 6 {
            Address::ZERO
        } else {
            synth_address(i.saturating_add(1))
        };
        tokens.push(TokenMeta {
            address: AddressBytes::from(addr),
            decimals,
            flags: TokenFlags::NONE,
            custody_kind: custody,
            base_price_hint_e18: price_hint,
        });
    }

    let flags =
        PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE);
    let mut pairs: Vec<[TokenId; 2]> = Vec::with_capacity(usize::try_from(NUM_POOLS).ok()?);
    let mut locators: Vec<PoolLocator> = Vec::with_capacity(usize::try_from(NUM_POOLS).ok()?);

    // Reserve first 6 pools for deep multi-protocol liquidity on WETH (0) <-> USDC (1) + hub (2) USDT:
    // Pool 0: UniV2 WETH/USDC (500 WETH / 1.5M USDC, 30 bps)
    // Pool 1: AeroV2 Volatile WETH/USDC (400 WETH / 1.2M USDC, 20 bps)
    // Pool 2: Balancer Weighted 50/50 WETH/USDC (350 WETH / 1.05M USDC, 15 bps)
    // Pool 3: UniV3 CLMM WETH/USDC (active hydrated ticks around 0)
    // Pool 4: UniV2 WETH/USDT (600 WETH / 1.8M USDT, 25 bps)
    // Pool 5: AeroV2 Stable USDT/USDC (5M USDT / 5M USDC, 4 bps)
    pairs.push([TokenId(0), TokenId(1)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags,
        row_index: 0,
    });
    pairs.push([TokenId(0), TokenId(1)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::AeroV2,
        flags,
        row_index: 0,
    });
    pairs.push([TokenId(0), TokenId(1)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::Balancer,
        flags,
        row_index: 0,
    });
    pairs.push([TokenId(0), TokenId(1)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::UniV3,
        flags,
        row_index: 0,
    });
    pairs.push([TokenId(0), TokenId(2)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::UniV2,
        flags,
        row_index: 1,
    });
    pairs.push([TokenId(2), TokenId(1)]);
    locators.push(PoolLocator {
        protocol_tag: PoolKindTag::AeroV2,
        flags,
        row_index: 1,
    });

    let mut next_univ2_row: u32 = 2;
    for p in 6..NUM_POOLS {
        // High-degree hub distribution: tokens 0..=3 each touch > 2,000 pools!
        let hub = TokenId(p % 4);
        let tail = TokenId((p % (NUM_TOKENS.saturating_sub(7))).saturating_add(7));
        pairs.push([hub, tail]);
        locators.push(PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags,
            row_index: next_univ2_row,
        });
        next_univ2_row = next_univ2_row.saturating_add(1);
    }

    let slices: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let csr = PoolGraphCsr::build(NUM_TOKENS, &slices, locators).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..NUM_POOLS);
    bitmaps.touching_hubs.insert_range(0..NUM_POOLS);

    let block_ref = BlockRef {
        chain: Chain::Base,
        number: 63_500_000,
        hash: B256::repeat_byte(0x42),
        parent_hash: B256::repeat_byte(0x41),
        state_root: B256::repeat_byte(0x40),
        timestamp: 1_795_100_000,
    };
    let header = PoolSnapshotHeader::from_block_ref(block_ref);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Populate UniV2 rows (row 0 = pool 0, row 1 = pool 4, rows 2.. = background pools).
    let eth_1e18 = 1_000_000_000_000_000_000u128;
    let usdc_1e6 = 1_000_000u128;
    // Row 0: Pool 0 (WETH/USDC)
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_000)));
    snap.uni_v2.reserve0.push(500u128.saturating_mul(eth_1e18));
    snap.uni_v2
        .reserve1
        .push(1_500_000u128.saturating_mul(usdc_1e6));
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);

    // Row 1: Pool 4 (WETH/USDT)
    snap.uni_v2.pool_ids.push(PoolId(4));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_004)));
    snap.uni_v2.reserve0.push(600u128.saturating_mul(eth_1e18));
    snap.uni_v2
        .reserve1
        .push(1_800_000u128.saturating_mul(usdc_1e6));
    snap.uni_v2.fee_bps.push(25);
    snap.uni_v2.gas_overhead.push(95_000);

    // Background pools hold $200k of each side at the tokens' hint prices, in token units, so
    // a route through them trades near the hint prices instead of across raw-unit mispricing.
    for p in 6..NUM_POOLS {
        let [hub, tail] = *pairs.get(usize::try_from(p).ok()?)?;
        snap.uni_v2.pool_ids.push(PoolId(p));
        snap.uni_v2.addresses.push(AddressBytes::from(synth_address(
            10_000u32.saturating_add(p),
        )));
        snap.uni_v2
            .reserve0
            .push(hint_priced_reserve(snap.token_meta(hub)?)?);
        snap.uni_v2
            .reserve1
            .push(hint_priced_reserve(snap.token_meta(tail)?)?);
        snap.uni_v2.fee_bps.push(30);
        snap.uni_v2.gas_overhead.push(95_000);
    }

    // Populate AeroV2 rows: Row 0 = Pool 1 (Volatile WETH/USDC), Row 1 = Pool 5 (Stable USDT/USDC).
    snap.aero_v2.pool_ids.push(PoolId(1));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_001)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
    snap.aero_v2.reserve0.push(U256Bytes::from(U256::from(
        400u128.saturating_mul(eth_1e18),
    )));
    snap.aero_v2.reserve1.push(U256Bytes::from(U256::from(
        1_200_000u128.saturating_mul(usdc_1e6),
    )));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(eth_1e18)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(usdc_1e6)));
    snap.aero_v2.fee_ppm.push(2_000);

    snap.aero_v2.pool_ids.push(PoolId(5));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_address(10_005)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2.reserve0.push(U256Bytes::from(U256::from(
        5_000_000u128.saturating_mul(usdc_1e6),
    )));
    snap.aero_v2.reserve1.push(U256Bytes::from(U256::from(
        5_000_000u128.saturating_mul(usdc_1e6),
    )));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(usdc_1e6)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(usdc_1e6)));
    snap.aero_v2.fee_ppm.push(400);

    // Populate Balancer row 0: Pool 2 (50/50 Weighted WETH/USDC).
    snap.balancer.pool_ids.push(PoolId(2));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_address(10_002)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer.balances.push(U256Bytes::from(U256::from(
        350u128.saturating_mul(eth_1e18),
    )));
    snap.balancer.balances.push(U256Bytes::from(U256::from(
        1_050_000u128.saturating_mul(usdc_1e6),
    )));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(500_000_000_000_000_000u128)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(eth_1e18)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(
            1_000_000_000_000u128.saturating_mul(eth_1e18),
        )));
    snap.balancer.swap_fee_wad.push(1_500_000_000_000_000u64); // 0.15%
    snap.balancer.amplification.push(0);

    // Populate UniV3 row 0: Pool 3 (WETH/USDC CLMM around price 3000 USDC/WETH = 3000 * 10^-12).
    // Tick for 3000e-12: ln(3e-9) / ln(1.0001) ≈ -196_255.
    let active_tick = -196_255;
    let sqrt_p = clmm_sqrt_ratio_at_tick(active_tick).ok()?;
    let tick_entries = [
        (-202_260, 40_000_000_000_000_000_000i128),
        (-199_260, 20_000_000_000_000_000_000i128),
        (-193_260, -20_000_000_000_000_000_000i128),
        (-190_260, -40_000_000_000_000_000_000i128),
    ];
    let range = snap.uni_v3.ticks.push_page(&tick_entries)?;
    snap.uni_v3.pool_ids.push(PoolId(3));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_address(10_003)));
    snap.uni_v3.sqrt_price_x96.push(U256Bytes::from(sqrt_p));
    snap.uni_v3.tick.push(active_tick);
    snap.uni_v3.liquidity.push(60_000_000_000_000_000_000u128);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(range);
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-80, -73));

    Some((snap, block_ref))
}

/// Units of a token worth $200k at its price hint: `200_000 · 10^decimals · 1e18 / hint`.
fn hint_priced_reserve(meta: &TokenMeta) -> Option<u128> {
    let scale = U256::from(10u64).checked_pow(U256::from(meta.decimals))?;
    let units = U256::from(200_000u64)
        .checked_mul(scale)?
        .checked_mul(U256::from(1_000_000_000_000_000_000u128))?
        .checked_div(U256::from(meta.base_price_hint_e18))?;
    u128::try_from(units).ok()
}

#[expect(
    clippy::too_many_lines,
    reason = "single Criterion benchmark group registering all 5 routing stages cleanly"
)]
fn bench_routing(c: &mut Criterion) {
    let Some((snap, block_ref)) = build_10k_pool_benchmark_snapshot() else {
        return;
    };

    let weth_asset = AssetId::erc20(Chain::Base, synth_address(1));
    let usdc_asset = AssetId::erc20(Chain::Base, synth_address(2));
    let trade_size = U256::from(150_000_000_000_000_000_000u128); // 150 WETH (~$450k deep trade)

    let eligible = filter_eligible_pools(
        &snap,
        ProtocolMask::NONE,
        SubgraphFilterFlags::DEFAULT_ROUTING,
        None,
    );
    let mut scratch = RoutingScratchpad::new();
    let Ok(subgraph) = extract_candidate_subgraph(
        &snap,
        &eligible,
        TokenId(0),
        TokenId(1),
        3,
        PathFamilies::Mixed,
        &mut scratch,
    ) else {
        return;
    };

    let mut group = c.benchmark_group("hpm_routing_10k");

    group.bench_function("stage1_roaring_and_csr_prune_10k_pools", |b| {
        let mut local_scratch = RoutingScratchpad::new();
        b.iter(|| {
            let elig = filter_eligible_pools(
                black_box(&snap),
                black_box(ProtocolMask::NONE),
                black_box(SubgraphFilterFlags::DEFAULT_ROUTING),
                None,
            );
            extract_candidate_subgraph(
                black_box(&snap),
                &elig,
                black_box(TokenId(0)),
                black_box(TokenId(1)),
                3,
                PathFamilies::Mixed,
                &mut local_scratch,
            )
            .ok()
        });
    });

    group.bench_function("stage2_clarabel_conic_multi_pool_split", |b| {
        let mut local_scratch = RoutingScratchpad::new();
        b.iter(|| {
            solve_clarabel_conic(
                black_box(&snap),
                black_box(&subgraph),
                black_box(trade_size),
                SolveBudget::WallClock { ms: 150 },
                &mut local_scratch,
            )
            .ok()
        });
    });

    let Ok(conic_seed) = solve_clarabel_conic(
        &snap,
        &subgraph,
        trade_size,
        SolveBudget::WallClock { ms: 150 },
        &mut scratch,
    ) else {
        return;
    };
    let path_refs: Vec<_> = subgraph.paths.iter().collect();
    let fast_seed = solve_fast_convex_split(&snap, &path_refs, trade_size).ok();
    let mut seeds = vec![conic_seed.clone()];
    if let Some(fs) = fast_seed {
        seeds.push(fs);
    }

    let gas_ctx = GasContext::new(50_000_000, Some(2_000_000_000), usdc_asset, TokenId(1));

    // No deadline and no binding cap, as the former `None` deadline.
    let clock = SolveClock::default();
    let gate = BudgetGate::new(SolveBudget::DETERMINISTIC, &clock);
    group.bench_function("stage3_fixed_gas_active_set_prune", |b| {
        b.iter(|| {
            select_active_sets_with_fixed_gas(
                black_box(&snap),
                Chain::Base,
                black_box(&subgraph),
                black_box(&seeds),
                black_box(trade_size),
                4,
                50,
                3,
                gas_ctx,
                &gate,
            )
            .ok()
        });
    });

    let replay_paths: Vec<_> = conic_seed.paths.iter().collect();
    let Ok(split_amts) = quantize_split_amounts_u256(trade_size, &conic_seed.weights, 0) else {
        return;
    };
    group.bench_function("stage4_exact_u256_sequential_replay", |b| {
        b.iter(|| {
            replay_split_sequential(
                black_box(&snap),
                Chain::Base,
                black_box(&replay_paths),
                black_box(&split_amts),
                50,
            )
            .ok()
        });
    });

    let request = RouteRequest::single_swap(
        block_ref,
        TokenDemand::simple(weth_asset, usdc_asset, trade_size, U256::ZERO),
        usdc_asset,
        50_000_000,
    );
    group.bench_function("hydration_preflight_warm_10k_pools", |b| {
        let mut router = ConvexRouter::new();
        assert!(
            matches!(
                router.candidate_pools_for_hydration(&snap, &request),
                Ok(pools) if pools.is_empty()
            ),
            "the 10k fixture should already have all route pages"
        );
        b.iter(|| router.candidate_pools_for_hydration(black_box(&snap), black_box(&request)));
    });
    group.bench_function("e2e_warm_solve_10k_pools_split", |b| {
        let mut router = ConvexRouter::new();
        b.iter(|| router.route(black_box(&snap), black_box(&request)).ok());
    });

    group.finish();
}

/// Desired-state routing (design §5.5): `route_v2` with flow-only netting and the deterministic
/// budget, for an exact-input bucket and an exact-output deficit on the 10k-pool snapshot.
fn bench_route_v2(c: &mut Criterion) {
    let Some((snap, block_ref)) = build_10k_pool_benchmark_snapshot() else {
        return;
    };
    let weth_asset = AssetId::erc20(Chain::Base, synth_address(1));
    let usdc_asset = AssetId::erc20(Chain::Base, synth_address(2));
    let v2_request = |demand: TokenDemand| {
        let mut request = RouteRequest::single_swap(block_ref, demand, usdc_asset, 50_000_000);
        request.netting = NettingMode::FlowOnly;
        request.budget = SolveBudget::DETERMINISTIC;
        request
    };
    let spend = v2_request(TokenDemand::simple(
        weth_asset,
        usdc_asset,
        U256::from(150_000_000_000_000_000_000u128), // 150 WETH
        U256::ZERO,
    ));
    let cover = v2_request(TokenDemand::cover_deficit(
        weth_asset,
        usdc_asset,
        U256::from(150_000_000_000_000_000_000u128), // spend ceiling: 150 WETH
        U256::from(120_000_000_000u64),              // exactly 120,000 USDC
        U256::ZERO,
    ));

    assert_plausible_route_v2(&snap, &spend, &cover);

    let mut group = c.benchmark_group("hpm_routing_v2_10k");
    group.bench_function("e2e_route_v2_spend_bucket_deterministic", |b| {
        let mut router = ConvexRouter::new();
        b.iter(|| router.route_v2(black_box(&snap), black_box(&spend)).ok());
    });
    group.bench_function("e2e_route_v2_cover_deficit_bisection", |b| {
        let mut router = ConvexRouter::new();
        b.iter(|| router.route_v2(black_box(&snap), black_box(&cover)).ok());
    });

    // The bisection alone, over an exact constant-product replay (no Stage 1 to 3).
    let reserve = U256::from(20_000_000_000_000u64);
    let replay = |amount_in: U256| {
        let fee_in = amount_in.saturating_mul(U256::from(9_970u64));
        let numerator = fee_in.saturating_mul(reserve);
        let denominator = reserve
            .saturating_mul(U256::from(10_000u64))
            .saturating_add(fee_in);
        Ok(numerator.checked_div(denominator).unwrap_or(U256::ZERO))
    };
    group.bench_function("exact_out_bisection_constant_product", |b| {
        b.iter(|| {
            solve_exact_in_for_out(
                black_box(U256::from(120_000_000_000u64)),
                black_box(U256::from(1_000_000_000_000u64)),
                replay,
            )
            .ok()
        });
    });
    group.finish();
}

/// The only trade of a `route_v2` result, when it routed.
fn routed_trade(result: &RoutingResultV2) -> Option<&RoutedTrade> {
    match result.trades.as_slice() {
        [TradeOutcome::Routed(trade)] => Some(trade),
        _ => None,
    }
}

/// Value of `amount` of `asset` in base-currency wei (`1e18` per unit), from its price hint.
fn base_value(snap: &PoolSnapshot, asset: AssetId, amount: U256) -> Option<U256> {
    let address = match asset.kind {
        AssetKind::Native => Address::ZERO,
        AssetKind::Erc20(address) => address,
    };
    let meta = snap.token_meta(snap.token_id(address)?)?;
    let scale = U256::from(10u64).checked_pow(U256::from(meta.decimals))?;
    amount
        .checked_mul(U256::from(meta.base_price_hint_e18))?
        .checked_div(scale)
}

/// Whether `value` lies within `permille` thousandths of `reference`, either side.
fn within(value: U256, reference: U256, permille: u64) -> bool {
    let band = reference.saturating_mul(U256::from(permille)) / U256::from(1_000u64);
    value >= reference.saturating_sub(band) && value <= reference.saturating_add(band)
}

/// Checks, before anything is timed, that both `route_v2` benchmarks route plausibly on the
/// fixture: 150 WETH sells for 90 to 100 % of its $450k hint value, 120,000 USDC costs 40 to
/// 44 WETH, and every leg trades within 10 % of its tokens' hint prices.
fn assert_plausible_route_v2(snap: &PoolSnapshot, spend: &RouteRequest, cover: &RouteRequest) {
    const WETH: u128 = 1_000_000_000_000_000_000;
    const USDC: u128 = 1_000_000;
    let sale_result = ConvexRouter::new().route_v2(snap, spend).ok();
    let purchase_result = ConvexRouter::new().route_v2(snap, cover).ok();
    let sale = sale_result.as_ref().and_then(routed_trade);
    let purchase = purchase_result.as_ref().and_then(routed_trade);
    assert!(
        sale.is_some_and(|t| t.amount_out >= U256::from(405_000 * USDC)
            && t.amount_out <= U256::from(450_000 * USDC)),
        "150 WETH should sell for 405k to 450k USDC: {sale_result:?}"
    );
    assert!(
        purchase.is_some_and(
            |t| t.amount_in >= U256::from(40 * WETH) && t.amount_in <= U256::from(44 * WETH)
        ),
        "120,000 USDC should cost 40 to 44 WETH: {purchase_result:?}"
    );
    for trade in sale.into_iter().chain(purchase) {
        for leg in &trade.legs {
            let paid = base_value(snap, leg.token_in, leg.amount_in);
            let bought = base_value(snap, leg.token_out, leg.expected_amount_out);
            assert!(
                paid.zip(bought)
                    .is_some_and(|(paid, bought)| within(bought, paid, 100)),
                "a leg trades more than 10 % off its hint prices: {leg:?}"
            );
        }
    }
}

/// Deeply nuanced multi-size and multi-trade coupled portfolio `black_box` benchmarks preventing
/// any single-input caching or overfitting across varied trade sizes and coupled pool state.
fn bench_route_nuanced(c: &mut Criterion) {
    let Some((snap, block_ref)) = build_10k_pool_benchmark_snapshot() else {
        return;
    };
    let weth_asset = AssetId::erc20(Chain::Base, synth_address(1));
    let usdc_asset = AssetId::erc20(Chain::Base, synth_address(2));
    let usdt_asset = AssetId::erc20(Chain::Base, synth_address(3));
    let eth_1e18 = 1_000_000_000_000_000_000u128;
    let usdc_1e6 = 1_000_000u128;

    let make_single = |demand: TokenDemand| {
        let mut req = RouteRequest::single_swap(block_ref, demand, usdc_asset, 50_000_000);
        req.netting = NettingMode::FlowOnly;
        req.budget = SolveBudget::DETERMINISTIC;
        req
    };

    let varied_spends: [RouteRequest; 4] = [5u128, 40, 150, 400].map(|weth| {
        make_single(TokenDemand::simple(
            weth_asset,
            usdc_asset,
            U256::from(weth.saturating_mul(eth_1e18)),
            U256::ZERO,
        ))
    });
    let varied_covers: [RouteRequest; 3] = [15_000u128, 120_000, 300_000].map(|usdc| {
        make_single(TokenDemand::cover_deficit(
            weth_asset,
            usdc_asset,
            U256::from(250u128.saturating_mul(eth_1e18)),
            U256::from(usdc.saturating_mul(usdc_1e6)),
            U256::ZERO,
        ))
    });
    let mut portfolio_3_trades = make_single(TokenDemand::simple(
        weth_asset,
        usdc_asset,
        U256::from(80u128.saturating_mul(eth_1e18)),
        U256::ZERO,
    ));
    portfolio_3_trades.demands.push(TokenDemand::simple(
        weth_asset,
        usdt_asset,
        U256::from(60u128.saturating_mul(eth_1e18)),
        U256::ZERO,
    ));
    portfolio_3_trades.demands.push(TokenDemand::cover_deficit(
        usdt_asset,
        usdc_asset,
        U256::from(200_000u128.saturating_mul(usdc_1e6)),
        U256::from(50_000u128.saturating_mul(usdc_1e6)),
        U256::ZERO,
    ));

    let mut group = c.benchmark_group("hpm_routing_nuanced");
    group.bench_function("varied_spend_4_sizes_cycle", |b| {
        let mut router = ConvexRouter::new();
        let mut idx = 0usize;
        b.iter(|| {
            let slot = idx % varied_spends.len();
            idx = idx.wrapping_add(1);
            varied_spends
                .get(slot)
                .and_then(|req| black_box(router.route_v2(black_box(&snap), black_box(req)).ok()))
        });
    });
    group.bench_function("varied_cover_deficit_3_sizes_cycle", |b| {
        let mut router = ConvexRouter::new();
        let mut idx = 0usize;
        b.iter(|| {
            let slot = idx % varied_covers.len();
            idx = idx.wrapping_add(1);
            varied_covers
                .get(slot)
                .and_then(|req| black_box(router.route_v2(black_box(&snap), black_box(req)).ok()))
        });
    });
    group.bench_function("portfolio_3_coupled_trades_beam_search", |b| {
        let mut router = ConvexRouter::new();
        b.iter(|| {
            black_box(
                router
                    .route_v2(black_box(&snap), black_box(&portfolio_3_trades))
                    .ok(),
            )
        });
    });
    group.finish();
}

criterion_group!(benches, bench_routing, bench_route_v2, bench_route_nuanced);
criterion_main!(benches);

//! Comprehensive unit, integration, adversarial, and `proptest` verification suite for
//! `hpm-routing` (`SPEC-06 §1, §5, §6, §7`).

#![expect(
    clippy::too_many_lines,
    reason = "integration tests construct self-contained multi-pool snapshots inline"
)]

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{AssetId, BlockRef, Chain, DiagCode, PositionId};
use hpm_kernel::CheckpointAttestation;
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SolidlyCurveKind,
    SubgraphFilterFlags, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
    VaultPauseState,
};
use hpm_routing::num::{f64_fraction_to_weight, f64_to_u128_floor, u64_to_f64};
use hpm_routing::{
    CandidatePath, ConvexBackendUsed, ConvexRouter, EMPTY_CALLDATA_KECCAK256,
    ExternalQuoteSubmission, NettingMode, PathFamilies, PathHop, PoolStateOverlay, ProtocolMask,
    RevmVerificationState, RoutePlan, RouteRequest, RoutedTrade, RoutingError, RoutingResultV2,
    RoutingScratchpad, SolveBudget, SolveClock, SolverTelemetry, SplitShape, SteppedClock,
    SwapDemandKind, SwapDirection, SwapRouter, TokenDemand, TradeOutcome, aerov2_swap_exact_in,
    balancer_swap_exact_in, clmm_sqrt_ratio_at_tick, clmm_swap_exact_in,
    compute_external_calldata_hash, convert_wei_fee_to_token_units_ceil, curve_ng_swap_exact_in,
    erc4626_swap_exact_in, extract_candidate_subgraph, filter_eligible_pools, net_same_token_flows,
    pendle_swap_exact_in, quantize_split_amounts_u256, quote_single_hop_readonly,
    replay_split_sequential, rerank_candidates_with_revm, signed_bps_delta, solve_clarabel_conic,
    solve_dual_decomposition, univ2_swap_exact_in, validate_external_quote_submission_parity,
};
use proptest::collection::vec as prop_vec;
use proptest::prelude::{Just, ProptestConfig, prop_oneof, proptest};
use smallvec::SmallVec;

const WAD: u128 = 1_000_000_000_000_000_000;

const fn synth_addr(tag: u8) -> Address {
    let mut b = [0u8; 20];
    b[0] = 0x11;
    b[19] = tag;
    Address::new(b)
}

const fn sample_block(chain: Chain) -> BlockRef {
    BlockRef {
        chain,
        number: 63_456_538,
        hash: B256::repeat_byte(0xAA),
        parent_hash: B256::repeat_byte(0x99),
        state_root: B256::repeat_byte(0x88),
        timestamp: 1_795_000_000,
    }
}

const fn default_pool_flags() -> PoolFlags {
    PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH | PoolFlags::HOOK_SAFE)
}

fn make_token(
    addr: Address,
    decimals: u8,
    price_hint_e18: u128,
    custody: CustodyKind,
) -> TokenMeta {
    TokenMeta {
        address: AddressBytes::from(addr),
        decimals,
        flags: TokenFlags::NONE,
        custody_kind: custody,
        base_price_hint_e18: price_hint_e18,
    }
}

fn build_two_univ2_snapshot(
    r0_a: u128,
    r1_a: u128,
    fee_a: u16,
    r0_b: u128,
    r1_b: u128,
    fee_b: u16,
) -> Option<(PoolSnapshot, BlockRef, AssetId, AssetId)> {
    let block = sample_block(Chain::Base);
    let addr0 = synth_addr(1); // WETH (18 dec, $3000)
    let addr1 = synth_addr(2); // USDC (6 dec, $1)
    let tokens = vec![
        make_token(addr0, 18, 3_000u128 * WAD, CustodyKind::FungibleErc20),
        make_token(addr1, 6, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000u128 * WAD, CustodyKind::Native),
    ];
    let pair0 = [TokenId(0), TokenId(1)];
    let pair1 = [TokenId(0), TokenId(1)];
    let pool_tokens: [&[TokenId]; 2] = [&pair0, &pair1];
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
    let csr = PoolGraphCsr::build(3, &pool_tokens, locators).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..2);
    bitmaps.touching_hubs.insert_range(0..2);

    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.uni_v2.pool_ids = vec![PoolId(0), PoolId(1)];
    snap.uni_v2.addresses = vec![
        AddressBytes::from(synth_addr(0xA0)),
        AddressBytes::from(synth_addr(0xA1)),
    ];
    snap.uni_v2.reserve0 = vec![r0_a, r0_b];
    snap.uni_v2.reserve1 = vec![r1_a, r1_b];
    snap.uni_v2.fee_bps = vec![fee_a, fee_b];
    snap.uni_v2.gas_overhead = vec![95_000, 95_000];

    Some((
        snap,
        block,
        AssetId::erc20(Chain::Base, addr0),
        AssetId::erc20(Chain::Base, addr1),
    ))
}

#[test]
fn stage0_cow_netting_eliminates_amm_fees_and_enforces_fc06_isolation() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");

    let domain = [0x42u8; 32];
    let chk = CheckpointAttestation::PreservedWithCommitment {
        proof_commitment: [0x77u8; 32],
    };

    // Position A sells 10 WETH -> USDC; Position B sells 15,000 USDC -> WETH (exact 5 WETH opposing!).
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand {
            position_id: PositionId::new("pos_a").ok(),
            token_in: weth,
            token_out: usdc,
            amount_in: U256::from(10 * WAD),
            min_amount_out: U256::from(28_000u64 * 1_000_000),
            kind: SwapDemandKind::SpendBucket,
            custody_domain: domain,
            checkpoint: chk,
        },
        usdc,
        10_000_000,
    );
    req.demands.push(TokenDemand {
        position_id: PositionId::new("pos_b").ok(),
        token_in: usdc,
        token_out: weth,
        amount_in: U256::from(15_000u64 * 1_000_000),
        min_amount_out: U256::from(4 * WAD),
        kind: SwapDemandKind::SpendBucket,
        custody_domain: domain,
        checkpoint: chk,
    });

    let mut router = ConvexRouter::new();
    let res = router
        .route(&snap, &req)
        .expect("CoW + residual route must succeed");
    assert_eq!(
        res.best.cow_netting.len(),
        1,
        "must record 1 CoW netted pair"
    );
    assert_eq!(res.best.telemetry.cow_netted_pairs, 1);

    let alloc_a = res.best.position_allocations.first().expect("alloc A");
    let alloc_b = res.best.position_allocations.get(1).expect("alloc B");
    assert_eq!(
        alloc_a.cow_netted_in,
        U256::from(5 * WAD),
        "5 WETH netted at zero AMM fee"
    );
    assert_eq!(
        alloc_a.external_routed_in,
        U256::from(5 * WAD),
        "only residual 5 WETH routed externally"
    );
    assert_eq!(
        alloc_b.cow_netted_in,
        U256::from(15_000u64 * 1_000_000),
        "Position B 100% CoW netted"
    );
    assert_eq!(alloc_b.external_routed_in, U256::ZERO);
    assert_eq!(alloc_b.allocated_amount_out, U256::from(5 * WAD));

    // Full 100% CoW match -> ZERO external AMM legs, ZERO AMM gas!
    let mut req_full = req.clone();
    if let Some(d0) = req_full.demands.first_mut() {
        d0.amount_in = U256::from(5 * WAD);
        d0.min_amount_out = U256::from(15_000u64 * 1_000_000);
    }
    let full_cow = router
        .route(&snap, &req_full)
        .expect("100% CoW must succeed");
    assert!(
        full_cow.best.legs.is_empty(),
        "100% CoW must emit 0 external AMM legs"
    );
    assert_eq!(full_cow.best.expected_gas_units, 0);
    assert_eq!(
        full_cow.best.telemetry.solver_backend,
        Some(ConvexBackendUsed::CowOnlyZeroExternal)
    );

    // FC-06 Fail-Closed: Unpreserved checkpoint OR differing custody domain MUST NOT net internally!
    let mut req_unpreserved = req.clone();
    if let Some(d1) = req_unpreserved.demands.get_mut(1) {
        d1.checkpoint = CheckpointAttestation::Unpreserved;
    }
    let unnetted = router
        .route(&snap, &req_unpreserved)
        .expect("unpreserved checkpoint routes separately without CoW");
    assert!(
        unnetted.best.cow_netting.is_empty(),
        "FC-06 MUST block CoW netting when checkpoint is Unpreserved"
    );

    // Direct kernel-verified same-token netting helper.
    let verified = net_same_token_flows(&[50_000], &[35_000], domain, chk).expect("valid FC-06");
    assert_eq!(verified.summary.netted, 35_000);
    assert_eq!(verified.remaining_supply, 15_000);
    assert_eq!(verified.remaining_demand, 0);
    assert!(
        net_same_token_flows(&[50_000], &[35_000], [0u8; 32], chk).is_err(),
        "zero custody_domain must fail closed"
    );
}

#[test]
fn multi_pool_convex_split_beats_single_pool_and_clarabel_matches_brute_force() {
    // Two uneven UniV2 pools: Pool 0 (200 WETH / 600k USDC, 30 bps), Pool 1 (300 WETH / 900k USDC, 15 bps).
    let r0_a = 200 * WAD;
    let r1_a = 600_000 * 1_000_000;
    let r0_b = 300 * WAD;
    let r1_b = 900_000 * 1_000_000;
    let (snap, block, weth, usdc) =
        build_two_univ2_snapshot(r0_a, r1_a, 30, r0_b, r1_b, 15).expect("snapshot");

    let trade_in = U256::from(100 * WAD); // deep trade (~20% of combined reserves)

    // Brute-force optimal 2-pool split over 1000-step grid.
    let mut brute_best_out = U256::ZERO;
    let mut only_pool_zero_out = U256::ZERO;
    let mut only_pool_one_out = U256::ZERO;
    for step in 0u64..=1_000 {
        let amt_a = trade_in * U256::from(step) / U256::from(1_000u64);
        let amt_b = trade_in - amt_a;
        let out_a = if amt_a.is_zero() {
            U256::ZERO
        } else {
            let (mut ra0, mut ra1) = (r0_a, r1_a);
            univ2_swap_exact_in(
                PoolId(0),
                &mut ra0,
                &mut ra1,
                30,
                SwapDirection::ZeroForOne,
                amt_a,
            )
            .expect("pool A")
            .amount_out
        };
        let out_b = if amt_b.is_zero() {
            U256::ZERO
        } else {
            let (mut rb0, mut rb1) = (r0_b, r1_b);
            univ2_swap_exact_in(
                PoolId(1),
                &mut rb0,
                &mut rb1,
                15,
                SwapDirection::ZeroForOne,
                amt_b,
            )
            .expect("pool B")
            .amount_out
        };
        let total = out_a + out_b;
        if step == 1_000 {
            only_pool_zero_out = total;
        }
        if step == 0 {
            only_pool_one_out = total;
        }
        if total > brute_best_out {
            brute_best_out = total;
        }
    }

    // Solve directly with Clarabel CSC SOCP!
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
    let conic = solve_clarabel_conic(
        &snap,
        &subgraph,
        trade_in,
        SolveBudget::DETERMINISTIC,
        &mut scratch,
    )
    .expect("clarabel SOCP must converge");
    assert_eq!(conic.backend, ConvexBackendUsed::ClarabelConic);
    assert_eq!(
        conic.paths.len(),
        2,
        "optimal deep split must use both pools"
    );

    let conic_refs: Vec<&CandidatePath> = conic.paths.iter().collect();
    let conic_amts = quantize_split_amounts_u256(trade_in, &conic.weights, 0).expect("quantize");
    let conic_replay =
        replay_split_sequential(&snap, Chain::Base, &conic_refs, &conic_amts, 50).expect("replay");

    // Verify Clarabel optimality is within <= 2 bps of exact brute-force optimum!
    let gap_bps = if brute_best_out > conic_replay.total_amount_out {
        (brute_best_out - conic_replay.total_amount_out) * U256::from(10_000u64) / brute_best_out
    } else {
        U256::ZERO
    };
    assert!(
        gap_bps <= U256::from(2u64),
        "clarabel gap {gap_bps} bps exceeded 2 bps tolerance (conic={} vs brute={})",
        conic_replay.total_amount_out,
        brute_best_out
    );

    // Cross-check Dual Decomposition warm-start too!
    let dual = solve_dual_decomposition(
        &snap,
        &subgraph,
        trade_in,
        SolveBudget::WALL_CLOCK_DUAL_ITERATIONS,
    )
    .expect("dual decomposition must succeed");
    assert!(!dual.paths.is_empty());

    // End-to-end ConvexRouter strictly beats BOTH single pools net of gas!
    let mut engine = ConvexRouter::new();
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, trade_in, U256::ZERO),
        usdc,
        50_000_000, // 0.05 gwei Base gas
    );
    let plan_result = engine.route(&snap, &req).expect("e2e deep split route");
    let realized_gross = plan_result
        .best
        .net_out_by_token
        .first()
        .map_or(U256::ZERO, |&(_, v)| v);
    let best_single = only_pool_zero_out.max(only_pool_one_out);
    assert!(
        realized_gross > best_single,
        "2-pool convex split ({realized_gross}) must strictly beat best single pool ({best_single})"
    );
    assert_eq!(
        plan_result.best.legs.len(),
        2,
        "must emit 2 concrete exact-U256 split legs"
    );
}

#[test]
fn discontinuous_fixed_gas_prunes_unprofitable_dust_splits() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");

    // Small 0.05 WETH ($150) trade at L1 50 gwei gas (~$15/pool!):
    // Gross gain from splitting across 2 identical pools is ~$0.01, while fixed step gas for a
    // second UniV2 leg is ~$14 -> Stage 3 MUST prune the dust split to 1 single pool!
    let tiny_trade = U256::from(WAD / 20);
    let req_high_gas = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, tiny_trade, U256::ZERO),
        usdc,
        50_000_000_000, // 50 gwei
    );

    let mut router = ConvexRouter::new();
    let res = router.route(&snap, &req_high_gas).expect("high gas route");
    assert_eq!(
        res.best.legs.len(),
        1,
        "discontinuous fixed gas MUST prune unprofitable 2-pool dust split down to 1 leg"
    );
    assert!(
        res.best.telemetry.pruned_dust_splits >= 1,
        "telemetry must record pruned dust split(s)"
    );

    // Verify L1 DA fee model adds strictly positive gas cost when enabled.
    let mut req_l1_da = req_high_gas;
    req_l1_da.l1_base_fee_wei = Some(30_000_000_000);
    let res_da = router.route(&snap, &req_l1_da).expect("L1 DA route");
    assert!(
        res_da.best.gas_cost_out_token > res.best.gas_cost_out_token,
        "L1 DA fee must strictly increase gas_cost_out_token"
    );
}

#[test]
fn stage4_shared_pool_sequential_replay_prevents_double_quoting() {
    // Topology: Token 0 (A) -> Token 1 (Hub) via shared Pool 0;
    //           Token 1 (Hub) -> Token 2 (B) via Pool 1 AND Pool 2.
    // Path 1: A ->[Pool 0]-> Hub ->[Pool 1]-> B
    // Path 2: A ->[Pool 0]-> Hub ->[Pool 2]-> B
    // Both paths SHARE Pool 0!
    let block = sample_block(Chain::Base);
    let tokens = vec![
        make_token(synth_addr(1), 18, WAD, CustodyKind::FungibleErc20),
        make_token(synth_addr(2), 18, WAD, CustodyKind::FungibleErc20),
        make_token(synth_addr(3), 18, WAD, CustodyKind::FungibleErc20),
    ];
    let p0 = [TokenId(0), TokenId(1)];
    let p1 = [TokenId(1), TokenId(2)];
    let p2 = [TokenId(1), TokenId(2)];
    let pool_tokens: [&[TokenId]; 3] = [&p0, &p1, &p2];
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
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 2,
        },
    ];
    let csr = PoolGraphCsr::build(3, &pool_tokens, locators).expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..3);
    bitmaps.touching_hubs.insert_range(0..3);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.uni_v2.pool_ids = vec![PoolId(0), PoolId(1), PoolId(2)];
    snap.uni_v2.addresses = vec![
        AddressBytes::from(synth_addr(0xB0)),
        AddressBytes::from(synth_addr(0xB1)),
        AddressBytes::from(synth_addr(0xB2)),
    ];
    snap.uni_v2.reserve0 = vec![100 * WAD, 100 * WAD, 100 * WAD];
    snap.uni_v2.reserve1 = vec![100 * WAD, 100 * WAD, 100 * WAD];
    snap.uni_v2.fee_bps = vec![30, 30, 30];
    snap.uni_v2.gas_overhead = vec![95_000, 95_000, 95_000];

    let mut hops1 = SmallVec::new();
    hops1.push(PathHop {
        pool_id: PoolId(0),
        token_in: TokenId(0),
        token_out: TokenId(1),
    });
    hops1.push(PathHop {
        pool_id: PoolId(1),
        token_in: TokenId(1),
        token_out: TokenId(2),
    });
    let path1 = CandidatePath {
        hops: hops1,
        heuristic_score: 100,
    };

    let mut hops2 = SmallVec::new();
    hops2.push(PathHop {
        pool_id: PoolId(0),
        token_in: TokenId(0),
        token_out: TokenId(1),
    });
    hops2.push(PathHop {
        pool_id: PoolId(2),
        token_in: TokenId(1),
        token_out: TokenId(2),
    });
    let path2 = CandidatePath {
        hops: hops2,
        heuristic_score: 100,
    };

    let leg_amt = U256::from(25 * WAD);
    let replay = replay_split_sequential(
        &snap,
        Chain::Base,
        &[&path1, &path2],
        &[leg_amt, leg_amt],
        50,
    )
    .expect("shared-pool replay must succeed");

    // Compute stale double-quoted (BUGGY) output vs exact sequential output!
    let mut stale_overlay1 = PoolStateOverlay::new(&snap);
    let mut stale_overlay2 = PoolStateOverlay::new(&snap);
    let stale_h1 = stale_overlay1
        .execute_hop(
            PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            },
            leg_amt,
        )
        .expect("stale h1")
        .amount_out;
    let stale_p1_out = stale_overlay1
        .execute_hop(
            PathHop {
                pool_id: PoolId(1),
                token_in: TokenId(1),
                token_out: TokenId(2),
            },
            stale_h1,
        )
        .expect("stale p1")
        .amount_out;
    let stale_h2 = stale_overlay2
        .execute_hop(
            PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            },
            leg_amt,
        )
        .expect("stale h2")
        .amount_out;
    let stale_p2_out = stale_overlay2
        .execute_hop(
            PathHop {
                pool_id: PoolId(2),
                token_in: TokenId(1),
                token_out: TokenId(2),
            },
            stale_h2,
        )
        .expect("stale p2")
        .amount_out;
    let stale_sum = stale_p1_out + stale_p2_out;

    // Exact manual sequential mutation of Pool 0:
    let (mut p0_r0, mut p0_r1) = (100 * WAD, 100 * WAD);
    let (mut p1_r0, mut p1_r1) = (100 * WAD, 100 * WAD);
    let (mut p2_r0, mut p2_r1) = (100 * WAD, 100 * WAD);
    let seq_h1 = univ2_swap_exact_in(
        PoolId(0),
        &mut p0_r0,
        &mut p0_r1,
        30,
        SwapDirection::ZeroForOne,
        leg_amt,
    )
    .expect("seq h1")
    .amount_out;
    let seq_out1 = univ2_swap_exact_in(
        PoolId(1),
        &mut p1_r0,
        &mut p1_r1,
        30,
        SwapDirection::ZeroForOne,
        seq_h1,
    )
    .expect("seq out1")
    .amount_out;
    let seq_h2 = univ2_swap_exact_in(
        PoolId(0),
        &mut p0_r0,
        &mut p0_r1,
        30,
        SwapDirection::ZeroForOne,
        leg_amt,
    )
    .expect("seq h2")
    .amount_out;
    let seq_out2 = univ2_swap_exact_in(
        PoolId(2),
        &mut p2_r0,
        &mut p2_r1,
        30,
        SwapDirection::ZeroForOne,
        seq_h2,
    )
    .expect("seq out2")
    .amount_out;
    let exact_seq_sum = seq_out1 + seq_out2;

    assert!(
        replay.total_amount_out < stale_sum,
        "sequential replay ({}) MUST be strictly lower than stale double-quoted ({stale_sum})",
        replay.total_amount_out
    );
    assert_eq!(
        replay.total_amount_out, exact_seq_sum,
        "sequential replay MUST match manual sequential pool-state transition to exact 0 wei!"
    );
}

#[test]
fn clmm_hydrated_tick_window_cap_and_50_tick_crossing_stress() {
    // Build a CLMM pool with 60 initialized ticks downward from tick 0 (spacing 10 -> -10, -20, ..., -600).
    let start_tick = 0i32;
    let start_sqrt = clmm_sqrt_ratio_at_tick(start_tick).expect("tick 0 sqrt");
    let mut tick_idx = Vec::with_capacity(60);
    let mut liq_net = Vec::with_capacity(60);
    for k in (1..=60i32).rev() {
        tick_idx.push(-k * 10);
        // Slightly add liquidity on lower ticks so liquidity remains positive throughout all 60 crossings!
        liq_net.push(-1_000_000_000_000_000i128);
    }

    // 1. Stress test crossing >= 50 initialized ticks in one exact swap!
    let mut sqrt_p = start_sqrt;
    let mut tick = start_tick;
    let mut liq = 10_000_000_000_000_000_000u128; // 1e19 liquidity
    // Swap enough token0 to cross ~55 ticks (price drop ~5.5% => ~0.0275 * L ≈ 2.75e17 token0).
    let swap_55 = clmm_swap_exact_in(
        PoolId(7),
        &mut sqrt_p,
        &mut tick,
        &mut liq,
        500,
        10,
        &tick_idx,
        &liq_net,
        SwapDirection::ZeroForOne,
        U256::from(280_000_000_000_000_000u128),
    )
    .expect("55-tick stress swap must succeed");
    assert!(
        swap_55.crossed_ticks >= 50,
        "expected >= 50 crossed ticks, observed {}",
        swap_55.crossed_ticks
    );
    assert!(swap_55.amount_out > U256::ZERO);

    // 2. Strict Hydrated Capacity Cap: trade exceeding lowest hydrated tick (-600) MUST error
    // with TickWindowExhausted and NEVER extrapolate unhydrated liquidity!
    let mut sqrt_p2 = start_sqrt;
    let mut tick2 = start_tick;
    let mut liq2 = 10_000_000_000_000_000_000u128;
    let err = clmm_swap_exact_in(
        PoolId(7),
        &mut sqrt_p2,
        &mut tick2,
        &mut liq2,
        500,
        10,
        &tick_idx,
        &liq_net,
        SwapDirection::ZeroForOne,
        U256::from(10u128 * WAD), // far beyond -600 tick window
    )
    .expect_err("exceeding hydrated tick window MUST fail closed");
    assert!(
        matches!(
            err,
            RoutingError::TickWindowExhausted {
                pool_id: PoolId(7),
                ..
            }
        ),
        "expected TickWindowExhausted, got {err:?}"
    );
}

#[test]
fn balancer_power_cone_and_all_nine_pool_families_exact_math() {
    // 1. Balancer 80/20 Weighted Pool + Clarabel PowerConeT optimal split vs UniV2!
    let block = sample_block(Chain::EthereumMainnet);
    let a0 = synth_addr(0x10);
    let a1 = synth_addr(0x11);
    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, CustodyKind::FungibleErc20),
    ];
    let p0 = [TokenId(0), TokenId(1)];
    let p1 = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        2,
        &[&p0, &p1],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: default_pool_flags(),
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 0,
            },
        ],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..2);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.balancer.pool_ids.push(PoolId(0));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_addr(0xC0)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(800 * WAD)));
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(200 * WAD)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(800_000_000_000_000_000u128)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(200_000_000_000_000_000u128)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000u64); // 0.1%
    snap.balancer.amplification.push(0);

    snap.uni_v2.pool_ids.push(PoolId(1));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xC1)));
    snap.uni_v2.reserve0.push(200 * WAD);
    snap.uni_v2.reserve1.push(200 * WAD);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);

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
        1,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    let conic = solve_clarabel_conic(
        &snap,
        &subgraph,
        U256::from(50 * WAD),
        SolveBudget::DETERMINISTIC,
        &mut scratch,
    )
    .expect("Clarabel PowerConeT + SOCP must converge cleanly");
    assert_eq!(
        conic.paths.len(),
        2,
        "must split across Balancer PowerCone + UniV2 SOCP"
    );

    // 2. AeroV2 Stable (x^3*y + y^3*x = k):
    let mut ar0 = U256::from(1_000_000u128 * 1_000_000); // 1M USDC (6 dec)
    let mut ar1 = U256::from(1_000_000u128 * WAD); // 1M DAI (18 dec)
    let aero_out = aerov2_swap_exact_in(
        PoolId(10),
        SolidlyCurveKind::Stable,
        &mut ar0,
        &mut ar1,
        U256::from(1_000_000u64),
        U256::from(WAD),
        400, // 0.04%
        SwapDirection::ZeroForOne,
        U256::from(10_000u64 * 1_000_000), // 10k USDC
    )
    .expect("AeroV2 Stable swap");
    assert!(
        aero_out.amount_out > U256::from(9_980u128 * WAD)
            && aero_out.amount_out < U256::from(10_000u128 * WAD),
        "AeroV2 Stable 10k USDC -> DAI must stay tightly near 1:1 (got {})",
        aero_out.amount_out
    );

    // 3. Curve StableSwap-NG 3pool (with ramped A & dynamic offpeg fee):
    let mut c_bals = [
        U256::from(5_000_000u128 * WAD),
        U256::from(5_000_000u128 * WAD),
        U256::from(5_000_000u128 * WAD),
    ];
    let c_rates = [U256::from(WAD), U256::from(WAD), U256::from(WAD)];
    let curve_out = curve_ng_swap_exact_in(
        PoolId(11),
        &mut c_bals,
        &c_rates,
        2_000 * 100,    // A * A_PRECISION
        4_000_000,      // 4 bps (1e10 scale)
        20_000_000_000, // 2x offpeg multiplier
        5_000_000_000,  // 50% admin fee
        0,
        1,
        U256::from(50_000u128 * WAD),
    )
    .expect("Curve 3pool swap");
    assert!(
        curve_out.amount_out > U256::from(49_900u128 * WAD)
            && curve_out.amount_out < U256::from(50_000u128 * WAD),
        "Curve 3pool swap should execute tightly near 1:1 (got {})",
        curve_out.amount_out
    );

    // 4. Balancer 3-token Weighted swap:
    let mut b_bals = [
        U256::from(100 * WAD),
        U256::from(100 * WAD),
        U256::from(100 * WAD),
    ];
    let b_weights = [
        U256::from(500_000_000_000_000_000u128),
        U256::from(250_000_000_000_000_000u128),
        U256::from(250_000_000_000_000_000u128),
    ];
    let b_scales = [U256::from(WAD), U256::from(WAD), U256::from(WAD)];
    let bal_out = balancer_swap_exact_in(
        PoolId(12),
        &mut b_bals,
        &b_weights,
        &b_scales,
        1_000_000_000_000_000,
        0,
        0,
        1,
        U256::from(5 * WAD),
    )
    .expect("Balancer 3-token weighted");
    assert!(bal_out.amount_out > U256::ZERO);

    // 5. Pendle Logit AMM (pre-maturity succeeds; post-maturity returns PendleMarketExpired!):
    let mut pt = 1_000_000i128 * 1_000_000_000_000_000_000i128;
    let mut sy = 1_000_000i128 * 1_000_000_000_000_000_000i128;
    let pendle_ok = pendle_swap_exact_in(
        PoolId(13),
        &mut pt,
        &mut sy,
        1_800_000_000,
        1_795_000_000, // 5M secs before expiry
        50i128 * 1_000_000_000_000_000_000i128,
        1_050_000_000_000_000_000i128,
        2_000_000_000_000_000,
        50_000_000_000_000_000,
        U256::from(WAD),
        SwapDirection::ZeroForOne,
        U256::from(1_000 * WAD),
    )
    .expect("pre-maturity Pendle PT->SY swap must succeed");
    assert!(pendle_ok.amount_out > U256::ZERO && pendle_ok.amount_out < U256::from(1_000 * WAD));

    let pendle_expired = pendle_swap_exact_in(
        PoolId(13),
        &mut pt,
        &mut sy,
        1_795_000_000,
        1_795_000_000, // now >= expiry!
        50i128 * 1_000_000_000_000_000_000i128,
        1_050_000_000_000_000_000i128,
        2_000_000_000_000_000,
        50_000_000_000_000_000,
        U256::from(WAD),
        SwapDirection::ZeroForOne,
        U256::from(1_000 * WAD),
    )
    .expect_err("post-maturity Pendle swap MUST fail closed");
    assert!(matches!(
        pendle_expired,
        RoutingError::PendleMarketExpired { .. }
    ));

    // 6. ERC-4626 Deposit / Redeem + Pause / Cap Guard:
    let mut ta = U256::from(1_200 * WAD);
    let mut ts = U256::from(1_000 * WAD); // share worth 1.2 assets
    let mut md = U256::from(500 * WAD);
    let mut mr = U256::from(500 * WAD);
    let dep = erc4626_swap_exact_in(
        PoolId(14),
        &mut ta,
        &mut ts,
        &mut md,
        &mut mr,
        10, // 0.1% entry fee
        10,
        VaultPauseState::Active,
        SwapDirection::ZeroForOne,
        U256::from(120 * WAD),
    )
    .expect("ERC-4626 deposit");
    assert!(dep.amount_out > U256::from(99 * WAD) && dep.amount_out < U256::from(100 * WAD));
    let paused_err = erc4626_swap_exact_in(
        PoolId(14),
        &mut ta,
        &mut ts,
        &mut md,
        &mut mr,
        10,
        10,
        VaultPauseState::FullyPaused,
        SwapDirection::ZeroForOne,
        U256::from(10 * WAD),
    )
    .expect_err("paused ERC-4626 must fail closed");
    assert!(matches!(paused_err, RoutingError::VaultCapOrPaused { .. }));

    // 7. UniV4 DeniedHook fail-closed even if directly passed to overlay:
    let block_v4 = sample_block(Chain::Base);
    let v4_tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, CustodyKind::FungibleErc20),
    ];
    let v4_pair = [TokenId(0), TokenId(1)];
    let v4_csr = PoolGraphCsr::build(
        2,
        &[&v4_pair],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: PoolFlags::new(PoolFlags::ACTIVE | PoolFlags::VERIFIED_CODEHASH),
            row_index: 0,
        }],
    )
    .expect("v4 csr");
    let v4_bm = PoolBitmaps::from_csr(&v4_csr);
    let mut v4_snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block_v4),
        v4_tokens,
        v4_csr,
        v4_bm,
    );
    v4_snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(a0),
        currency1: AddressBytes::from(a1),
        fee: 3_000,
        tick_spacing: 60,
        hooks: AddressBytes::from(synth_addr(0xEE)),
    });
    v4_snap.uni_v4.hook_policy.push(HookPolicy::Denied);
    v4_snap.uni_v4.clmm.pool_ids.push(PoolId(0));
    v4_snap
        .uni_v4
        .clmm
        .addresses
        .push(AddressBytes::from(synth_addr(0xEF)));
    v4_snap
        .uni_v4
        .clmm
        .sqrt_price_x96
        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).expect("t0")));
    v4_snap.uni_v4.clmm.tick.push(0);
    v4_snap.uni_v4.clmm.liquidity.push(WAD);
    v4_snap.uni_v4.clmm.fee_ppm.push(3_000);
    v4_snap.uni_v4.clmm.tick_spacing.push(60);
    v4_snap
        .uni_v4
        .clmm
        .tick_page_range
        .push(RangeU32 { start: 0, len: 0 });
    v4_snap
        .uni_v4
        .clmm
        .hydrated_word_bounds
        .push(TickWordCoverage::None);
    let mut v4_overlay = PoolStateOverlay::new(&v4_snap);
    let v4_err = v4_overlay
        .execute_hop(
            PathHop {
                pool_id: PoolId(0),
                token_in: TokenId(0),
                token_out: TokenId(1),
            },
            U256::from(WAD),
        )
        .expect_err("UniV4 DeniedHook MUST be rejected");
    assert!(matches!(v4_err, RoutingError::DeniedHook { .. }));
}

#[test]
fn dimensional_token_unit_safety_across_6_8_18_decimals() {
    // 3-token triangle with vastly different decimals:
    // Token 0: USDC (6 dec, $1)
    // Token 1: WETH (18 dec, $3,000)
    // Token 2: WBTC (8 dec, $90,000)
    // All pools priced consistently at $1 / $3,000 / $90,000 -> no free money can be fabricated!
    let block = sample_block(Chain::EthereumMainnet);
    let usdc_addr = synth_addr(0x21);
    let weth_addr = synth_addr(0x22);
    let wbtc_addr = synth_addr(0x23);
    let tokens = vec![
        make_token(usdc_addr, 6, WAD, CustodyKind::FungibleErc20),
        make_token(weth_addr, 18, 3_000 * WAD, CustodyKind::FungibleErc20),
        make_token(wbtc_addr, 8, 90_000 * WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let p0 = [TokenId(0), TokenId(1)]; // USDC / WETH
    let p1 = [TokenId(1), TokenId(2)]; // WETH / WBTC
    let p2 = [TokenId(0), TokenId(2)]; // USDC / WBTC
    let csr = PoolGraphCsr::build(
        4,
        &[&p0, &p1, &p2],
        vec![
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
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 2,
            },
        ],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..3);
    bitmaps.touching_hubs.insert_range(0..3);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.uni_v2.pool_ids = vec![PoolId(0), PoolId(1), PoolId(2)];
    snap.uni_v2.addresses = vec![
        AddressBytes::from(synth_addr(0xD0)),
        AddressBytes::from(synth_addr(0xD1)),
        AddressBytes::from(synth_addr(0xD2)),
    ];
    // Pool 0: 3,000,000 USDC (6 dec) / 1,000 WETH (18 dec)
    // Pool 1: 3,000 WETH (18 dec) / 100 WBTC (8 dec)
    // Pool 2: 9,000,000 USDC (6 dec) / 100 WBTC (8 dec)
    snap.uni_v2.reserve0 = vec![
        3_000_000u128 * 1_000_000,
        3_000u128 * WAD,
        9_000_000u128 * 1_000_000,
    ];
    snap.uni_v2.reserve1 = vec![
        1_000u128 * WAD,
        100u128 * 100_000_000,
        100u128 * 100_000_000,
    ];
    snap.uni_v2.fee_bps = vec![30, 30, 30];
    snap.uni_v2.gas_overhead = vec![95_000, 95_000, 95_000];

    let usdc = AssetId::erc20(Chain::EthereumMainnet, usdc_addr);
    let wbtc = AssetId::erc20(Chain::EthereumMainnet, wbtc_addr);
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(usdc, wbtc, U256::from(90_000u64 * 1_000_000), U256::ZERO),
        usdc,
        1_000_000_000,
    );
    let mut router = ConvexRouter::new();
    let res = router.route(&snap, &req).expect("cross-decimal route");
    let wbtc_out = res
        .best
        .net_out_by_token
        .first()
        .map_or(U256::ZERO, |&(_, v)| v);
    // $90k USDC -> ~0.98..0.999 WBTC (8 decimals = 98_000_000..99_900_000 sats) — strictly < 1 WBTC!
    assert!(
        wbtc_out > U256::from(98_000_000u64) && wbtc_out < U256::from(100_000_000u64),
        "dimensional unit integrity failed: 90k USDC -> WBTC returned {wbtc_out} raw sats"
    );
}

#[test]
fn stage5_revm_rerank_and_external_1inch_comparison_gates() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        400 * WAD,
        1_200_000 * 1_000_000,
        20,
    )
    .expect("snapshot");
    let trade_in = U256::from(50 * WAD);
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, trade_in, U256::ZERO),
        usdc,
        50_000_000,
    );
    let mut router = ConvexRouter::new();
    let mut res = router.route(&snap, &req).expect("route");
    assert!(
        res.finalists.len() >= 2,
        "must expose multiple finalists for REVM ranking"
    );

    // 1. Re-rank finalists using simulated REVM outcomes (suppose #2 beats #1 after REVM warm SLOAD!).
    let f0_gross = res.finalists.first().expect("f0").plan.net_output_after_gas;
    let f1_better = f0_gross + U256::from(5_000_000u64);
    if let Some(c0) = res.finalists.first_mut() {
        c0.revm_verified = RevmVerificationState::Verified {
            observed_net_out: f0_gross,
            observed_gas_used: 210_000,
            observed_net_value_base: f0_gross,
        };
    }
    if let Some(c1) = res.finalists.get_mut(1) {
        c1.revm_verified = RevmVerificationState::Verified {
            observed_net_out: f1_better,
            observed_gas_used: 150_000,
            observed_net_value_base: f1_better,
        };
    }
    for finalist in res.finalists.iter_mut().skip(2) {
        finalist.revm_verified = RevmVerificationState::Rejected {
            diag_code: DiagCode::E7004,
        };
    }
    let winner = rerank_candidates_with_revm(&mut res.finalists)
        .expect("REVM rerank")
        .clone();
    assert_eq!(winner.rank, 1);
    assert_eq!(
        winner.revm_verified,
        RevmVerificationState::Verified {
            observed_net_out: f1_better,
            observed_gas_used: 150_000,
            observed_net_value_base: f1_better,
        }
    );

    // 2. Pure offline Stage-5 helpers (`R3-M7` — REVM receipt sealing & comparison live in `hpm-sim`):
    let mut unverified_cands = res.finalists.clone();
    for cand in &mut unverified_cands {
        cand.revm_verified = RevmVerificationState::PendingSimulation;
    }
    let err_no_verified = rerank_candidates_with_revm(&mut unverified_cands)
        .expect_err("zero REVM-verified finalists MUST fail closed");
    assert_eq!(err_no_verified.diag_code(), DiagCode::E7004);

    let ext_target = synth_addr(0x1C);
    let ext_calldata = [0x12u8, 0xaa, 0x3c, 0xaf, 0xde, 0xad, 0xbe, 0xef];
    let ext_calldata_hash = compute_external_calldata_hash(&ext_calldata);
    assert!(!ext_calldata_hash.is_zero());
    assert_ne!(ext_calldata_hash, EMPTY_CALLDATA_KECCAK256);
    assert_eq!(
        compute_external_calldata_hash(&[]),
        EMPTY_CALLDATA_KECCAK256
    );

    let ext_fee_wei = U256::from(240_000u64) * U256::from(50_000_000u64);
    let ext_gas_cost_usdc = convert_wei_fee_to_token_units_ceil(&snap, ext_fee_wei, TokenId(1))
        .expect("REVM wei fee conversion");
    assert!(ext_gas_cost_usdc > U256::ZERO);
    assert_eq!(
        convert_wei_fee_to_token_units_ceil(&snap, U256::ZERO, TokenId(1)).expect("zero fee"),
        U256::ZERO
    );

    // Signed integer basis-point delta math (ZERO floats):
    assert_eq!(
        signed_bps_delta(U256::from(10_500u64), U256::from(10_000u64)),
        500
    );
    assert_eq!(
        signed_bps_delta(U256::from(9_500u64), U256::from(10_000u64)),
        -500
    );
    assert_eq!(
        signed_bps_delta(U256::from(10_000u64), U256::from(10_000u64)),
        0
    );

    // Pure single-pair external submission parity guards consumed by `hpm-sim`:
    let mut ext = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: block.hash,
        token_in: weth,
        token_out: usdc,
        amount_in: trade_in,
        target: ext_target,
        calldata_hash: ext_calldata_hash,
        quoted_gross_out: f1_better,
        quoted_gas_units: 240_000,
        quote_latency_us: 180_000,
        block_delta: 0,
    };
    validate_external_quote_submission_parity(&winner, &ext)
        .expect("matching single-pair submission passes pure parity check");

    // Mismatched snapshot block hash, zero target, empty calldata hash, or token/amount mismatch fail closed.
    ext.snapshot_block_hash = B256::repeat_byte(0xFF);
    assert_eq!(
        validate_external_quote_submission_parity(&winner, &ext)
            .expect_err("mismatched snapshot_block_hash MUST fail closed")
            .diag_code(),
        DiagCode::E3020
    );
    ext.snapshot_block_hash = block.hash;
    ext.target = Address::ZERO;
    assert!(matches!(
        validate_external_quote_submission_parity(&winner, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));
    ext.target = ext_target;
    ext.calldata_hash = EMPTY_CALLDATA_KECCAK256;
    assert!(matches!(
        validate_external_quote_submission_parity(&winner, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));
    ext.calldata_hash = ext_calldata_hash;
    ext.amount_in = trade_in + U256::from(1u64);
    assert!(matches!(
        validate_external_quote_submission_parity(&winner, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));
    ext.amount_in = trade_in;
    ext.token_out = AssetId::erc20(Chain::Base, synth_addr(0x77));
    assert!(matches!(
        validate_external_quote_submission_parity(&winner, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));
    ext.token_out = usdc;
    ext.token_in = AssetId::erc20(Chain::Base, synth_addr(0x78));
    assert!(matches!(
        validate_external_quote_submission_parity(&winner, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));

    // Multi-pair local plan MUST be rejected from single-pair external comparison.
    let mut multi_local = winner;
    multi_local.plan.net_in_by_token.push((
        AssetId::erc20(Chain::Base, synth_addr(0x79)),
        U256::from(1u64),
    ));
    ext.token_in = weth;
    assert!(matches!(
        validate_external_quote_submission_parity(&multi_local, &ext),
        Err(RoutingError::InvalidRequest(_))
    ));
}

#[test]
fn m19_post_slippage_enforceable_leg_floor_enforces_position_min_amount_out() {
    // 1:1 ERC-4626 vault gives exact quote == 100 for amount_in == 100:
    // - min_amount_out == 100 with max_slippage_bps == 100 (1%) -> leg floor == 99 < 100
    //   MUST reject with RoutingError::InsufficientOutput { demand_index: 0, enforceable_out: 99, min_required: 100 }!
    // - min_amount_out == 99 with max_slippage_bps == 100 -> SUCCEEDS (floor == 99 >= 99)!
    // - min_amount_out == 100 with max_slippage_bps == 0 -> SUCCEEDS (floor == 100 >= 100)!
    let block = sample_block(Chain::Base);
    let asset_addr = synth_addr(0x90);
    let share_addr = synth_addr(0x91);
    let vault_addr = synth_addr(0x92);
    let asset = AssetId::erc20(Chain::Base, asset_addr);
    let share = AssetId::erc20(Chain::Base, share_addr);
    let tokens = vec![
        make_token(asset_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(share_addr, 18, WAD, CustodyKind::VaultShare),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let pair = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        3,
        &[&pair],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: default_pool_flags(),
            row_index: 0,
        }],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.erc4626.pool_ids.push(PoolId(0));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(vault_addr));
    snap.erc4626.asset_token.push(TokenId(0));
    snap.erc4626.share_token.push(TokenId(1));
    snap.erc4626
        .total_assets
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.erc4626
        .total_supply
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.erc4626
        .max_deposit
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.erc4626
        .max_redeem
        .push(U256Bytes::from(U256::from(1_000_000u64)));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);

    let mut router = ConvexRouter::new();

    // Case 1: Exact M19 boundary (quote == 100, min == 100, slippage == 1% -> floor == 99 < 100).
    let mut req_reject = RouteRequest::single_swap(
        block,
        TokenDemand::simple(asset, share, U256::from(100u64), U256::from(100u64)),
        share,
        0,
    );
    req_reject.max_slippage_bps = 100; // 1%
    let err = router.route(&snap, &req_reject).expect_err(
        "quote==100, min==100, slippage==1% (floor==99) MUST fail with InsufficientOutput",
    );
    assert!(
        matches!(
            err,
            RoutingError::InsufficientOutput {
                demand_index: 0,
                enforceable_out,
                min_required,
            } if enforceable_out == U256::from(99u64) && min_required == U256::from(100u64)
        ),
        "expected InsufficientOutput(99 < 100), got {err:?}"
    );
    assert_eq!(err.diag_code(), DiagCode::E6010);

    // Case 2: min_amount_out == 99 with 1% slippage -> SUCCEEDS and emitted leg floor == 99 >= 99!
    let mut req_exact_floor = req_reject.clone();
    if let Some(d0) = req_exact_floor.demands.first_mut() {
        d0.min_amount_out = U256::from(99u64);
    }
    let ok_99 = router
        .route(&snap, &req_exact_floor)
        .expect("quote==100, min==99, slippage==1% (floor==99) MUST succeed");
    let leg99 = ok_99.best.legs.first().expect("single leg");
    assert_eq!(leg99.expected_amount_out, U256::from(100u64));
    assert_eq!(leg99.min_amount_out, U256::from(99u64));
    let alloc99 = ok_99.best.position_allocations.first().expect("alloc");
    assert_eq!(alloc99.allocated_amount_out, U256::from(100u64));
    assert_eq!(alloc99.enforceable_min_amount_out, U256::from(99u64));
    assert!(alloc99.enforceable_min_amount_out >= alloc99.min_amount_out);

    // Case 3: min_amount_out == 100 with 0 bps slippage -> SUCCEEDS (floor == 100 >= 100)!
    let mut req_zero_slip = req_reject;
    req_zero_slip.max_slippage_bps = 0;
    let ok_100 = router
        .route(&snap, &req_zero_slip)
        .expect("quote==100, min==100, slippage==0% MUST succeed");
    let leg100 = ok_100.best.legs.first().expect("single leg");
    assert_eq!(leg100.min_amount_out, U256::from(100u64));
    assert_eq!(
        ok_100
            .best
            .position_allocations
            .first()
            .expect("alloc")
            .enforceable_min_amount_out,
        U256::from(100u64)
    );

    // Case 4: Batched same-direction multi-position (50 + 50 = 100 -> floor 99 -> conservative floor
    // share is 49 each): demand_0 requires 50, demand_1 requires 48 -> MUST fail closed with
    // InsufficientOutput because demand_0's enforceable floor share is 49 < 50!
    let mut req_batch = RouteRequest::single_swap(
        block,
        TokenDemand::simple(asset, share, U256::from(50u64), U256::from(50u64)),
        share,
        0,
    );
    req_batch.demands.push(TokenDemand::simple(
        asset,
        share,
        U256::from(50u64),
        U256::from(48u64),
    ));
    req_batch.max_slippage_bps = 100;
    let err_batch = router
        .route(&snap, &req_batch)
        .expect_err("batched position whose conservative floor share (49) < min (50) MUST fail");
    assert!(
        matches!(
            err_batch,
            RoutingError::InsufficientOutput {
                demand_index: 0,
                enforceable_out,
                min_required,
            } if enforceable_out == U256::from(49u64) && min_required == U256::from(50u64)
        ),
        "expected InsufficientOutput(49 < 50), got {err_batch:?}"
    );

    // Case 5: Multi-trade portfolio (`route_multi_net_trades`): Trade 0 (asset -> share, 100 -> min 90)
    // passes, Trade 1 (share -> asset, 100 -> min 100 with 1% slippage -> floor 99 < 100) MUST fail
    // with InsufficientOutput on demand_index 1 (zero CoW because custody_domain == [0; 32])!
    let mut req_multi = RouteRequest::single_swap(
        block,
        TokenDemand::simple(asset, share, U256::from(100u64), U256::from(90u64)),
        share,
        0,
    );
    req_multi.demands.push(TokenDemand::simple(
        share,
        asset,
        U256::from(100u64),
        U256::from(100u64),
    ));
    req_multi.max_slippage_bps = 100;
    let err_multi = router
        .route(&snap, &req_multi)
        .expect_err("multi-trade Trade 1 floor (99) < min (100) MUST fail with InsufficientOutput");
    assert!(
        matches!(
            err_multi,
            RoutingError::InsufficientOutput {
                demand_index: 1,
                enforceable_out,
                min_required,
            } if enforceable_out == U256::from(99u64) && min_required == U256::from(100u64)
        ),
        "expected multi-trade InsufficientOutput(99 < 100) on demand 1, got {err_multi:?}"
    );
}

#[test]
fn gas_conversion_fails_closed_on_missing_native_or_base_or_target_hints() {
    let block = sample_block(Chain::Base);
    let a0 = synth_addr(0x50);
    let a1 = synth_addr(0x51);
    let tok0 = AssetId::erc20(Chain::Base, a0);
    let tok1 = AssetId::erc20(Chain::Base, a1);

    // Snapshot with NO native gas token and zero price hint on tok1.
    let tokens_no_native = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 6, WAD, CustodyKind::FungibleErc20),
    ];
    let pair = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        2,
        &[&pair],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 0,
        }],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut snap_no_native = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens_no_native,
        csr,
        bitmaps,
    );
    snap_no_native.uni_v2.pool_ids.push(PoolId(0));
    snap_no_native
        .uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x52)));
    snap_no_native.uni_v2.reserve0.push(500 * WAD);
    snap_no_native.uni_v2.reserve1.push(500_000 * 1_000_000);
    snap_no_native.uni_v2.fee_bps.push(30);
    snap_no_native.uni_v2.gas_overhead.push(95_000);

    // 1. Missing native gas price hint with gas_price_wei > 0 MUST fail closed (NOT assume $1/ETH!).
    let mut router = ConvexRouter::new();
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(tok0, tok1, U256::from(WAD), U256::ZERO),
        tok1,
        1_000_000_000,
    );
    let err_no_native = router
        .route(&snap_no_native, &req)
        .expect_err("missing native price hint MUST fail closed on non-zero gas");
    assert!(
        matches!(err_no_native, RoutingError::InvalidSnapshot(_)),
        "expected InvalidSnapshot, got {err_no_native:?}"
    );

    // 2. Snapshot WITH native hint, but base_currency ERC-20 absent from snapshot -> InvalidRequest!
    let (snap_valid, block2, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snap");
    let unknown_base = AssetId::erc20(Chain::Base, synth_addr(0xFE));
    let req_bad_base = RouteRequest::single_swap(
        block2,
        TokenDemand::simple(weth, usdc, U256::from(WAD), U256::ZERO),
        unknown_base,
        1_000_000_000,
    );
    let err_bad_base = router
        .route(&snap_valid, &req_bad_base)
        .expect_err("unknown base_currency ERC-20 MUST fail closed (never emit raw wei)");
    assert!(
        matches!(err_bad_base, RoutingError::InvalidRequest(_)),
        "expected InvalidRequest, got {err_bad_base:?}"
    );

    // 3. Target output token has base_price_hint_e18 == 0 and no direct native pool -> GasUnpriced!
    let mut snap_zero_hint = snap_valid;
    if let Some(meta1) = snap_zero_hint.tokens.get_mut(1) {
        meta1.base_price_hint_e18 = 0;
    }
    let req_zero_hint = RouteRequest::single_swap(
        block2,
        TokenDemand::simple(weth, usdc, U256::from(WAD), U256::ZERO),
        AssetId::native(Chain::Base),
        1_000_000_000,
    );
    let err_zero_hint = router
        .route(&snap_zero_hint, &req_zero_hint)
        .expect_err("zero output token price hint with no native pool MUST fail closed");
    assert!(
        matches!(
            err_zero_hint,
            RoutingError::GasUnpriced {
                token_id: TokenId(1)
            }
        ),
        "expected GasUnpriced, got {err_zero_hint:?}"
    );
    assert_eq!(err_zero_hint.diag_code(), DiagCode::E6010);
}

#[test]
fn stage0_cow_aerov2_stable_imbalanced_uses_marginal_rate_not_reserve_ratio() {
    // 90/10 imbalanced AeroV2 Stable pool (900k token0 / 100k token1, both 18 dec):
    // - Bogus constant-product ratio r1/r0 = 1/9 ≈ 0.1111 (completely wrong!).
    // - Naive base_price_hint ratio = 1.0000 (also wrong for a 90/10 skewed pool!).
    // - True Solidly x^3*y + y^3*x = k marginal spot rate -dy/dx ≈ 0.3227!
    let block = sample_block(Chain::Base);
    let addr0 = synth_addr(0x60);
    let addr1 = synth_addr(0x61);
    let tok0 = AssetId::erc20(Chain::Base, addr0);
    let tok1 = AssetId::erc20(Chain::Base, addr1);
    let tokens = vec![
        make_token(addr0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(addr1, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let pair = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        3,
        &[&pair],
        vec![PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags: default_pool_flags(),
            row_index: 0,
        }],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.aero_v2.pool_ids.push(PoolId(0));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x62)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(900_000u128 * WAD)));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(100_000u128 * WAD)));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2.fee_ppm.push(400);

    let domain = [0x99u8; 32];
    let demands = [
        TokenDemand {
            position_id: PositionId::new("stable_a").ok(),
            token_in: tok0,
            token_out: tok1,
            amount_in: U256::from(1_000u128 * WAD),
            // Require >= 0.25 token1 per token0 (would REJECT bogus 0.111 r1/r0 clearing rate!)
            min_amount_out: U256::from(250u128 * WAD),
            kind: SwapDemandKind::SpendBucket,
            custody_domain: domain,
            checkpoint: CheckpointAttestation::NotSensitive,
        },
        TokenDemand {
            position_id: PositionId::new("stable_b").ok(),
            token_in: tok1,
            token_out: tok0,
            amount_in: U256::from(500u128 * WAD),
            // Require >= 2.5 token0 per token1 (would REJECT naive 1.0 price-hint fallback!)
            min_amount_out: U256::from(1_250u128 * WAD),
            kind: SwapDemandKind::SpendBucket,
            custody_domain: domain,
            checkpoint: CheckpointAttestation::NotSensitive,
        },
    ];

    let cow = hpm_routing::run_cow_netting(&snap, &demands, NettingMode::RouterCow)
        .expect("AeroV2 Stable CoW netting");
    assert_eq!(
        cow.records.len(),
        1,
        "90/10 AeroV2 Stable pool must use Solidly marginal spot rate (~0.3227), NOT 0.111 r1/r0 or 1.0 hint"
    );
    let rec = cow.records.first().expect("record");
    assert!(
        rec.amount_b_netted * U256::from(4u64) > rec.amount_a_netted,
        "cleared stable rate must be > 0.25 (above bogus 0.111 r1/r0; got {} / {})",
        rec.amount_b_netted,
        rec.amount_a_netted
    );
    assert!(
        rec.amount_b_netted * U256::from(10u64) < rec.amount_a_netted * U256::from(4u64),
        "cleared stable rate must be < 0.40 (matching ~0.3227 Solidly tangent, not 1.0 hint; got {} / {})",
        rec.amount_b_netted,
        rec.amount_a_netted
    );
}

#[test]
fn multi_net_trades_see_prior_trade_depletion_and_separate_distinct_output_gas() {
    // 4 ERC-20 tokens + native ETH:
    //   Token 0 = A ($1), Token 1 = B ($1), Token 2 = C ($1), Token 3 = D ($1), Token 4 = Native ($3k).
    // Pools:
    //   Pool 0: A <-> C (shallow 100 A / 100 C, 10 bps) — Trade 0 (A -> C) uses it!
    //   Pool 1: B <-> D (deep 1000 B / 1000 D, 30 bps)  — Trade 1 (B -> D) uses it!
    // Verify BOTH:
    //   1. Multi-trade sequential working_snapshot updates pools between Trade 0 and Trade 1
    //      (specifically when Trade 0 & Trade 1 share an intermediate pool: add shared Pool 2/3!).
    //   2. Distinct output tokens C and D do NOT deduct Trade 1 (B->D)'s gas from Trade 0 (C)'s output!
    let block = sample_block(Chain::Base);
    let a0 = synth_addr(0x80);
    let a1 = synth_addr(0x81);
    let a2 = synth_addr(0x82);
    let a3 = synth_addr(0x83);
    let tok_a = AssetId::erc20(Chain::Base, a0);
    let tok_b = AssetId::erc20(Chain::Base, a1);
    let tok_c = AssetId::erc20(Chain::Base, a2);
    let tok_d = AssetId::erc20(Chain::Base, a3);

    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a2, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a3, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    // Shared Pool 0 (A <-> B) + Pool 1 (B <-> C, shallow UniV3 with tight hydrated cap!) + Pool 2 (B <-> C, deep UniV2)
    // + Pool 3 (B <-> D, deep UniV2).
    // Trade 0: A -> C (50 A -> exhausts Pool 1's tight hydrated capacity or depletes Pool 1, then Trade 1: B -> C sees
    // post-Trade-0 Pool 1 state in Stage 2/3 and routes via Pool 2!).
    let p0 = [TokenId(0), TokenId(1)]; // A <-> B
    let p1 = [TokenId(1), TokenId(2)]; // B <-> C (UniV3 tight hydrated window!)
    let p2 = [TokenId(1), TokenId(2)]; // B <-> C (deep UniV2)
    let p3 = [TokenId(1), TokenId(3)]; // B <-> D (deep UniV2)
    let csr = PoolGraphCsr::build(
        5,
        &[&p0, &p1, &p2, &p3],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: default_pool_flags(),
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 1,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 2,
            },
        ],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..4);
    bitmaps.touching_hubs.insert_range(0..4);

    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.uni_v2.pool_ids = vec![PoolId(0), PoolId(2), PoolId(3)];
    snap.uni_v2.addresses = vec![
        AddressBytes::from(synth_addr(0x84)),
        AddressBytes::from(synth_addr(0x86)),
        AddressBytes::from(synth_addr(0x87)),
    ];
    snap.uni_v2.reserve0 = vec![1_000 * WAD, 1_000 * WAD, 1_000 * WAD];
    snap.uni_v2.reserve1 = vec![1_000 * WAD, 1_000 * WAD, 1_000 * WAD];
    snap.uni_v2.fee_bps = vec![10, 30, 30];
    snap.uni_v2.gas_overhead = vec![95_000, 95_000, 95_000];

    // Pool 1 (UniV3 B <-> C): very low fee (5 bps), hydrated window [-100, +100], L = 200 WAD
    // -> hydrated capacity is ~1 WAD of token0 (B) before hitting tick -100!
    // Trade 0 (A -> C, 0.9 WAD) consumes ~90% of Pool 1's hydrated capacity.
    // Trade 1 (B -> C, 0.9 WAD) MUST see post-Trade-0 Pool 1 (remaining hydrated cap ~0.1 WAD) in Stage 2/3
    // and route through Pool 2 instead of picking Pool 1 and crashing Stage 4 with TickWindowExhausted!
    let liq_i128 = i128::try_from(200 * WAD).expect("200 WAD fits i128");
    let tick_range = snap
        .uni_v3
        .ticks
        .push_page(&[(-100, liq_i128), (100, -liq_i128)])
        .expect("tick page");
    snap.uni_v3.pool_ids.push(PoolId(1));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_addr(0x85)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).expect("t0")));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(200 * WAD);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(tick_range);
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));

    let mut router = ConvexRouter::new();
    // Scenario A: Trade 0 (A -> C) + Trade 1 (B -> C) contending on Pool 1's hydrated tick window!
    let mut req_shared = RouteRequest::single_swap(
        block,
        TokenDemand::simple(tok_a, tok_c, U256::from(9 * WAD / 10), U256::ZERO),
        tok_c,
        10_000_000,
    );
    req_shared.demands.push(TokenDemand::simple(
        tok_b,
        tok_c,
        U256::from(9 * WAD / 10),
        U256::ZERO,
    ));
    let shared_out = router
        .route(&snap, &req_shared)
        .expect("Trade 1 MUST observe Trade 0's CLMM state mutation in Stage 2/3 and succeed");
    assert_eq!(shared_out.best.net_out_by_token.len(), 1);
    assert!(shared_out.best.net_output_after_gas > U256::ZERO);

    // Scenario B: Distinct output tokens (A -> C and B -> D) -> Trade 1's gas MUST NOT be deducted
    // from Trade 0 (C)'s `gas_cost_out_token`!
    let mut req_distinct = RouteRequest::single_swap(
        block,
        TokenDemand::simple(tok_a, tok_c, U256::from(5 * WAD), U256::ZERO),
        tok_c,
        10_000_000_000, // 10 gwei so gas delta is clearly measurable
    );
    req_distinct.demands.push(TokenDemand::simple(
        tok_b,
        tok_d,
        U256::from(5 * WAD),
        U256::ZERO,
    ));
    let distinct_out = router
        .route(&snap, &req_distinct)
        .expect("distinct multi-trade portfolio");
    assert_eq!(distinct_out.best.net_out_by_token.len(), 2);
    assert!(
        distinct_out.best.gas_cost_base > distinct_out.best.gas_cost_out_token,
        "total portfolio gas_cost_base ({}) MUST exceed primary-only gas_cost_out_token ({})",
        distinct_out.best.gas_cost_base,
        distinct_out.best.gas_cost_out_token
    );
}

#[test]
fn clarabel_gen_power_cone_3token_balancer_and_multihop_split() {
    // 3-token Balancer weighted pool (50/25/25) + 2-hop path via hub token 2!
    let block = sample_block(Chain::Base);
    let a0 = synth_addr(0x30);
    let a1 = synth_addr(0x31);
    let a2 = synth_addr(0x32);
    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a2, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let p_bal = [TokenId(0), TokenId(1), TokenId(2)];
    let p_hop1 = [TokenId(0), TokenId(2)];
    let p_hop2 = [TokenId(2), TokenId(1)];
    let csr = PoolGraphCsr::build(
        4,
        &[&p_bal, &p_hop1, &p_hop2],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::Balancer,
                flags: default_pool_flags(),
                row_index: 0,
            },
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
        ],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..3);
    bitmaps.touching_hubs.insert_range(0..3);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    snap.balancer.pool_ids.push(PoolId(0));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_addr(0xE0)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 3 });
    snap.balancer.balances = vec![
        U256Bytes::from(U256::from(500 * WAD)),
        U256Bytes::from(U256::from(250 * WAD)),
        U256Bytes::from(U256::from(250 * WAD)),
    ];
    snap.balancer.weights_wad = vec![
        U256Bytes::from(U256::from(500_000_000_000_000_000u128)),
        U256Bytes::from(U256::from(250_000_000_000_000_000u128)),
        U256Bytes::from(U256::from(250_000_000_000_000_000u128)),
    ];
    snap.balancer.scaling_factors = vec![
        U256Bytes::from(U256::from(WAD)),
        U256Bytes::from(U256::from(WAD)),
        U256Bytes::from(U256::from(WAD)),
    ];
    snap.balancer.swap_fee_wad.push(1_000_000_000_000_000u64);
    snap.balancer.amplification.push(0);

    snap.uni_v2.pool_ids = vec![PoolId(1), PoolId(2)];
    snap.uni_v2.addresses = vec![
        AddressBytes::from(synth_addr(0xE1)),
        AddressBytes::from(synth_addr(0xE2)),
    ];
    snap.uni_v2.reserve0 = vec![400 * WAD, 400 * WAD];
    snap.uni_v2.reserve1 = vec![400 * WAD, 400 * WAD];
    snap.uni_v2.fee_bps = vec![20, 20];
    snap.uni_v2.gas_overhead = vec![95_000, 95_000];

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
        3,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    let conic = solve_clarabel_conic(
        &snap,
        &subgraph,
        U256::from(80 * WAD),
        SolveBudget::DETERMINISTIC,
        &mut scratch,
    )
    .expect("Clarabel GenPowerConeT(3) + 2-hop SOCP must converge cleanly");
    assert!(!conic.paths.is_empty());

    let mut router = ConvexRouter::new();
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(
            AssetId::erc20(Chain::Base, a0),
            AssetId::erc20(Chain::Base, a1),
            U256::from(80 * WAD),
            U256::ZERO,
        ),
        AssetId::erc20(Chain::Base, a1),
        50_000_000,
    );
    let result = router
        .route(&snap, &req)
        .expect("e2e 3-token Balancer + 2-hop route");
    assert!(result.best.net_output_after_gas > U256::ZERO);
    assert!(
        result.best.legs.len() >= 2,
        "must split across direct Balancer + 2-hop path"
    );
}

#[test]
fn clmm_tight_hydrated_cap_spills_safely_to_fallback_pool_without_extrapolation() {
    // Pool 0: UniV3 CLMM with tiny hydrated tick window [-10, +10] (cannot absorb 50 token0 alone!).
    // Pool 1: Deep UniV2 pool (500 / 500) that absorbs excess safely.
    let block = sample_block(Chain::Base);
    let a0 = synth_addr(0x40);
    let a1 = synth_addr(0x41);
    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let pair0 = [TokenId(0), TokenId(1)];
    let pair1 = [TokenId(0), TokenId(1)];
    let csr = PoolGraphCsr::build(
        3,
        &[&pair0, &pair1],
        vec![
            PoolLocator {
                protocol_tag: PoolKindTag::UniV3,
                flags: default_pool_flags(),
                row_index: 0,
            },
            PoolLocator {
                protocol_tag: PoolKindTag::UniV2,
                flags: default_pool_flags(),
                row_index: 0,
            },
        ],
    )
    .expect("CSR");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..2);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );

    let tick_range = snap
        .uni_v3
        .ticks
        .push_page(&[
            (-10, 1_000_000_000_000_000_000i128),
            (10, -1_000_000_000_000_000_000i128),
        ])
        .expect("tick page");
    snap.uni_v3.pool_ids.push(PoolId(0));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_addr(0xF0)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).expect("t0")));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(1_000_000_000_000_000_000u128);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3.tick_page_range.push(tick_range);
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));

    snap.uni_v2.pool_ids.push(PoolId(1));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0xF1)));
    snap.uni_v2.reserve0.push(500 * WAD);
    snap.uni_v2.reserve1.push(500 * WAD);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(95_000);

    let mut router = ConvexRouter::new();
    let req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(
            AssetId::erc20(Chain::Base, a0),
            AssetId::erc20(Chain::Base, a1),
            U256::from(50 * WAD),
            U256::ZERO,
        ),
        AssetId::erc20(Chain::Base, a1),
        50_000_000,
    );
    let res = router
        .route(&snap, &req)
        .expect("router MUST respect CLMM hydrated cap and route excess cleanly through UniV2");
    let total_in: U256 = res
        .best
        .legs
        .iter()
        .map(|l| l.amount_in)
        .fold(U256::ZERO, |a, b| a + b);
    assert_eq!(total_in, U256::from(50 * WAD));
    assert!(res.best.net_output_after_gas > U256::ZERO);
}

#[test]
fn multi_position_same_direction_batch_preserves_exact_wei_conservation() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");

    // 3 positions selling WETH -> USDC in prime weights (3, 5, 7) to exercise integer remainder repair!
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, U256::from(3 * WAD + 1), U256::ZERO),
        usdc,
        50_000_000,
    );
    req.demands.push(TokenDemand::simple(
        weth,
        usdc,
        U256::from(5 * WAD + 2),
        U256::ZERO,
    ));
    req.demands.push(TokenDemand::simple(
        weth,
        usdc,
        U256::from(7 * WAD + 4),
        U256::ZERO,
    ));

    let mut router = ConvexRouter::new();
    let res = router
        .route(&snap, &req)
        .expect("batched same-direction route");
    let gross_out = res
        .best
        .net_out_by_token
        .first()
        .map_or(U256::ZERO, |&(_, v)| v);
    let sum_allocated: U256 = res
        .best
        .position_allocations
        .iter()
        .map(|a| a.allocated_amount_out)
        .fold(U256::ZERO, |a, b| a + b);
    assert_eq!(
        sum_allocated, gross_out,
        "sum of exact integer per-position allocations MUST equal gross output to 0 wei"
    );
}

/// Constant-product pool of a synthetic fixture: `kind` is `UniV2` or `AeroV2` (volatile curve).
#[derive(Clone, Copy, Debug)]
struct CpPool {
    kind: PoolKindTag,
    tokens: (u32, u32),
    reserves: (u128, u128),
}

const fn cp_pool(kind: PoolKindTag, a: u32, b: u32, reserve_a: u128, reserve_b: u128) -> CpPool {
    CpPool {
        kind,
        tokens: (a, b),
        reserves: (reserve_a, reserve_b),
    }
}

/// Snapshot of ERC-20 tokens with the given decimals (each worth one base unit per whole token)
/// plus native ETH, connected by constant-product pools. Returns the snapshot, its block and the
/// ERC-20 assets in token-id order.
fn build_cp_snapshot<const N: usize>(
    decimals: [u8; N],
    pools: &[CpPool],
) -> Option<(PoolSnapshot, BlockRef, [AssetId; N])> {
    let block = sample_block(Chain::Base);
    let mut tokens = Vec::with_capacity(N + 1);
    let mut assets = [AssetId::native(Chain::Base); N];
    for ((tag, &dec), asset) in (0xC0u8..).zip(decimals.iter()).zip(assets.iter_mut()) {
        let addr = synth_addr(tag);
        tokens.push(make_token(addr, dec, WAD, CustodyKind::FungibleErc20));
        *asset = AssetId::erc20(Chain::Base, addr);
    }
    tokens.push(make_token(
        Address::ZERO,
        18,
        3_000 * WAD,
        CustodyKind::Native,
    ));

    let pairs: Vec<[TokenId; 2]> = pools
        .iter()
        .map(|p| [TokenId(p.tokens.0), TokenId(p.tokens.1)])
        .collect();
    let pair_refs: Vec<&[TokenId]> = pairs.iter().map(<[TokenId; 2]>::as_slice).collect();
    let (mut uni_rows, mut aero_rows) = (0u32, 0u32);
    let mut locators = Vec::with_capacity(pools.len());
    for p in pools {
        let row = match p.kind {
            PoolKindTag::UniV2 => &mut uni_rows,
            PoolKindTag::AeroV2 => &mut aero_rows,
            _ => return None,
        };
        locators.push(PoolLocator {
            protocol_tag: p.kind,
            flags: default_pool_flags(),
            row_index: *row,
        });
        *row += 1;
    }
    let csr = PoolGraphCsr::build(u32::try_from(tokens.len()).ok()?, &pair_refs, locators).ok()?;
    let pool_count = u32::try_from(pools.len()).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..pool_count);
    bitmaps.touching_hubs.insert_range(0..pool_count);
    let mut snap = PoolSnapshot::new(
        PoolSnapshotHeader::from_block_ref(block),
        tokens,
        csr,
        bitmaps,
    );
    let scale = |token: u32| -> Option<U256Bytes> {
        let dec = *decimals.get(usize::try_from(token).ok()?)?;
        Some(U256Bytes::from(U256::from(10u64).pow(U256::from(dec))))
    };
    for ((pid, tag), p) in (0u32..).zip(0x40u8..).zip(pools) {
        let address = AddressBytes::from(synth_addr(tag));
        if p.kind == PoolKindTag::UniV2 {
            snap.uni_v2.pool_ids.push(PoolId(pid));
            snap.uni_v2.addresses.push(address);
            snap.uni_v2.reserve0.push(p.reserves.0);
            snap.uni_v2.reserve1.push(p.reserves.1);
            snap.uni_v2.fee_bps.push(30);
            snap.uni_v2.gas_overhead.push(95_000);
        } else {
            snap.aero_v2.pool_ids.push(PoolId(pid));
            snap.aero_v2.addresses.push(address);
            snap.aero_v2.curve_kind.push(SolidlyCurveKind::Volatile);
            snap.aero_v2
                .reserve0
                .push(U256Bytes::from(U256::from(p.reserves.0)));
            snap.aero_v2
                .reserve1
                .push(U256Bytes::from(U256::from(p.reserves.1)));
            snap.aero_v2.dec0_scale.push(scale(p.tokens.0)?);
            snap.aero_v2.dec1_scale.push(scale(p.tokens.1)?);
            snap.aero_v2.fee_ppm.push(3_000);
        }
    }
    Some((snap, block, assets))
}

#[test]
fn flow_only_skips_stage0_cow_and_keeps_residual_merge_and_pro_rata() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");
    let domain = [0x42u8; 32];
    let nettable = |token_in, token_out, amount_in: u128| TokenDemand {
        custody_domain: domain,
        ..TokenDemand::simple(token_in, token_out, U256::from(amount_in), U256::ZERO)
    };
    // Two buckets sell WETH for a vault, one sells USDC for a stake: opposite directions in one
    // round, all in one custody domain, so Stage 0 could net them.
    let demands = [
        nettable(weth, usdc, 10 * WAD),
        nettable(usdc, weth, 15_000 * 1_000_000),
        nettable(weth, usdc, 4 * WAD),
    ];
    let [sell_a, buy, sell_c] = demands.clone();

    let router_cow =
        hpm_routing::run_cow_netting(&snap, &demands, NettingMode::RouterCow).expect("cow");
    assert!(
        !router_cow.records.is_empty(),
        "RouterCow nets the opposite pair"
    );

    let flow_only =
        hpm_routing::run_cow_netting(&snap, &demands, NettingMode::FlowOnly).expect("flow only");
    assert!(flow_only.records.is_empty(), "FlowOnly never nets");
    assert!(flow_only.cow_netted_in.iter().all(U256::is_zero));
    assert!(flow_only.cow_received_out.iter().all(U256::is_zero));
    assert_eq!(
        flow_only.external_trades.len(),
        2,
        "one residual trade per pair"
    );
    let merged = flow_only
        .external_trades
        .iter()
        .find(|t| t.token_in == weth)
        .expect("merged WETH -> USDC trade");
    assert_eq!(
        merged.amount_in,
        U256::from(14 * WAD),
        "same-pair buckets merge"
    );
    let contributors: Vec<usize> = merged.contributors.iter().map(|&(i, _)| i).collect();
    assert_eq!(contributors, [0, 2]);

    let mut request = RouteRequest::single_swap(block, sell_a, usdc, 50_000_000);
    request.demands.extend([buy, sell_c]);
    request.netting = NettingMode::FlowOnly;
    request.budget = SolveBudget::DETERMINISTIC;
    let plan = ConvexRouter::new()
        .route(&snap, &request)
        .expect("both directions route")
        .best;
    assert!(plan.cow_netting.is_empty(), "no CoW record under FlowOnly");
    assert_eq!(plan.position_allocations.len(), 3);
    for (alloc, demand) in plan.position_allocations.iter().zip(&demands) {
        assert!(alloc.cow_netted_in.is_zero());
        assert_eq!(
            alloc.external_routed_in, demand.amount_in,
            "routed as given"
        );
    }
    let usdc_out = plan
        .net_out_by_token
        .iter()
        .find(|(asset, _)| *asset == usdc)
        .map(|&(_, amount)| amount)
        .expect("USDC proceeds");
    let [a, _, c] = <[_; 3]>::try_from(plan.position_allocations).expect("three allocations");
    assert_eq!(
        a.allocated_amount_out + c.allocated_amount_out,
        usdc_out,
        "pro-rata attribution conserves the merged output to the wei"
    );
    // 10 : 4 split of the merged proceeds, up to the 1-wei remainder repair.
    let lhs = a.allocated_amount_out * U256::from(4u64);
    let rhs = c.allocated_amount_out * U256::from(10u64);
    assert!(
        lhs.abs_diff(rhs) <= U256::from(14u64),
        "pro rata: {lhs} vs {rhs}"
    );
}

#[test]
fn allowed_pools_confines_every_leg_to_the_allowlist() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");
    let mut request = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, U256::from(50 * WAD), U256::ZERO),
        usdc,
        50_000_000,
    );
    request.budget = SolveBudget::DETERMINISTIC;
    let mut router = ConvexRouter::new();

    let open = router.route(&snap, &request).expect("no allowlist").best;
    let used: Vec<PoolId> = open.legs.iter().map(|leg| leg.pool_id).collect();
    assert!(used.contains(&PoolId(0)) && used.contains(&PoolId(1)));

    request.allowed_pools = Some(std::iter::once(1u32).collect());
    let confined = router.route(&snap, &request).expect("pool 1 only").best;
    assert!(!confined.legs.is_empty(), "pool 1 still routes");
    assert!(confined.legs.iter().all(|leg| leg.pool_id == PoolId(1)));

    request.allowed_pools = Some(roaring::RoaringBitmap::new());
    let err = router
        .route(&snap, &request)
        .expect_err("an empty allowlist leaves no path");
    assert!(matches!(err, RoutingError::Infeasible(_)), "{err}");
    assert_eq!(err.diag_code(), DiagCode::E6010);
}

#[test]
fn single_family_paths_never_mix_pool_kinds() {
    // USDC (0) -> MID (1) -> OUT (2). The cheap path hops from a UniV2 pool into a deep AeroV2
    // pool; the only single-family path continues through a shallow UniV2 pool.
    let pools = [
        cp_pool(PoolKindTag::UniV2, 0, 1, 1_000_000 * WAD, 1_000_000 * WAD),
        cp_pool(PoolKindTag::AeroV2, 1, 2, 1_000_000 * WAD, 1_000_000 * WAD),
        cp_pool(PoolKindTag::UniV2, 1, 2, 20_000 * WAD, 20_000 * WAD),
    ];
    let (snap, block, [usdc, _, out]) = build_cp_snapshot([18; 3], &pools).expect("snapshot");
    let mut request = RouteRequest::single_swap(
        block,
        TokenDemand::simple(usdc, out, U256::from(1_000 * WAD), U256::ZERO),
        usdc,
        1_000_000,
    );
    request.budget = SolveBudget::DETERMINISTIC;
    let split_kinds = |plan: &RoutePlan| {
        let mut kinds: Vec<(u8, PoolKindTag)> = plan
            .legs
            .iter()
            .map(|leg| (leg.split_index, leg.protocol_tag))
            .collect();
        kinds.dedup();
        kinds
    };
    let chains_two_kinds = |plan: &RoutePlan| {
        split_kinds(plan)
            .windows(2)
            .any(|pair| matches!(pair, [(s0, k0), (s1, k1)] if s0 == s1 && k0 != k1))
    };

    let mut router = ConvexRouter::new();
    let cheapest = router.route(&snap, &request).expect("mixed allowed").best;
    assert!(
        chains_two_kinds(&cheapest),
        "the cheapest path chains two kinds: {cheapest:?}"
    );

    request.path_families = PathFamilies::Single;
    let single = router.route(&snap, &request).expect("single family").best;
    assert!(!single.legs.is_empty(), "a single-family path exists");
    assert!(
        !chains_two_kinds(&single),
        "no path mixes kinds: {single:?}"
    );
    assert!(
        single
            .legs
            .iter()
            .all(|leg| leg.protocol_tag == PoolKindTag::UniV2)
    );
    assert!(
        single.net_output_after_gas < cheapest.net_output_after_gas,
        "the single-family path is the costlier one"
    );

    // Stage 1 never keeps an inadmissible path in the bounded path set.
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
        3,
        PathFamilies::Single,
        &mut scratch,
    )
    .expect("subgraph");
    assert!(
        !subgraph.paths.is_empty(),
        "single-family paths are enumerated"
    );
    let one_kind = |hops: &[PathHop]| {
        let mut kinds = hops
            .iter()
            .map(|hop| snap.csr.locator(hop.pool_id).map(|l| l.protocol_tag));
        let first = kinds.next().flatten();
        first.is_some() && kinds.all(|kind| kind == first)
    };
    assert!(subgraph.paths.iter().all(|path| one_kind(&path.hops)));
    assert!(subgraph.pools.iter().all(|&pid| pid != PoolId(1)));
}

/// A router whose clock advances `step_us` on every read: a machine so slow that any wall-clock
/// deadline passes after one read.
fn throttled_router(step_us: u64) -> ConvexRouter {
    ConvexRouter::with_clock(SolveClock::Stepped(SteppedClock::new(step_us)))
}

/// Telemetry without its wall-clock stage timings: the part that equal inputs reproduce exactly
/// under `SolveBudget::Iterations`.
const fn timings_removed(telemetry: SolverTelemetry) -> SolverTelemetry {
    SolverTelemetry {
        stage1_prune_us: 0,
        stage2_convex_us: 0,
        stage3_gas_prune_us: 0,
        stage4_replay_us: 0,
        total_solve_us: 0,
        ..telemetry
    }
}

/// A route plan with its wall-clock stage timings zeroed.
const fn without_timings(mut plan: RoutePlan) -> RoutePlan {
    plan.telemetry = timings_removed(plan.telemetry);
    plan
}

#[test]
fn budget_iterations_give_identical_route_plans_under_a_throttled_clock() {
    // Two equal deep pools: the optimum is a split that only the optional Stage-2/3 search finds.
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");
    let mut request = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, U256::from(50 * WAD), U256::ZERO),
        usdc,
        50_000_000,
    );
    request.budget = SolveBudget::DETERMINISTIC;

    let fast = ConvexRouter::new()
        .route(&snap, &request)
        .expect("fast clock")
        .best;
    let slow_a = throttled_router(1_000_000)
        .route(&snap, &request)
        .expect("1 s per clock read")
        .best;
    let slow_b = throttled_router(1_000_000)
        .route(&snap, &request)
        .expect("1 s per clock read, second run")
        .best;
    let crawl = throttled_router(3_600_000_000)
        .route(&snap, &request)
        .expect("1 h per clock read")
        .best;

    assert!(fast.legs.len() >= 2, "the optimum splits across both pools");
    assert_eq!(
        slow_a, slow_b,
        "equal clocks reproduce the plan bit for bit"
    );
    assert_eq!(without_timings(fast.clone()), without_timings(slow_a));
    assert_eq!(without_timings(fast.clone()), without_timings(crawl));

    // Control: on the same throttled clock a wall-clock budget truncates the search, so the
    // equality above is not vacuous.
    request.budget = SolveBudget::WallClock { ms: 150 };
    let truncated = throttled_router(1_000_000)
        .route(&snap, &request)
        .expect("wall clock on a throttled machine")
        .best;
    assert!(
        truncated.telemetry.active_set_evaluations < fast.telemetry.active_set_evaluations,
        "a passed deadline skips the optional Stage-3 search"
    );
    assert_ne!(without_timings(truncated), without_timings(fast));
}

#[test]
fn budget_zero_iteration_caps_keep_the_single_path_incumbents() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");
    let mut request = RouteRequest::single_swap(
        block,
        TokenDemand::simple(weth, usdc, U256::from(50 * WAD), U256::ZERO),
        usdc,
        50_000_000,
    );
    request.budget = SolveBudget::Iterations {
        conic: 0,
        dual: 0,
        active_sets: 0,
    };
    let plan = ConvexRouter::new()
        .route(&snap, &request)
        .expect("incumbents only")
        .best;
    assert_eq!(plan.legs.len(), 1, "no optional search: best single path");
    assert_eq!(plan.telemetry.conic_iterations, 0);
    assert_eq!(
        plan.telemetry.active_set_evaluations, 2,
        "exactly the two single-path incumbents"
    );
}

/// Desired-state request over `demands`: flow-only netting and the deterministic budget.
fn v2_request(block: BlockRef, base: AssetId, demands: &[TokenDemand]) -> Option<RouteRequest> {
    let (first, rest) = demands.split_first()?;
    let mut request = RouteRequest::single_swap(block, first.clone(), base, 1_000_000);
    request.demands.extend(rest.iter().cloned());
    request.netting = NettingMode::FlowOnly;
    request.budget = SolveBudget::DETERMINISTIC;
    Some(request)
}

/// Five 18-decimal tokens: 0 to 3 are linked by constant-product pools of two kinds, 4 has none.
fn v2_network() -> Option<(PoolSnapshot, BlockRef, [AssetId; 5])> {
    let pools = [
        cp_pool(PoolKindTag::UniV2, 0, 1, 1_000_000 * WAD, 1_000_000 * WAD),
        cp_pool(PoolKindTag::AeroV2, 0, 1, 500_000 * WAD, 500_000 * WAD),
        cp_pool(PoolKindTag::UniV2, 1, 2, 800_000 * WAD, 800_000 * WAD),
        cp_pool(PoolKindTag::AeroV2, 0, 2, 300_000 * WAD, 300_000 * WAD),
        cp_pool(PoolKindTag::UniV2, 2, 3, 400_000 * WAD, 400_000 * WAD),
    ];
    build_cp_snapshot([18; 5], &pools)
}

fn total(values: impl Iterator<Item = U256>) -> U256 {
    values.fold(U256::ZERO, |acc, value| acc + value)
}

/// The first per-trade conservation law a `route_v2` result breaks, if any, including that its
/// outcomes partition the request's demands.
fn v2_conservation_breach(demands: &[TokenDemand], result: &RoutingResultV2) -> Option<String> {
    let mut seen = vec![0u8; demands.len()];
    for outcome in &result.trades {
        let indices: Vec<usize> = match outcome {
            TradeOutcome::Routed(trade) => {
                if let Some(breach) = routed_trade_breach(demands, trade) {
                    return Some(breach);
                }
                trade.allocations.iter().map(|a| a.demand_index).collect()
            }
            TradeOutcome::Unroutable { contributors, .. } => {
                contributors.iter().map(|&i| usize::from(i)).collect()
            }
        };
        for idx in indices {
            *seen.get_mut(idx)? += 1;
        }
    }
    (!seen.iter().all(|&count| count == 1))
        .then(|| format!("demands must appear in exactly one outcome: {seen:?}"))
}

fn routed_trade_breach(demands: &[TokenDemand], trade: &RoutedTrade) -> Option<String> {
    let allocs = &trade.allocations;
    if total(allocs.iter().map(|a| a.external_routed_in)) != trade.amount_in {
        return Some(format!("input attribution is not exact: {trade:?}"));
    }
    if total(allocs.iter().map(|a| a.allocated_amount_out)) != trade.amount_out {
        return Some(format!("output attribution is not exact: {trade:?}"));
    }
    if total(allocs.iter().map(|a| a.enforceable_min_amount_out)) > trade.min_amount_out
        || trade.min_amount_out > trade.amount_out
    {
        return Some(format!(
            "floors exceed the enforced floor or output: {trade:?}"
        ));
    }
    if let SwapDemandKind::CoverDeficit { amount_out } = trade.kind
        && (trade.amount_out < amount_out || allocs.len() != 1)
    {
        return Some(format!(
            "an exact-output trade misses its target: {trade:?}"
        ));
    }
    for alloc in allocs {
        let demand = demands.get(alloc.demand_index)?;
        let spend_mismatch = match demand.kind {
            SwapDemandKind::SpendBucket => alloc.total_amount_in != demand.amount_in,
            SwapDemandKind::CoverDeficit { .. } => alloc.total_amount_in > demand.amount_in,
        };
        if !alloc.cow_netted_in.is_zero()
            || (alloc.token_in, alloc.token_out) != (demand.token_in, demand.token_out)
            || spend_mismatch
        {
            return Some(format!("allocation does not match its demand: {alloc:?}"));
        }
    }
    legs_breach(trade)
}

/// The legs must be consecutive split paths that chain token and amount from hop to hop, start in
/// `token_in`, end in `token_out` and add up to the trade's input, output and floor.
fn legs_breach(trade: &RoutedTrade) -> Option<String> {
    let mut spent = U256::ZERO;
    let mut received = U256::ZERO;
    let mut enforced = U256::ZERO;
    let mut legs = trade.legs.iter().peekable();
    while let Some(first) = legs.next() {
        if first.token_in != trade.token_in {
            return Some(format!("a split starts outside token_in: {first:?}"));
        }
        spent += first.amount_in;
        let mut hop = first;
        while let Some(next) = legs.next_if(|next| next.split_index == hop.split_index) {
            if next.token_in != hop.token_out || next.amount_in != hop.min_amount_out {
                return Some(format!("hops do not chain: {hop:?} -> {next:?}"));
            }
            hop = next;
        }
        if hop.token_out != trade.token_out {
            return Some(format!("a split ends outside token_out: {hop:?}"));
        }
        received += hop.expected_amount_out;
        enforced += hop.min_amount_out;
    }
    let sums = (spent, received, enforced);
    (sums != (trade.amount_in, trade.amount_out, trade.min_amount_out) || trade.legs.is_empty())
        .then(|| format!("legs {sums:?} do not add up to the trade: {trade:?}"))
}

/// Comparable view of a `route_v2` result with wall-clock timings removed.
fn v2_fingerprint(result: &RoutingResultV2) -> Vec<String> {
    result
        .trades
        .iter()
        .map(|outcome| match outcome {
            TradeOutcome::Routed(trade) => {
                let mut trade = trade.clone();
                trade.telemetry = timings_removed(trade.telemetry);
                format!("{trade:?}")
            }
            TradeOutcome::Unroutable {
                contributors,
                reason,
            } => format!("unroutable {contributors:?}: {reason}"),
        })
        .collect()
}

#[test]
fn route_v2_trade_without_a_path_is_unroutable_and_the_rest_still_routes() {
    let (snap, block, [a, b, c, d, isolated]) = v2_network().expect("network");
    let absent = AssetId::erc20(Chain::Base, synth_addr(0xEE));
    let bucket = |token_in, token_out, whole: u128| {
        TokenDemand::simple(token_in, token_out, U256::from(whole * WAD), U256::ZERO)
    };
    let demands = [
        bucket(a, b, 10),
        bucket(a, isolated, 5),
        bucket(a, b, 7),
        bucket(absent, b, 3),
        bucket(a, c, 4),
        bucket(c, d, 2),
    ];
    let request = v2_request(block, a, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("one bad bucket does not fail the request");
    assert_eq!(result.snapshot_block_hash, block.hash);
    assert_eq!(v2_conservation_breach(&demands, &result), None);

    let shape: Vec<(Vec<usize>, bool)> = result
        .trades
        .iter()
        .map(|outcome| match outcome {
            TradeOutcome::Routed(trade) => (
                trade.allocations.iter().map(|x| x.demand_index).collect(),
                true,
            ),
            TradeOutcome::Unroutable { contributors, .. } => (
                contributors.iter().map(|&i| usize::from(i)).collect(),
                false,
            ),
        })
        .collect();
    assert_eq!(
        shape,
        [
            (vec![0, 2], true), // a -> b: the two buckets merge
            (vec![4], true),    // a -> c
            (vec![1], false),   // a -> isolated: no pool touches the token
            (vec![5], true),    // c -> d
            (vec![3], false),   // the input token is absent from the snapshot
        ],
        "trades in snapshot-token order, absent tokens last"
    );
    for outcome in &result.trades {
        if let TradeOutcome::Unroutable { reason, .. } = outcome {
            assert!(
                matches!(
                    reason,
                    RoutingError::Infeasible(_) | RoutingError::TokenAbsent { demand_index: 3 }
                ),
                "{reason}"
            );
            assert_eq!(reason.diag_code(), DiagCode::E6010);
            assert!(reason.is_trade_local());
        }
    }
}

#[test]
fn route_v2_isolated_endpoints_preserve_merged_buckets_deficits_and_absent_demands() {
    let (snap, block, [a, b, _, _, isolated]) = v2_network().expect("network");
    let absent = AssetId::erc20(Chain::Base, synth_addr(0xEE));
    let bucket = |src, dst| TokenDemand::simple(src, dst, U256::from(WAD), U256::ONE);
    let demands = [
        bucket(absent, a),
        bucket(isolated, b),
        TokenDemand::cover_deficit(a, isolated, U256::from(WAD), U256::ONE, U256::ZERO),
        bucket(isolated, b),
    ];
    let mut request = v2_request(block, a, &demands).expect("request");
    request.max_hops = 2;
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    assert_eq!(result.snapshot_block_hash, block.hash);
    assert_eq!(result.finalists, []);
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    let [cover, spend, missing]: [TradeOutcome; 3] =
        result.trades.try_into().expect("three outcomes");
    for (outcome, indices, src, dst) in [
        (&cover, [2].as_slice(), a, isolated),
        (&spend, [1, 3].as_slice(), isolated, b),
    ] {
        let (contributors, reason) = unroutable(outcome).expect("isolated endpoint");
        assert_eq!(contributors, indices);
        assert_eq!(reason.diag_code(), DiagCode::E6010);
        assert!(matches!(reason, RoutingError::Infeasible(message)
            if message == &format!("no eligible paths between {src:?} and {dst:?} within 2 hops")));
    }
    assert!(matches!(
        unroutable(&missing),
        Some(([0], RoutingError::TokenAbsent { demand_index: 0 }))
    ));
}

#[test]
fn route_v2_empty_eligibility_preserves_errors_and_a_later_multi_hop_route() {
    let (mut snap, block, [a, b, _, d, isolated]) = v2_network().expect("network");
    let bucket = |src, dst| TokenDemand::simple(src, dst, U256::from(WAD), U256::ZERO);
    let mut request = v2_request(block, a, &[bucket(a, d)]).expect("request");
    let mut router = ConvexRouter::new();
    request.exclude_protocols = ProtocolMask::NONE
        .with(PoolKindTag::UniV2)
        .with(PoolKindTag::AeroV2);
    let excluded = router.route_v2(&snap, &request).expect("excluded");
    assert_eq!(excluded.finalists, []);
    assert!(matches!(
        excluded.trades.as_slice(),
        [TradeOutcome::Unroutable {
            reason: RoutingError::Infeasible(_),
            ..
        }]
    ));
    request.exclude_protocols = ProtocolMask::NONE;
    let liquid = core::mem::take(&mut snap.bitmaps.liquid_tier_pools);
    let illiquid = router.route_v2(&snap, &request).expect("illiquid");
    assert_eq!(v2_fingerprint(&illiquid), v2_fingerprint(&excluded));
    snap.bitmaps.liquid_tier_pools = liquid;
    request.demands.push(bucket(b, isolated));
    let mixed = router.route_v2(&snap, &request).expect("mixed");
    assert_eq!(mixed.finalists.first().expect("finalist").trades.len(), 1);
    assert!(
        matches!(mixed.trades.as_slice(), [TradeOutcome::Routed(trade), TradeOutcome::Unroutable { .. }] if trade.legs.len() >= 2)
    );
}

#[test]
fn route_v2_missing_reverse_row_still_checks_the_direct_pair_index() {
    let (mut snap, block, [a, b, ..]) = v2_network().expect("network");
    let request = v2_request(
        block,
        a,
        &[TokenDemand::simple(a, b, U256::from(WAD), U256::ZERO)],
    )
    .expect("request");
    // Simulate an unavailable token-to-pool row. The pool-to-token rows still contain
    // the direct pair, so the existing graph search can find it.
    snap.csr.token_offsets.truncate(2);
    assert_eq!(snap.pools_for_token(TokenId(1)), None);
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    assert!(matches!(
        result.trades.as_slice(),
        [TradeOutcome::Routed(_)]
    ));
}

#[test]
fn route_v2_no_paths_still_validates_gas_and_resolved_token_ids() {
    let (mut snap, block, [a, _, _, _, isolated]) = v2_network().expect("network");
    let request = |src, dst| {
        v2_request(
            block,
            a,
            &[TokenDemand::simple(src, dst, U256::from(WAD), U256::ZERO)],
        )
        .expect("request")
    };
    let mut router = ConvexRouter::new();
    let alias = request(
        AssetId::native(Chain::Base),
        AssetId::erc20(Chain::Base, Address::ZERO),
    );
    assert!(matches!(
        router.route_v2(&snap, &alias),
        Err(RoutingError::InvalidRequest(
            "source and destination tokens must differ"
        ))
    ));
    let disconnected = request(a, isolated);
    router.set_gas_pricing(
        hpm_routing::GasPricingMode::Unpriced,
        hpm_routing::RoutingDaModel::None,
    );
    assert!(matches!(
        router.route_v2(&snap, &disconnected),
        Err(RoutingError::InvalidRequest(
            "pinned gas pricing is unavailable"
        ))
    ));
    snap.csr.num_tokens = 4;
    assert!(matches!(
        ConvexRouter::new().route_v2(&snap, &disconnected),
        Err(RoutingError::InvalidRequest("token_id out of CSR bounds"))
    ));
}

#[test]
fn route_v2_request_faults_fail_the_whole_request() {
    let (snap, block, [a, b, ..]) = v2_network().expect("network");
    let valid = v2_request(
        block,
        a,
        &[TokenDemand::simple(a, b, U256::from(WAD), U256::ZERO)],
    )
    .expect("request");
    let refused = |request: &RouteRequest| {
        let err = ConvexRouter::new()
            .route_v2(&snap, request)
            .expect_err("a request fault");
        assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
        assert_eq!(err.diag_code(), DiagCode::E3020);
        assert!(!err.is_trade_local());
    };

    // route_v2 never nets in the router.
    refused(&RouteRequest {
        netting: NettingMode::RouterCow,
        ..valid.clone()
    });
    // A wall-clock budget would make desired-state routes depend on machine speed.
    refused(&RouteRequest {
        budget: SolveBudget::WallClock { ms: 150 },
        ..valid.clone()
    });
    // A pin mismatch fails the whole request, not one trade.
    let mut stale = valid;
    stale.snapshot_block.hash = B256::repeat_byte(0x01);
    refused(&stale);
    // Spend buckets whose merged input overflows U256 are a fault of the request.
    let bucket = TokenDemand::simple(a, b, U256::MAX, U256::ZERO);
    refused(&v2_request(block, a, &[bucket.clone(), bucket]).expect("request"));
}

#[test]
fn route_returns_exact_output_finalists() {
    let (snap, block, [a, b, ..]) = v2_network().expect("network");
    let mut request = RouteRequest::single_swap(
        block,
        TokenDemand::cover_deficit(a, b, U256::from(10 * WAD), U256::from(WAD), U256::ZERO),
        a,
        1_000_000,
    );
    request.budget = SolveBudget::DETERMINISTIC;
    let result = ConvexRouter::new()
        .route(&snap, &request)
        .expect("exact output route");
    assert!(result.finalists.len() > 1);
    assert!(result.finalists.len() <= 5);
    assert!(
        result
            .best
            .net_out_by_token
            .iter()
            .any(|&(asset, amount)| asset == b && amount >= U256::from(WAD))
    );
}

#[test]
fn portfolio_shortlist_replays_shared_liquidity_independently() {
    let (snapshot, block, [a, b, c, ..]) = v2_network().expect("network");
    let demands = [
        TokenDemand::simple(a, b, U256::from(1_000 * WAD), U256::ZERO),
        TokenDemand::simple(a, c, U256::from(1_000 * WAD), U256::ZERO),
    ];
    let request = v2_request(block, a, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snapshot, &request)
        .expect("route");
    assert_eq!(
        result.finalists.len(),
        5,
        "the bounded shortlist fills on this graph"
    );
    assert_finalists_replay(&snapshot, &result, demands.len());
}

#[test]
fn portfolio_reuses_a_pool_across_a_failure_then_branches_and_reroutes() {
    let depth = 1_000_000 * WAD;
    let pools = [
        cp_pool(PoolKindTag::UniV2, 0, 1, depth, depth),
        cp_pool(PoolKindTag::UniV2, 1, 2, depth, depth),
        cp_pool(PoolKindTag::AeroV2, 1, 2, depth, depth),
    ];
    let (snapshot, block, [a, b, c, isolated]) =
        build_cp_snapshot([18; 4], &pools).expect("network");
    let amount = U256::from(10_000 * WAD);
    let sell = |src, dst| TokenDemand::simple(src, dst, amount, U256::ZERO);
    let demands = [
        sell(a, b),
        sell(a, isolated),
        TokenDemand::cover_deficit(b, a, amount, U256::from(5_000 * WAD), U256::ZERO),
        sell(b, c),
        sell(c, b),
    ];
    let mut request = v2_request(block, a, &demands).expect("request");
    request.max_hops = 1;
    let mut router = throttled_router(1);
    let result = router.route_v2(&snapshot, &request).expect("route");
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    assert!(result.trades.get(1).and_then(unroutable).is_some());
    assert!(result.finalists.len() > 1);
    assert_finalists_replay(&snapshot, &result, 4);

    request.top_m_candidates = 1;
    let rerouted = router.route_v2(&snapshot, &request).expect("reroute");
    let fresh = throttled_router(1)
        .route_v2(&snapshot, &request)
        .expect("fresh");
    assert_eq!(v2_fingerprint(&rerouted), v2_fingerprint(&fresh));
    assert_eq!(rerouted.finalists, fresh.finalists);
    assert_eq!(rerouted.finalists.len(), 1);
    assert_finalists_replay(&snapshot, &rerouted, 4);
}

fn assert_finalists_replay(snapshot: &PoolSnapshot, result: &RoutingResultV2, routed_count: usize) {
    for (i, finalist) in result.finalists.iter().enumerate() {
        assert_eq!(
            usize::from(finalist.rank),
            i.saturating_add(1),
            "ordered ranks"
        );
        assert!(
            result
                .finalists
                .iter()
                .take(i)
                .all(|other| other.candidate_id != finalist.candidate_id),
            "unique execution IDs"
        );
        assert_eq!(finalist.trades.len(), routed_count, "complete portfolio");
        let mut working = snapshot.clone();
        for leg in finalist.trades.iter().flat_map(|trade| &trade.legs) {
            let address = |asset: AssetId| match asset.kind {
                hpm_domain::AssetKind::Native => Address::ZERO,
                hpm_domain::AssetKind::Erc20(address) => address,
            };
            let replay = working
                .token_id(address(leg.token_in))
                .zip(working.token_id(address(leg.token_out)))
                .and_then(|(input, output)| {
                    hpm_protocols::math::apply_pool_swap(
                        &mut working,
                        leg.pool_id,
                        input,
                        output,
                        leg.amount_in,
                    )
                    .ok()
                });
            assert_eq!(
                replay.map(|quote| quote.amount_out),
                Some(leg.expected_amount_out),
                "each branch commits its own earlier trades"
            );
        }
    }
}

/// The only element of `items`.
const fn only<T>(items: &[T]) -> Option<&T> {
    match items {
        [one] => Some(one),
        _ => None,
    }
}

fn routed(outcome: &TradeOutcome) -> Option<&RoutedTrade> {
    match outcome {
        TradeOutcome::Routed(trade) => Some(trade),
        TradeOutcome::Unroutable { .. } => None,
    }
}

fn unroutable(outcome: &TradeOutcome) -> Option<(&[u16], &RoutingError)> {
    match outcome {
        TradeOutcome::Routed(_) => None,
        TradeOutcome::Unroutable {
            contributors,
            reason,
        } => Some((contributors.as_slice(), reason)),
    }
}

/// USDC (0) and USDT (1), both 6 decimals, across two constant-product pools of two kinds.
fn usdc_usdt_pools() -> Option<(PoolSnapshot, BlockRef, [AssetId; 2])> {
    const UNIT: u128 = 1_000_000;
    build_cp_snapshot(
        [6, 6],
        &[
            cp_pool(
                PoolKindTag::UniV2,
                0,
                1,
                20_000_000 * UNIT,
                20_000_000 * UNIT,
            ),
            cp_pool(
                PoolKindTag::AeroV2,
                0,
                1,
                10_000_000 * UNIT,
                10_000_000 * UNIT,
            ),
        ],
    )
}

#[test]
fn exact_out_cover_deficit_floor_lands_within_one_bp_of_the_target() {
    // A concentrated-liquidity position created from USDC alone needs exactly 120,000 USDT.
    const UNIT: u128 = 1_000_000;
    let (snap, block, [usd_coin, tether]) = usdc_usdt_pools().expect("pools");
    let target = U256::from(120_000 * UNIT);
    // Reference floor of the whole ceiling at a 1:1 reference price and 200 bps of deviation:
    // the router scales it to the input actually spent.
    let ceiling = U256::from(1_000_000 * UNIT);
    let reference_floor = ceiling * U256::from(9_800u64) / U256::from(10_000u64);
    let demands = [TokenDemand::cover_deficit(
        usd_coin,
        tether,
        ceiling,
        target,
        reference_floor,
    )];
    let request = v2_request(block, usd_coin, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    let trade = only(&result.trades)
        .and_then(routed)
        .expect("one routed trade");
    assert_eq!(
        trade.kind,
        SwapDemandKind::CoverDeficit { amount_out: target }
    );
    assert!(
        trade.min_amount_out >= target,
        "covers the deficit even at the floor"
    );
    assert!(
        trade.min_amount_out - target <= U256::from(12 * UNIT),
        "at most 1 bp (12 USDT) of guaranteed surplus: {}",
        trade.min_amount_out - target
    );
    assert!(
        trade.amount_in < U256::from(122_000 * UNIT),
        "spends about the target, far below the ceiling"
    );
    let alloc = only(&trade.allocations).expect("one contributor");
    assert_eq!(
        alloc.min_amount_out,
        reference_floor * trade.amount_in / ceiling,
        "the reference floor scaled to the input spent"
    );
    assert!(
        alloc.enforceable_min_amount_out >= alloc.min_amount_out,
        "the enforced floor clears the scaled reference floor"
    );

    // A bounded multi-path search that buys too little reports what it observed.
    let short = [TokenDemand::cover_deficit(
        usd_coin,
        tether,
        U256::from(100 * UNIT),
        target,
        U256::ZERO,
    )];
    let request = v2_request(block, usd_coin, &short).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    let (contributors, reason) = only(&result.trades)
        .and_then(unroutable)
        .expect("one unroutable trade");
    assert_eq!(contributors, [0]);
    assert!(
        matches!(reason, RoutingError::CoverSearchIncomplete { .. }),
        "{reason}"
    );
    assert_eq!(reason.diag_code(), DiagCode::E6010);
}

#[test]
fn price_deviation_floor_below_the_reference_is_unroutable() {
    // A stock token whose pool trades 3 % below its reference price, next to a fair pool.
    const UNIT: u128 = 1_000_000;
    let (snap, block, [usdc, stock, fair]) = build_cp_snapshot(
        [6, 18, 18],
        &[
            cp_pool(PoolKindTag::UniV2, 0, 1, 10_300_000 * UNIT, 100_000 * WAD),
            cp_pool(PoolKindTag::UniV2, 0, 2, 10_000_000 * UNIT, 100_000 * WAD),
        ],
    )
    .expect("pools");
    // Reference: 1,000 USDC buys 10 tokens; the mandate allows 50 bps of price deviation.
    let reference_floor = U256::from(10 * WAD) * U256::from(9_950u64) / U256::from(10_000u64);
    let demands = [
        TokenDemand::simple(usdc, stock, U256::from(1_000 * UNIT), reference_floor),
        TokenDemand::simple(usdc, fair, U256::from(1_000 * UNIT), U256::from(9 * WAD)),
    ];
    let request = v2_request(block, usdc, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    let (off_market, at_market) = match result.trades.as_slice() {
        [first, second] => Some((first, second)),
        _ => None,
    }
    .expect("two outcomes");
    let (contributors, reason) = unroutable(off_market).expect("the far pool carries over");
    let fair_trade = routed(at_market).expect("the fair pool routes");
    assert_eq!(contributors, [0]);
    let (demand_index, enforceable_out, reported) = match reason {
        RoutingError::PriceDeviation {
            demand_index,
            enforceable_out,
            reference_floor,
        } => Some((*demand_index, *enforceable_out, *reference_floor)),
        _ => None,
    }
    .expect("price deviation");
    assert_eq!((demand_index, reported), (0, reference_floor));
    assert!(
        enforceable_out < reference_floor,
        "the floor misses the reference"
    );
    assert_eq!(reason.diag_code(), DiagCode::E6010);
    assert!(
        fair_trade.min_amount_out >= U256::from(9 * WAD),
        "the fair pool clears its floor"
    );

    // An exact-output deficit through the same pool overpays its input instead: 10 tokens cost
    // about 1,033 USDC against 1,000 at the reference. The scaled reference floor fails at that
    // input. The bounded follow-up cannot rule out every later input at token precision.
    let ceiling = U256::from(2_000 * UNIT);
    let ceiling_floor = U256::from(20 * WAD) * U256::from(9_950u64) / U256::from(10_000u64);
    let deficit = [TokenDemand::cover_deficit(
        usdc,
        stock,
        ceiling,
        U256::from(10 * WAD),
        ceiling_floor,
    )];
    let request = v2_request(block, usdc, &deficit).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    let (contributors, reason) = only(&result.trades)
        .and_then(unroutable)
        .expect("the deficit carries over");
    assert_eq!(contributors, [0]);
    assert!(
        matches!(reason, RoutingError::CoverSearchIncomplete { amount_out, max_out }
            if *amount_out == U256::from(10 * WAD) && max_out >= amount_out),
        "{reason}"
    );
}

#[test]
fn budget_route_v2_outcomes_are_identical_under_a_throttled_clock() {
    let (snap, block, [a, b, c, d, isolated]) = v2_network().expect("network");
    let demands = [
        TokenDemand::simple(a, b, U256::from(40_000 * WAD), U256::ZERO),
        TokenDemand::simple(a, d, U256::from(9_000 * WAD), U256::ZERO),
        TokenDemand::simple(b, c, U256::from(12_000 * WAD), U256::ZERO),
        TokenDemand::simple(c, isolated, U256::from(WAD), U256::ZERO),
        TokenDemand::cover_deficit(
            a,
            c,
            U256::from(50_000 * WAD),
            U256::from(7_000 * WAD),
            U256::ZERO,
        ),
    ];
    let request = v2_request(block, a, &demands).expect("request");
    let fast = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("fast clock");
    let slow = throttled_router(1_000_000)
        .route_v2(&snap, &request)
        .expect("1 s per clock read");
    assert_eq!(v2_conservation_breach(&demands, &fast), None);
    assert_eq!(v2_fingerprint(&fast), v2_fingerprint(&slow));
}

#[test]
fn route_v2_never_nets_and_splits_merged_proceeds_pro_rata() {
    let (snap, block, weth, usdc) = build_two_univ2_snapshot(
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
        500 * WAD,
        1_500_000 * 1_000_000,
        30,
    )
    .expect("snapshot");
    // Opposite directions in one custody domain: Stage 0 of a v1 request would net them.
    let nettable = |token_in, token_out, amount_in: u128| TokenDemand {
        custody_domain: [0x42u8; 32],
        ..TokenDemand::simple(token_in, token_out, U256::from(amount_in), U256::ZERO)
    };
    let demands = [
        nettable(weth, usdc, 10 * WAD),
        nettable(usdc, weth, 15_000 * 1_000_000),
        nettable(weth, usdc, 4 * WAD),
    ];
    let request = v2_request(block, usdc, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("route");
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    let trades: Vec<&RoutedTrade> = result.trades.iter().filter_map(routed).collect();
    assert_eq!(trades.len(), 2, "both directions route externally");
    for trade in &trades {
        for alloc in &trade.allocations {
            assert!(alloc.cow_netted_in.is_zero(), "nothing is netted");
        }
    }
    let merged = trades
        .iter()
        .find(|trade| trade.token_in == weth)
        .expect("merged WETH -> USDC trade");
    let (a, c) = match merged.allocations.as_slice() {
        [a, c] => Some((a, c)),
        _ => None,
    }
    .expect("two contributors");
    assert_eq!((a.demand_index, c.demand_index), (0, 2));
    // Exact 10 : 4 split of the merged proceeds; the remainder goes to the first contributor.
    let out = merged.amount_out;
    let (share_a, share_c) = (
        out * U256::from(10u64) / U256::from(14u64),
        out * U256::from(4u64) / U256::from(14u64),
    );
    let remainder = out - share_a - share_c;
    assert!(remainder < U256::from(2u64));
    assert_eq!(a.allocated_amount_out, share_a + remainder);
    assert_eq!(c.allocated_amount_out, share_c);
}

#[test]
fn route_v2_unpriced_output_token_carries_over_its_bucket_only() {
    let pools = [
        cp_pool(PoolKindTag::UniV2, 0, 1, 1_000_000 * WAD, 1_000_000 * WAD),
        cp_pool(PoolKindTag::UniV2, 0, 2, 1_000_000 * WAD, 1_000_000 * WAD),
    ];
    let (mut snap, block, [a, b, c]) = build_cp_snapshot([18; 3], &pools).expect("snapshot");
    // Token c has no price hint and no pool with the native token: gas cannot be valued in it.
    if let Some(meta) = snap.tokens.get_mut(2) {
        meta.base_price_hint_e18 = 0;
    }
    let demands = [
        TokenDemand::simple(a, b, U256::from(10 * WAD), U256::ZERO),
        TokenDemand::simple(a, c, U256::from(10 * WAD), U256::ZERO),
    ];
    let request = v2_request(block, a, &demands).expect("request");
    let result = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect("one unpriced bucket does not fail the request");
    assert_eq!(v2_conservation_breach(&demands, &result), None);
    let (priced, unpriced) = match result.trades.as_slice() {
        [priced, unpriced] => Some((priced, unpriced)),
        _ => None,
    }
    .expect("two outcomes");
    assert!(routed(priced).is_some(), "the priced bucket routes");
    let (contributors, reason) = unroutable(unpriced).expect("the unpriced bucket carries over");
    assert_eq!(contributors, [1]);
    assert!(
        matches!(
            reason,
            RoutingError::GasUnpriced {
                token_id: TokenId(2)
            }
        ),
        "{reason}"
    );
    assert_eq!(reason.diag_code(), DiagCode::E6010);

    // An unpriced base currency fails the request: every trade values its gas in it.
    let err = ConvexRouter::new()
        .route_v2(
            &snap,
            &RouteRequest {
                base_currency: c,
                ..request
            },
        )
        .expect_err("unpriced base currency");
    assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
    assert!(!err.is_trade_local());
}

/// One pool between two 18-decimal tokens (plus native ETH), filled in by `fill`.
fn one_pool_snapshot(
    kind: PoolKindTag,
    fill: impl FnOnce(&mut PoolSnapshot),
) -> Option<(PoolSnapshot, BlockRef, [AssetId; 2])> {
    let block = sample_block(Chain::Base);
    let (a0, a1) = (synth_addr(0x90), synth_addr(0x91));
    let custody_out = if kind == PoolKindTag::Erc4626 {
        CustodyKind::VaultShare
    } else {
        CustodyKind::FungibleErc20
    };
    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, custody_out),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let pair = [TokenId(0), TokenId(1)];
    let locator = PoolLocator {
        protocol_tag: kind,
        flags: default_pool_flags(),
        row_index: 0,
    };
    let csr = PoolGraphCsr::build(3, &[&pair], vec![locator]).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let header = PoolSnapshotHeader::from_block_ref(block);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    fill(&mut snap);
    let assets = [a0, a1].map(|addr| AssetId::erc20(Chain::Base, addr));
    Some((snap, block, assets))
}

#[test]
fn exact_out_cover_deficit_routes_below_a_ceiling_the_pool_cannot_absorb() {
    // A concentrated-liquidity pool hydrated over [-100, 100] ticks absorbs about one token.
    let liquidity = 200 * WAD;
    let (clmm, block, [a, b]) = one_pool_snapshot(PoolKindTag::UniV3, |snap| {
        let net = i128::try_from(liquidity).expect("fits");
        let ticks = snap.uni_v3.ticks.push_page(&[(-100, net), (100, -net)]);
        let pool = &mut snap.uni_v3;
        pool.pool_ids.push(PoolId(0));
        pool.addresses.push(AddressBytes::from(synth_addr(0x95)));
        pool.sqrt_price_x96
            .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).expect("tick 0")));
        pool.tick.push(0);
        pool.liquidity.push(liquidity);
        pool.fee_ppm.push(500);
        pool.tick_spacing.push(10);
        pool.tick_page_range.push(ticks.expect("tick page"));
        pool.hydrated_word_bounds
            .push(TickWordCoverage::inclusive(-1, 1));
    })
    .expect("CL pool");
    // A 1:1 vault that takes at most 1,000 tokens per deposit.
    let (vault, _, [asset, share]) = one_pool_snapshot(PoolKindTag::Erc4626, |snap| {
        let amount = |whole: u128| U256Bytes::from(U256::from(whole * WAD));
        let pool = &mut snap.erc4626;
        pool.pool_ids.push(PoolId(0));
        pool.vault_addresses
            .push(AddressBytes::from(synth_addr(0x96)));
        pool.asset_token.push(TokenId(0));
        pool.share_token.push(TokenId(1));
        pool.total_assets.push(amount(1_000_000));
        pool.total_supply.push(amount(1_000_000));
        pool.max_deposit.push(amount(1_000));
        pool.max_redeem.push(amount(1_000_000));
        pool.entry_fee_bps.push(0);
        pool.exit_fee_bps.push(0);
        pool.pause_state.push(VaultPauseState::Active);
    })
    .expect("vault");

    let wad = |num: u128, den: u128| U256::from(num * WAD / den);
    let cases = [
        (
            &clmm,
            a,
            b,
            wad(1, 2),
            [wad(9, 10), wad(10, 1), U256::from(u128::MAX)],
        ),
        (
            &vault,
            asset,
            share,
            wad(500, 1),
            [wad(1_000, 1), wad(1_000_000, 1), U256::from(u128::MAX)],
        ),
    ];
    for (snap, token_in, token_out, target, ceilings) in cases {
        for ceiling in ceilings {
            let demands = [TokenDemand::cover_deficit(
                token_in,
                token_out,
                ceiling,
                target,
                U256::ZERO,
            )];
            let request = v2_request(block, token_out, &demands).expect("request");
            let result = ConvexRouter::new().route_v2(snap, &request).expect("route");
            assert_eq!(v2_conservation_breach(&demands, &result), None);
            let trade = only(&result.trades).and_then(routed);
            assert!(
                trade.is_some_and(|trade| trade.min_amount_out >= target
                    && trade.min_amount_out - target <= target / U256::from(10_000u64)),
                "ceiling {ceiling} covers {target} within 1 bp: {result:?}"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn prop_quantize_split_exact_u256_conservation(
        total_lo in 1u128..1_000_000_000_000_000_000_000u128,
        w0 in 1u64..1_000_000_000u64,
        w1 in 0u64..1_000_000_000u64,
        w2 in 0u64..1_000_000_000u64,
        best_idx in 0usize..3usize,
    ) {
        let total = U256::from(total_lo);
        let weights = [w0, w1, w2];
        let quantized = quantize_split_amounts_u256(total, &weights, best_idx).expect("quantize");
        let sum = quantized.iter().copied().fold(U256::ZERO, |acc, x| acc + x);
        assert_eq!(sum, total, "quantized U256 split shares MUST sum exactly to total_amount_in");
    }

    #[test]
    fn prop_univ2_invariant_and_two_pool_split_dominance(
        r_a in 10_000_000u128..1_000_000_000_000u128,
        r_b in 10_000_000u128..1_000_000_000_000u128,
        dx in 1_000_000u128..5_000_000_000u128,
    ) {
        let mut a0 = r_a;
        let mut a1 = r_a;
        let k_before = U256::from(a0) * U256::from(a1);
        let out_a_full = univ2_swap_exact_in(
            PoolId(0), &mut a0, &mut a1, 30, SwapDirection::ZeroForOne, U256::from(dx)
        ).expect("swap A").amount_out;
        let k_after = U256::from(a0) * U256::from(a1);
        assert!(k_after >= k_before, "UniV2 k invariant must never decrease");

        let mut b0 = r_b;
        let mut b1 = r_b;
        let out_b_full = univ2_swap_exact_in(
            PoolId(1), &mut b0, &mut b1, 30, SwapDirection::ZeroForOne, U256::from(dx)
        ).expect("swap B").amount_out;

        // Proportional split by reserve depth must beat or equal both single-pool trades!
        let sum_r = U256::from(r_a) + U256::from(r_b);
        let dx_a = U256::from(dx) * U256::from(r_a) / sum_r;
        let dx_b = U256::from(dx) - dx_a;
        if !dx_a.is_zero() && !dx_b.is_zero() {
            let (mut sa0, mut sa1) = (r_a, r_a);
            let (mut sb0, mut sb1) = (r_b, r_b);
            let oa = univ2_swap_exact_in(PoolId(0), &mut sa0, &mut sa1, 30, SwapDirection::ZeroForOne, dx_a)
                .expect("split A").amount_out;
            let ob = univ2_swap_exact_in(PoolId(1), &mut sb0, &mut sb1, 30, SwapDirection::ZeroForOne, dx_b)
                .expect("split B").amount_out;
            assert!(
                oa + ob + U256::from(2u64) >= out_a_full.max(out_b_full),
                "reserve-proportional 2-pool split must beat single pool (up to 2 wei floor)"
            );
        }
    }

    #[test]
    fn prop_no_as_float_conversion_bounds(
        v in 0u64..9_007_199_254_740_991u64, // exact IEEE-754 binary64 integer range (2^53 - 1)
        frac_bps in 0u16..=10_000u16,
    ) {
        let f = u64_to_f64(v);
        let back = f64_to_u128_floor(f).expect("finite non-negative floor");
        assert_eq!(back, u128::from(v), "u64 -> f64 -> u128 exact roundtrip below 2^53");

        let frac = f64::from(frac_bps) / 10_000.0;
        let w = f64_fraction_to_weight(frac, 1_000_000);
        assert!(w <= 1_000_000, "quantized weight must stay within [0, scale]");
    }
}

/// Executes a single proptest case or shrink evaluation inside `catch_unwind`, converting panics
/// (such as `.expect(...)` or `assert!(...)` failures) into `Err("panicked: ...")` while
/// resetting worker scratch state so subsequent evaluations never observe a half-mutated worker.
fn run_case_catching_panic<W, V, Init, Check>(
    worker: &mut W,
    init_worker: &Init,
    check: &Check,
    val: &V,
) -> Result<(), String>
where
    Init: Fn() -> W,
    Check: Fn(&mut W, &V) -> Result<(), String>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(worker, val))) {
        Ok(result) => result,
        Err(payload) => {
            *worker = init_worker();
            let cell = std::cell::Cell::new(Some(payload));
            let mut extract_runner = proptest::test_runner::TestRunner::new(ProptestConfig {
                max_shrink_iters: 0,
                failure_persistence: None,
                ..ProptestConfig::default()
            });
            let reason = match extract_runner.run_one(Just(()), |()| {
                if let Some(p) = cell.take() {
                    std::panic::resume_unwind(p);
                }
                Ok(())
            }) {
                Err(
                    proptest::test_runner::TestError::Fail(reason, ())
                    | proptest::test_runner::TestError::Abort(reason),
                ) => reason.to_string(),
                Ok(_) => String::from("<unknown panic value>"),
            };
            Err(format!("panicked: {reason}"))
        }
    }
}

/// Runs `cases` deterministically generated `proptest` inputs across a bounded worker pool
/// (one reused `W` per worker thread) and shrinks the lowest-index failing `ValueTree` if any
/// assertion fails or panics. Returns `Ok(())` when all cases pass, or `Err(message)` on failure.
fn run_proptest_cases_parallel<S, W, Init, Check, Weight>(
    cases: u32,
    strategy: S,
    init_worker: Init,
    weight_of: Weight,
    check: Check,
) -> Result<(), String>
where
    S: proptest::strategy::Strategy,
    S::Value: Sync + core::fmt::Debug,
    Init: Fn() -> W + Sync,
    Weight: Fn(&S::Value) -> usize,
    Check: Fn(&mut W, &S::Value) -> Result<(), String> + Sync,
{
    use core::sync::atomic::{AtomicUsize, Ordering};
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    use std::num::NonZeroUsize;
    use std::thread;

    let mut runner = TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let case_count = usize::try_from(cases).unwrap_or(0);
    let mut trees: Vec<S::Tree> = Vec::with_capacity(case_count);
    let mut values: Vec<S::Value> = Vec::with_capacity(case_count);
    for _ in 0..case_count {
        let tree = strategy
            .new_tree(&mut runner)
            .map_err(|reason| format!("proptest strategy rejected input: {reason}"))?;
        values.push(tree.current());
        trees.push(tree);
    }

    // Dispatch heaviest cases first (LPT) to avoid long-tail stragglers.
    let mut order: Vec<usize> = (0..values.len()).collect();
    order.sort_by(|&a, &b| {
        let wa = values.get(a).map_or(0, &weight_of);
        let wb = values.get(b).map_or(0, &weight_of);
        wb.cmp(&wa).then_with(|| a.cmp(&b))
    });

    let worker_count = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_ROUTING_WORKERS)
        .min(order.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let values_ref = values.as_slice();
    let order_ref = order.as_slice();
    let init_ref = &init_worker;
    let check_ref = &check;

    let failures: Vec<(usize, String)> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next = &next_idx;
            handles.push(scope.spawn(move || {
                let mut worker = init_ref();
                let mut local_failures: Vec<(usize, String)> = Vec::new();
                loop {
                    let pos = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&case_idx) = order_ref.get(pos) else {
                        break;
                    };
                    let Some(val) = values_ref.get(case_idx) else {
                        continue;
                    };
                    if let Err(err) = run_case_catching_panic(&mut worker, init_ref, check_ref, val)
                    {
                        local_failures.push((case_idx, err));
                    }
                }
                local_failures
            }));
        }
        let mut merged = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(batch) => merged.extend(batch),
                Err(_) => merged.push((usize::MAX, "proptest worker thread panicked".to_owned())),
            }
        }
        merged
    });

    if let Some((case_idx, mut err)) = failures.into_iter().min_by_key(|(idx, _)| *idx) {
        let mut worker = init_worker();
        if let Some(tree) = trees.get_mut(case_idx) {
            let mut best = tree.current();
            let max_shrink_iters = runner.config().max_shrink_iters();
            let mut shrink_iters = 0u32;
            if tree.simplify() {
                while shrink_iters < max_shrink_iters {
                    shrink_iters = shrink_iters.saturating_add(1);
                    let candidate = tree.current();
                    match run_case_catching_panic(&mut worker, &init_worker, &check, &candidate) {
                        Err(shrunk_err) => {
                            best = candidate;
                            err = shrunk_err;
                            if !tree.simplify() {
                                break;
                            }
                        }
                        Ok(()) => {
                            if !tree.complicate() {
                                break;
                            }
                        }
                    }
                }
            }
            return Err(format!(
                "proptest case #{case_idx} failed on {best:?}: {err}"
            ));
        }
        return Err(format!("proptest case #{case_idx} failed: {err}"));
    }
    Ok(())
}

#[test]
fn parallel_proptest_preserves_case_index_shrinks_and_reports_panics() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use proptest::num::u64::BinarySearch;
    use proptest::strategy::{NewTree, Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    #[derive(Debug)]
    struct IndexedShrinkStrategy {
        next_idx: AtomicUsize,
        start: u64,
    }

    struct IndexedShrinkTree {
        idx: usize,
        val: BinarySearch,
    }

    impl ValueTree for IndexedShrinkTree {
        type Value = (usize, u64);

        fn current(&self) -> Self::Value {
            (self.idx, self.val.current())
        }

        fn simplify(&mut self) -> bool {
            self.val.simplify()
        }

        fn complicate(&mut self) -> bool {
            self.val.complicate()
        }
    }

    impl Strategy for IndexedShrinkStrategy {
        type Tree = IndexedShrinkTree;
        type Value = (usize, u64);

        fn new_tree(&self, _runner: &mut TestRunner) -> NewTree<Self> {
            let idx = self.next_idx.fetch_add(1, Ordering::Relaxed);
            Ok(IndexedShrinkTree {
                idx,
                val: BinarySearch::new(self.start),
            })
        }
    }

    // Formatted `String` panic (such as `.expect(...)` / `assert!(..., "...")`) on case #3 must:
    // - retain exact `case_idx = 3` (beating a later non-panic `Err` on case #4 despite LPT order),
    // - reset mutated worker scratch state after unwinding,
    // - shrink `1_000` down to the exact minimal failing input `42`, and
    // - surface the shrunk panic message.
    let err = run_proptest_cases_parallel(
        16,
        IndexedShrinkStrategy {
            next_idx: AtomicUsize::new(0),
            start: 1_000,
        },
        || 0u64,
        |&(idx, _)| if idx == 4 { 100 } else { 1 },
        |worker, &(idx, v)| {
            if *worker != 0 {
                return Err(format!(
                    "stale worker state leaked after panic: {}",
                    *worker
                ));
            }
            if idx == 3 && v >= 42 {
                *worker = 999;
                assert!(v < 42, "threshold breached at v={v}");
            }
            if idx == 4 {
                return Err(String::from("later non-panic failure"));
            }
            Ok(())
        },
    )
    .expect_err("panicking case must return Err with shrunk counterexample");

    assert_eq!(
        err, "proptest case #3 failed on (3, 42): panicked: threshold breached at v=42",
        "panicking case must preserve exact case_idx, shrink to minimal input, and report panic reason"
    );

    // Static `&'static str` panic payload (from `assert!(..., "literal")`) must also shrink
    // cleanly and preserve its exact message.
    let static_err = run_proptest_cases_parallel(
        8,
        IndexedShrinkStrategy {
            next_idx: AtomicUsize::new(0),
            start: 500,
        },
        || (),
        |&(idx, _)| idx,
        |(), &(idx, v)| {
            assert!(!(idx == 2 && v >= 7), "static route failure");
            Ok(())
        },
    )
    .expect_err("static panic case must return Err");

    assert_eq!(
        static_err,
        "proptest case #2 failed on (2, 7): panicked: static route failure"
    );

    // `.expect(...)` panic (matching `route_v2(...).expect("route")` / `single_outcome(...).expect("conserves")`)
    // must also preserve `case_idx`, shrink to minimal input, and surface the `.expect` reason.
    let expect_err = run_proptest_cases_parallel(
        8,
        IndexedShrinkStrategy {
            next_idx: AtomicUsize::new(0),
            start: 200,
        },
        || (),
        |&(idx, _)| idx,
        |(), &(idx, v)| {
            let route_res: Result<u64, &str> = if idx == 1 && v >= 13 {
                Err("insufficient liquidity")
            } else {
                Ok(v)
            };
            let _ = route_res.expect("route");
            Ok(())
        },
    )
    .expect_err("expect panic case must return Err");

    assert_eq!(
        expect_err,
        "proptest case #1 failed on (1, 13): panicked: route: \"insufficient liquidity\""
    );
}

#[test]
fn prop_route_v2_conserves_every_trade() {
    let (snap, block, tokens) = v2_network().expect("network");
    let strategy = prop_vec(
        (0usize..5, 1usize..5, 1u64..20_000u64, proptest::bool::ANY),
        1..7,
    );
    let outcome = run_proptest_cases_parallel(
        64,
        strategy,
        ConvexRouter::new,
        Vec::len,
        |router, picks| {
            let token = |idx: usize| tokens.get(idx % tokens.len()).copied().expect("token");
            let demands: Vec<TokenDemand> = picks
                .iter()
                .map(|&(from, step, whole, exact_out)| {
                    let (token_in, token_out) = (token(from), token(from + step));
                    let amount = U256::from(whole) * U256::from(WAD);
                    if exact_out {
                        // Cover `amount` with a ceiling that may or may not buy it.
                        let ceiling = amount * U256::from(3u64) / U256::from(2u64);
                        TokenDemand::cover_deficit(token_in, token_out, ceiling, amount, U256::ZERO)
                    } else {
                        TokenDemand::simple(token_in, token_out, amount, U256::ZERO)
                    }
                })
                .collect();
            let request = v2_request(block, token(0), &demands).expect("request");
            let result = router
                .route_v2(&snap, &request)
                .expect("trade faults never fail the request");
            if let Some(breach) = v2_conservation_breach(&demands, &result) {
                return Err(breach);
            }
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(()));
}

// === Exact-output search: review regressions and brute-force differentials (PR-35 review) ===

/// One pool between token 0 and token 1 of [`pair_snapshot`].
#[derive(Clone, Copy, Debug)]
enum PairPool {
    /// Uniswap v2 pool with raw reserves `(token 0, token 1)` and a 30 bp fee.
    Cp(u128, u128),
    /// ERC-4626 vault taking token 0 for shares in token 1, at most `cap` per deposit.
    Vault {
        assets: u128,
        supply: u128,
        cap: u128,
        entry_fee_bps: u16,
    },
    /// Concentrated liquidity `liquidity` hydrated over ticks `[-100, 100]` around tick 0.
    Clmm { liquidity: u128 },
    /// Concentrated liquidity `liquidity` over ticks `[lower, upper]`, priced at tick 0, with a
    /// `fee_ppm` swap fee.
    ClmmRange {
        liquidity: u128,
        fee_ppm: u32,
        lower: i32,
        upper: i32,
    },
    /// Aerodrome volatile pool with raw reserves `(token 0, token 1)` and a `fee_ppm` swap fee.
    AeroVolatile {
        reserve0: u128,
        reserve1: u128,
        fee_ppm: u32,
    },
}

/// A fee-free vault whose share costs `assets / supply` of token 0, taking at most `cap`.
const fn vault(assets: u128, supply: u128, cap: u128) -> PairPool {
    PairPool::Vault {
        assets,
        supply,
        cap,
        entry_fee_bps: 0,
    }
}

/// Two 18-decimal tokens worth one base unit each (token 1 is a vault share when a vault is
/// present) plus native ETH, joined by `pools` in pool-id order.
fn pair_snapshot(pools: &[PairPool]) -> Option<(PoolSnapshot, BlockRef, [AssetId; 2])> {
    let block = sample_block(Chain::Base);
    let (a0, a1) = (synth_addr(0x70), synth_addr(0x71));
    let share_custody = if pools.iter().any(|p| matches!(p, PairPool::Vault { .. })) {
        CustodyKind::VaultShare
    } else {
        CustodyKind::FungibleErc20
    };
    let tokens = vec![
        make_token(a0, 18, WAD, CustodyKind::FungibleErc20),
        make_token(a1, 18, WAD, share_custody),
        make_token(Address::ZERO, 18, 3_000 * WAD, CustodyKind::Native),
    ];
    let pair = [TokenId(0), TokenId(1)];
    let pool_tokens: Vec<&[TokenId]> = pools.iter().map(|_| pair.as_slice()).collect();
    let mut rows = [0u32; 4];
    let mut locators = Vec::with_capacity(pools.len());
    for pool in pools {
        let (protocol_tag, slot) = match pool {
            PairPool::Cp(..) => (PoolKindTag::UniV2, 0),
            PairPool::Vault { .. } => (PoolKindTag::Erc4626, 1),
            PairPool::Clmm { .. } | PairPool::ClmmRange { .. } => (PoolKindTag::UniV3, 2),
            PairPool::AeroVolatile { .. } => (PoolKindTag::AeroV2, 3),
        };
        let row = rows.get_mut(slot)?;
        locators.push(PoolLocator {
            protocol_tag,
            flags: default_pool_flags(),
            row_index: *row,
        });
        *row += 1;
    }
    let csr = PoolGraphCsr::build(3, &pool_tokens, locators).ok()?;
    let count = u32::try_from(pools.len()).ok()?;
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert_range(0..count);
    bitmaps.touching_hubs.insert_range(0..count);
    let header = PoolSnapshotHeader::from_block_ref(block);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);
    let raw = |value: u128| U256Bytes::from(U256::from(value));
    for ((pid, tag), pool) in (0u32..).zip(0x60u8..).zip(pools) {
        let address = AddressBytes::from(synth_addr(tag));
        match *pool {
            PairPool::Cp(reserve0, reserve1) => {
                let v2 = &mut snap.uni_v2;
                v2.pool_ids.push(PoolId(pid));
                v2.addresses.push(address);
                v2.reserve0.push(reserve0);
                v2.reserve1.push(reserve1);
                v2.fee_bps.push(30);
                v2.gas_overhead.push(95_000);
            }
            PairPool::Vault {
                assets,
                supply,
                cap,
                entry_fee_bps,
            } => {
                let v = &mut snap.erc4626;
                v.pool_ids.push(PoolId(pid));
                v.vault_addresses.push(address);
                v.asset_token.push(TokenId(0));
                v.share_token.push(TokenId(1));
                v.total_assets.push(raw(assets));
                v.total_supply.push(raw(supply));
                v.max_deposit.push(raw(cap));
                v.max_redeem.push(raw(u128::MAX));
                v.entry_fee_bps.push(entry_fee_bps);
                v.exit_fee_bps.push(0);
                v.pause_state.push(VaultPauseState::Active);
            }
            PairPool::Clmm { liquidity } => {
                push_clmm(&mut snap, pid, address, liquidity, 500, (-100, 100))?;
            }
            PairPool::ClmmRange {
                liquidity,
                fee_ppm,
                lower,
                upper,
            } => {
                push_clmm(&mut snap, pid, address, liquidity, fee_ppm, (lower, upper))?;
            }
            PairPool::AeroVolatile {
                reserve0,
                reserve1,
                fee_ppm,
            } => {
                let aero = &mut snap.aero_v2;
                aero.pool_ids.push(PoolId(pid));
                aero.addresses.push(address);
                aero.curve_kind.push(SolidlyCurveKind::Volatile);
                aero.reserve0.push(raw(reserve0));
                aero.reserve1.push(raw(reserve1));
                aero.dec0_scale.push(raw(WAD));
                aero.dec1_scale.push(raw(WAD));
                aero.fee_ppm.push(fee_ppm);
            }
        }
    }
    Some((
        snap,
        block,
        [a0, a1].map(|addr| AssetId::erc20(Chain::Base, addr)),
    ))
}

/// Appends a concentrated-liquidity pool with `liquidity` over `(lower, upper)` ticks, priced at
/// tick 0, to `snap`.
fn push_clmm(
    snap: &mut PoolSnapshot,
    pid: u32,
    address: AddressBytes,
    liquidity: u128,
    fee_ppm: u32,
    (lower, upper): (i32, i32),
) -> Option<()> {
    let net = i128::try_from(liquidity).ok()?;
    let ticks = snap
        .uni_v3
        .ticks
        .push_page(&[(lower, net), (upper, -net)])?;
    let v3 = &mut snap.uni_v3;
    v3.pool_ids.push(PoolId(pid));
    v3.addresses.push(address);
    v3.sqrt_price_x96
        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).ok()?));
    v3.tick.push(0);
    v3.liquidity.push(if lower <= 0 && 0 < upper {
        liquidity
    } else {
        0
    });
    v3.fee_ppm.push(fee_ppm);
    v3.tick_spacing.push(10);
    v3.tick_page_range.push(ticks);
    v3.hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-1, 1));
    Some(())
}

/// `route_v2` request covering `target` of token 1 from at most `ceiling` of token 0, with no
/// gas, no slippage and at most `max_splits` legs.
fn cover_request(
    block: BlockRef,
    [token_in, token_out]: [AssetId; 2],
    ceiling: U256,
    target: U256,
    reference_floor: U256,
    max_splits: u8,
) -> Option<RouteRequest> {
    let demand = TokenDemand::cover_deficit(token_in, token_out, ceiling, target, reference_floor);
    let mut request = v2_request(block, token_out, &[demand])?;
    request.gas_price_wei = 0;
    request.max_slippage_bps = 0;
    request.max_splits = max_splits;
    Some(request)
}

/// The single trade of `result`, after checking every conservation law of the request.
fn single_outcome<'r>(
    request: &RouteRequest,
    result: &'r RoutingResultV2,
) -> Result<&'r TradeOutcome, String> {
    if let Some(breach) = v2_conservation_breach(&request.demands, result) {
        return Err(breach);
    }
    only(&result.trades).ok_or_else(|| format!("one outcome expected: {result:?}"))
}

/// Split limits under which every review regression must hold: single paths only, and the
/// default search.
const SPLIT_LIMITS: [u8; 2] = [1, RouteRequest::DEFAULT_MAX_SPLITS];

#[test]
fn exact_out_uses_the_first_input_that_also_meets_the_rounded_floor() {
    // At the larger scale the next output step is 1,500 input units away.
    for (assets_per_two_shares, ceiling, floor, expected) in [
        (3u128, 15_006u64, 10_002u64, 15_005u64),
        (3_000, 15_012_001, 10_007, 15_004_500),
    ] {
        let (snapshot, block, assets) =
            pair_snapshot(&[vault(assets_per_two_shares, 2, u128::from(ceiling))]).expect("vault");
        let mut request = cover_request(
            block,
            assets,
            U256::from(ceiling),
            U256::from(10_001u64),
            U256::from(floor),
            1,
        )
        .expect("request");
        request.max_slippage_bps = 1;
        let outcome = route_one(&snapshot, &request).expect("conservation");
        let trade = routed(&outcome).expect("first admissible amount clears both bounds");
        assert_eq!(trade.amount_in, U256::from(expected));
        assert!(trade.min_amount_out >= U256::from(10_001u64));
    }
}

#[test]
fn exact_out_floor_budget_reports_incomplete() {
    let (snapshot, block, assets) = pair_snapshot(&[vault(1, 1, 2_000_000)]).expect("vault");
    let mut request = cover_request(
        block,
        assets,
        U256::from(2_000_000u64),
        U256::from(1_000_001u64),
        U256::from(1_999_801u64),
        1,
    )
    .expect("request");
    request.max_slippage_bps = 1;
    // The proportional reference floor can hold at a later input despite exhausting probes.
    let witness = 1_005_026u64;
    assert!(witness * 9_999 / 10_000 >= witness * 1_999_801 / 2_000_000);
    let outcome = route_one(&snapshot, &request).expect("conservation");
    assert!(
        matches!(
            unroutable(&outcome),
            Some((_, RoutingError::CoverSearchIncomplete { max_out, .. }))
                if *max_out >= U256::from(1_500_001u64)
        ),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_optional_grid_pricing_failure_keeps_the_verified_route() {
    let (mut snapshot, block, assets) = pair_snapshot(&[
        vault(1, 1, 20),
        vault(1, 2, 3),
        vault(1, 2, 3),
        vault(1, 1, 260_000),
    ])
    .expect("vaults");
    let direct = [TokenId(0), TokenId(1)];
    let pricing = [TokenId(2), TokenId(1)];
    let locators = (0..4)
        .map(|row_index| PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: default_pool_flags(),
            row_index,
        })
        .collect();
    snapshot.csr =
        PoolGraphCsr::build(3, &[&direct, &direct, &direct, &pricing], locators).expect("CSR");
    *snapshot
        .erc4626
        .asset_token
        .get_mut(3)
        .expect("pricing row") = TokenId(2);
    snapshot
        .tokens
        .get_mut(1)
        .expect("output token")
        .base_price_hint_e18 = 0;

    let mut request = cover_request(
        block,
        assets,
        U256::from(20u64),
        U256::from(10u64),
        U256::ZERO,
        2,
    )
    .expect("request");
    request.base_currency = AssetId::native(Chain::Base);
    request.max_hops = 1;
    let unpriced = route_one(&snapshot, &request).expect("conservation");
    let split = routed(&unpriced).expect("with no gas cost, the split covers");
    assert_eq!(split.amount_in, U256::from(5u64));
    assert_eq!(split.legs.len(), 2);

    request.gas_price_wei = 1;
    let outcome = route_one(&snapshot, &request).expect("conservation");
    let trade = routed(&outcome).expect("the sole priced path remains available");
    assert_eq!(trade.amount_in, U256::from(10u64));
    assert_eq!(trade.legs.len(), 1);
}

#[test]
fn exact_out_can_leave_both_capped_legs_below_capacity() {
    let (snapshot, block, assets) =
        pair_snapshot(&[vault(2, 3, 5), vault(3, 2, 6), vault(3, 4, 5)]).expect("vaults");
    for max_splits in [2, 3, 6] {
        let request = cover_request(
            block,
            assets,
            U256::from(7u64),
            U256::from(10u64),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let outcome = route_one(&snapshot, &request).expect("conservation");
        let trade = routed(&outcome).expect("two partial legs cover");
        assert_eq!(trade.amount_in, U256::from(7u64));
        assert_eq!(trade.amount_out, U256::from(10u64));
        assert_eq!(trade.legs.len(), 2);
    }
    let request = cover_request(
        block,
        assets,
        U256::from(7u64),
        U256::from(10u64),
        U256::from(11u64),
        3,
    )
    .expect("request");
    let outcome = route_one(&snapshot, &request).expect("conservation");
    assert!(
        matches!(unroutable(&outcome), Some((_, RoutingError::PriceDeviation {
            enforceable_out, reference_floor, ..
        })) if *enforceable_out == U256::from(10u64) && *reference_floor == U256::from(11u64)),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_capped_search_keeps_the_cheaper_floor_passing_split() {
    let (snapshot, block, assets) =
        pair_snapshot(&[vault(17, 26, 108), vault(511, 33, 79), vault(3, 14, 68)]).expect("vaults");
    for floor in [0u64, 390] {
        let request = cover_request(
            block,
            assets,
            U256::from(93u64),
            U256::from(328u64),
            U256::from(floor),
            6,
        )
        .expect("request");
        let outcome = route_one(&snapshot, &request).expect("conservation");
        let trade = routed(&outcome).expect("cheaper cover passes");
        assert_eq!(trade.amount_in, U256::from(76u64));
        assert_eq!(trade.amount_out, U256::from(329u64));
    }
}

#[test]
fn exact_out_p1_1_vault_plateau_spends_the_least_covering_input() {
    // GPT review P1-1: one share per 200 assets, so every deposit in 200..=399 buys one share.
    // The reference floor is 2 shares at the 399 ceiling; scaled to the 200 actually spent it is
    // ⌊2·200/399⌋ = 1, which the plan meets.
    let (snap, block, assets) =
        pair_snapshot(&[vault(200_000, 1_000, u128::MAX >> 1)]).expect("vault");
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(399u64),
            U256::from(1u64),
            U256::from(2u64),
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        let trade = routed(outcome).expect("routes at the least covering input");
        assert_eq!(
            (trade.amount_in, trade.amount_out),
            (U256::from(200u64), U256::from(1u64)),
            "max_splits {max_splits}: {trade:?}"
        );
        let alloc = only(&trade.allocations).expect("one contributor");
        assert_eq!(
            (alloc.min_amount_out, alloc.enforceable_min_amount_out),
            (U256::from(1u64), U256::from(1u64)),
            "the reference floor scaled to 200 of 399"
        );
    }
}

#[test]
fn exact_out_p1_2_capped_vault_covers_below_every_ceiling() {
    // GPT review P1-2: the first share comes at 200 and the vault takes at most 200. Undersized
    // probes replay zero shares; only deposits above 200 are rejected.
    let (snap, block, assets) = pair_snapshot(&[vault(200_000, 1_000, 200)]).expect("vault");
    for max_splits in SPLIT_LIMITS {
        for ceiling in [
            U256::from(200u64),
            U256::from(399u64),
            U256::from(u128::MAX),
        ] {
            let request = cover_request(
                block,
                assets,
                ceiling,
                U256::from(1u64),
                U256::ZERO,
                max_splits,
            )
            .expect("request");
            let result = ConvexRouter::new()
                .route_v2(&snap, &request)
                .expect("route");
            let outcome = single_outcome(&request, &result).expect("conserves");
            let trade = routed(outcome);
            assert!(
                trade.is_some_and(|t| t.amount_in == U256::from(200u64)),
                "max_splits {max_splits}, ceiling {ceiling}: {outcome:?}"
            );
        }
    }
}

#[test]
fn exact_out_codex_5p_vault_covers_between_its_share_price_and_its_cap() {
    // Codex thread 5p: total_assets 600, total_supply 1, max_deposit 700, ceiling 1000.
    let (snap, block, assets) = pair_snapshot(&[vault(600, 1, 700)]).expect("vault");
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(1_000u64),
            U256::from(1u64),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        assert!(
            routed(outcome).is_some_and(
                |t| (t.amount_in, t.amount_out) == (U256::from(600u64), U256::from(1u64))
            ),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_codex_5c_ranks_candidates_by_the_input_they_spend() {
    // Codex thread 5c: the deep pool ranks first by exact-input output at a large scale, but
    // pool 1 covers 100 with 21 (at 20 it buys 99) while pool 2 needs 112.
    let (snap, block, assets) = pair_snapshot(&[
        PairPool::Cp(1_000_000_000, 10_000_000),
        PairPool::Cp(10, 150),
        PairPool::Cp(1_000, 1_000),
    ])
    .expect("pools");
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(1_000_000_000u64),
            U256::from(100u64),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        let trade = routed(outcome).expect("routes");
        assert_eq!(trade.amount_in, U256::from(21u64), "{trade:?}");
        assert!(
            trade.legs.iter().all(|leg| leg.pool_id == PoolId(1)),
            "through pool 1 only: {trade:?}"
        );
    }
}

#[test]
fn exact_out_p1_3_two_tick_windows_cover_a_deficit_neither_pool_absorbs() {
    // GPT review P1-3: each pool's hydrated window absorbs about one token, so 1.5 tokens need
    // both. A 1.6-token ceiling and a 3-token ceiling must both route at about 1.5.
    let liquidity = 200 * WAD;
    let (snap, block, assets) =
        pair_snapshot(&[PairPool::Clmm { liquidity }, PairPool::Clmm { liquidity }])
            .expect("pools");
    let target = U256::from(3 * WAD / 2);
    for ceiling in [U256::from(8 * WAD / 5), U256::from(3 * WAD)] {
        let request = cover_request(
            block,
            assets,
            ceiling,
            target,
            U256::ZERO,
            RouteRequest::DEFAULT_MAX_SPLITS,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        assert!(
            routed(outcome)
                .is_some_and(|t| t.amount_in <= U256::from(8 * WAD / 5) && t.legs.len() == 2),
            "ceiling {ceiling}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_p1_3_capped_vault_wins_when_the_uncapped_pool_breaches_its_floor() {
    // GPT review P1-3: a 1:1 vault that takes at most 1,010 tokens, next to an uncapped pool
    // trading 3 % below the reference. Only the pool absorbs the 2,000-token ceiling, but 1,000
    // tokens cost about 1,031 there and break the scaled floor (2,000 at 50 bp, scaled to the
    // input spent); the vault covers with 1,000 and clears it.
    let (snap, block, assets) = pair_snapshot(&[
        PairPool::Cp(1_030_000 * WAD, 1_000_000 * WAD),
        vault(1_000_000 * WAD, 1_000_000 * WAD, 1_010 * WAD),
    ])
    .expect("pools");
    let ceiling = U256::from(2_000 * WAD);
    let reference_floor = ceiling * U256::from(9_950u64) / U256::from(10_000u64);
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            ceiling,
            U256::from(1_000 * WAD),
            reference_floor,
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        let trade = routed(outcome).expect("the vault routes");
        assert_eq!(trade.amount_in, U256::from(1_000 * WAD), "{trade:?}");
        assert!(
            trade.legs.iter().all(|leg| leg.pool_id == PoolId(1)),
            "through the vault: {trade:?}"
        );
    }
}

#[test]
fn exact_out_p2_1_split_replay_never_falls_and_the_trade_routes_its_best_path() {
    // GPT review P2-1: a deep pool (about 99.7 per unit) and two shallow ones (about 2 per unit)
    // in equal weights. Handing the remainder to one leg replayed 199 at 2 and 101 at 3.
    let (snap, block, assets) = pair_snapshot(&[
        PairPool::Cp(1_000_000, 100_000_000),
        PairPool::Cp(1_000_000, 2_000_000),
        PairPool::Cp(1_000_000, 2_000_000),
    ])
    .expect("pools");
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
        1,
        PathFamilies::Mixed,
        &mut scratch,
    )
    .expect("subgraph");
    assert_eq!(subgraph.paths.len(), 3, "three direct paths");
    let shape = SplitShape {
        paths: subgraph.paths.iter().cloned().collect(),
        weights: [1u128, 1, 1].into_iter().collect(),
    };
    let outputs: Vec<U256> = (1..=3u64)
        .map(|x| {
            shape
                .replay(&snap, Chain::Base, U256::from(x), 0)
                .map(|r| r.total_amount_out)
                .expect("replays")
        })
        .collect();
    assert!(
        outputs.windows(2).all(|w| w.first() <= w.get(1)),
        "the split replay never falls as its input grows: {outputs:?}"
    );

    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(3u64),
            U256::from(150u64),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("route");
        let outcome = single_outcome(&request, &result).expect("conserves");
        assert!(
            routed(outcome).is_some_and(|t| t.amount_in == U256::from(2u64)
                && t.legs.iter().all(|leg| leg.pool_id == PoolId(0))),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_skips_a_malformed_pool_and_routes_through_the_healthy_one() {
    // A vault with an invalid entry fee fails every replay with a request-level error. Like
    // Stage 3, the exact-output search drops it and routes through the capped healthy vault.
    let (snap, block, assets) = pair_snapshot(&[
        vault(1_000_000, 1_000_000, 500),
        PairPool::Vault {
            assets: 1_000_000,
            supply: 1_000_000,
            cap: u128::MAX,
            entry_fee_bps: 10_000,
        },
    ])
    .expect("vaults");
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(1_000u64),
            U256::from(300u64),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("a malformed pool does not fail the request");
        let outcome = single_outcome(&request, &result).expect("conserves");
        assert!(
            routed(outcome).is_some_and(|t| t.amount_in == U256::from(300u64)
                && t.legs.iter().all(|leg| leg.pool_id == PoolId(0))),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_route_v2_is_identical_under_a_throttled_clock() {
    let fixtures = [
        (
            vec![
                PairPool::Clmm {
                    liquidity: 200 * WAD,
                },
                PairPool::Clmm {
                    liquidity: 150 * WAD,
                },
            ],
            3 * WAD,
            3 * WAD / 2,
        ),
        (
            vec![
                PairPool::Cp(1_000_000_000, 10_000_000),
                PairPool::Cp(10, 150),
                PairPool::Cp(1_000, 1_000),
            ],
            1_000_000_000,
            100,
        ),
    ];
    for (pools, ceiling, target) in fixtures {
        let (snap, block, assets) = pair_snapshot(&pools).expect("pools");
        let request = cover_request(
            block,
            assets,
            U256::from(ceiling),
            U256::from(target),
            U256::ZERO,
            RouteRequest::DEFAULT_MAX_SPLITS,
        )
        .expect("request");
        let fast = ConvexRouter::new().route_v2(&snap, &request).expect("fast");
        let again = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("again");
        let slow = throttled_router(1_000_000)
            .route_v2(&snap, &request)
            .expect("1 s per clock read");
        assert_eq!(v2_fingerprint(&fast), v2_fingerprint(&again), "{pools:?}");
        assert_eq!(v2_fingerprint(&fast), v2_fingerprint(&slow), "{pools:?}");
    }
}

/// Unpriced token 1 between priced tokens 0 and 2.
fn unpriced_middle_snapshot() -> Option<(PoolSnapshot, BlockRef, [AssetId; 3])> {
    let pools = [
        cp_pool(PoolKindTag::UniV2, 0, 1, 1_000_000 * WAD, 1_000_000 * WAD),
        cp_pool(PoolKindTag::UniV2, 0, 2, 1_000_000 * WAD, 1_000_000 * WAD),
    ];
    let (mut snap, block, assets) = build_cp_snapshot([18; 3], &pools)?;
    snap.tokens.get_mut(1)?.base_price_hint_e18 = 0;
    Some((snap, block, assets))
}

#[test]
fn route_v2_p2_2_unpriced_base_equal_to_the_output_token_fails_the_request() {
    // GPT review P2-2: the sole trade's output is also the unpriced base currency. The base is a
    // property of the request, so the request fails, not the trade.
    let (snap, block, [a, unpriced, _]) = unpriced_middle_snapshot().expect("snapshot");
    let demands = [
        TokenDemand::simple(a, unpriced, U256::from(10 * WAD), U256::ZERO),
        TokenDemand::cover_deficit(
            a,
            unpriced,
            U256::from(10 * WAD),
            U256::from(WAD),
            U256::ZERO,
        ),
    ];
    for demand in demands {
        let request = v2_request(block, unpriced, &[demand]).expect("request");
        let err = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect_err("unpriced base currency");
        assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
        assert!(!err.is_trade_local(), "{err}");
    }
}

#[test]
fn route_v2_p2_2_unpriced_base_fails_even_when_every_demand_is_absent() {
    // The base currency is checked once per request, whether or not a trade remains to route.
    let (snap, block, [_, unpriced, c]) = unpriced_middle_snapshot().expect("snapshot");
    let absent = AssetId::erc20(Chain::Base, synth_addr(0xEE));
    let demands = [TokenDemand::simple(absent, c, U256::from(WAD), U256::ZERO)];
    let request = v2_request(block, unpriced, &demands).expect("request");
    let err = ConvexRouter::new()
        .route_v2(&snap, &request)
        .expect_err("unpriced base currency");
    assert!(matches!(err, RoutingError::InvalidRequest(_)), "{err}");
}

#[test]
fn route_v2_unpriced_output_token_carries_over_its_cover_deficit() {
    // The exact-output twin of the carry-over test: gas cannot be valued in token 1, so its
    // deficit comes back `GasUnpriced` (not `Infeasible`) while the priced deficit routes.
    let (snap, block, [a, unpriced, c]) = unpriced_middle_snapshot().expect("snapshot");
    let deficit = |token_out| {
        TokenDemand::cover_deficit(
            a,
            token_out,
            U256::from(10 * WAD),
            U256::from(WAD),
            U256::ZERO,
        )
    };
    let demands = [deficit(c), deficit(unpriced)];
    for max_splits in SPLIT_LIMITS {
        let mut request = v2_request(block, a, &demands).expect("request");
        request.max_splits = max_splits;
        let result = ConvexRouter::new()
            .route_v2(&snap, &request)
            .expect("one unpriced deficit does not fail the request");
        assert_eq!(v2_conservation_breach(&demands, &result), None);
        let reasons: Vec<Option<&RoutingError>> = result
            .trades
            .iter()
            .map(|o| unroutable(o).map(|(_, reason)| reason))
            .collect();
        assert!(
            matches!(
                reasons.as_slice(),
                [
                    Some(RoutingError::GasUnpriced {
                        token_id: TokenId(1)
                    }),
                    None
                ] | [
                    None,
                    Some(RoutingError::GasUnpriced {
                        token_id: TokenId(1)
                    })
                ]
            ),
            "max_splits {max_splits}: {reasons:?}"
        );
    }
}

// === Second review round: the differential campaign (A, B, D) and the Rust review ===

/// A fee-free vault issuing one share per asset (`10⁹` tokens on each side), taking at most `cap`.
const fn par_vault(cap: u128) -> PairPool {
    vault(1_000_000_000 * WAD, 1_000_000_000 * WAD, cap)
}

/// Routes `request` on `snap` with a fresh router and returns its single outcome, after every
/// conservation check.
fn route_one(snap: &PoolSnapshot, request: &RouteRequest) -> Result<TradeOutcome, String> {
    let mut result = ConvexRouter::new()
        .route_v2(snap, request)
        .map_err(|err| format!("request failed: {err}"))?;
    single_outcome(request, &result)?;
    result.trades.pop().ok_or_else(|| "no outcome".to_owned())
}

/// Least input in `1..=hi` that buys `target` through pool `pool` alone, by bisection over
/// read-only quotes (an oracle independent of the router's search; the pool is monotone).
fn least_pool_input(snap: &PoolSnapshot, pool: u32, target: U256, hi: U256) -> Option<U256> {
    let hop = PathHop {
        pool_id: PoolId(pool),
        token_in: TokenId(0),
        token_out: TokenId(1),
    };
    let covers = |x: U256| {
        quote_single_hop_readonly(snap, hop, x).is_ok_and(|quote| quote.amount_out >= target)
    };
    if !covers(hi) {
        return None;
    }
    let (mut short, mut cover) = (U256::ZERO, hi);
    while cover - short > U256::from(1u64) {
        let mid = short + (cover - short) / U256::from(2u64);
        if covers(mid) {
            cover = mid;
        } else {
            short = mid;
        }
    }
    Some(cover)
}

#[test]
fn exact_out_a2_a_dust_capped_vault_completes_a_cover_above_two_to_the_64() {
    // Differential review A2: 1:1 vaults capped at 10⁶ tokens and at 40,000 wei. The target
    // needs both: 10⁶ tokens from the first and 30,000 wei from the second. Capacity weights cut
    // to 64 bits lifted the dust leg to weight 1, which over-allocated it at every large probe.
    let (snap, block, assets) =
        pair_snapshot(&[par_vault(1_000_000 * WAD), par_vault(40_000)]).expect("vaults");
    let target = U256::from(1_000_000 * WAD + 30_000);
    for max_splits in [2, 4, 6] {
        let request = cover_request(
            block,
            assets,
            U256::from(2_000_000 * WAD),
            target,
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let outcome = route_one(&snap, &request).expect("conserves");
        let trade = routed(&outcome);
        assert!(
            trade.is_some_and(|t| t.amount_in == target && t.legs.len() == 2),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_a3_more_legs_never_lose_a_capped_cover() {
    // Differential review A3: caps 10⁶ tokens, 500 tokens and 40,000 wei. Two legs cover, so
    // three or four may not lose the cover to the dust leg's lifted weight.
    let (snap, block, assets) = pair_snapshot(&[
        par_vault(1_000_000 * WAD),
        par_vault(500 * WAD),
        par_vault(40_000),
    ])
    .expect("vaults");
    let target = U256::from(1_000_100 * WAD);
    for max_splits in [2, 3, 4] {
        let request = cover_request(
            block,
            assets,
            U256::from(2_000_000 * WAD),
            target,
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let outcome = route_one(&snap, &request).expect("conserves");
        assert!(
            routed(&outcome).is_some_and(|t| t.amount_in == target),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

#[test]
fn prop_exact_out_capped_vaults_always_cover_what_their_caps_buy_at_wei_scale() {
    let strategy = (
        prop_vec(
            (
                prop_oneof![
                    1u128..=1_000_000,
                    1_000_000u128..=WAD,
                    WAD..=1_000_000_000_000 * WAD
                ],
                1u128..=3,
                1u128..=3,
            ),
            2..=4,
        ),
        0u128..=1_000,
        prop_oneof![Just(0u128), 1u128..=WAD, Just(u128::MAX)],
        0u8..=2,
    );
    let outcome = run_proptest_cases_parallel(
        96,
        strategy,
        ConvexRouter::new,
        |&(ref legs, _, _, extra_splits)| legs.len().saturating_add(usize::from(extra_splits)),
        |router, &(ref legs, slack, headroom, extra_splits)| {
            // Wei-scale capped tier with dust legs: every vault is capped below the ceiling and
            // there are no more vaults than legs, so a target up to what the caps buy together
            // always routes, and never spends more than the caps.
            let pools: Vec<PairPool> = legs
                .iter()
                .map(|&(cap, num, den)| vault(1_000_000 * WAD * num, 1_000_000 * WAD * den, cap))
                .collect();
            let (snap, block, assets) = pair_snapshot(&pools).expect("vaults");
            let caps: U256 = legs.iter().map(|&(cap, ..)| U256::from(cap)).sum();
            let bought: U256 = (0u32..)
                .zip(legs)
                .map(|(pool, &(cap, ..))| {
                    let hop = PathHop {
                        pool_id: PoolId(pool),
                        token_in: TokenId(0),
                        token_out: TokenId(1),
                    };
                    quote_single_hop_readonly(&snap, hop, U256::from(cap))
                        .map_or(U256::ZERO, |q| q.amount_out)
                })
                .sum();
            if bought <= U256::from(slack) {
                return Ok(());
            }
            let target = bought - U256::from(slack);
            let ceiling = caps
                .saturating_add(U256::from(headroom))
                .min(U256::from(u128::MAX));
            if caps > ceiling {
                return Ok(());
            }
            let max_splits = u8::try_from(legs.len()).expect("small") + extra_splits;
            let request = cover_request(
                block,
                assets,
                ceiling,
                target,
                U256::ZERO,
                max_splits.min(6),
            )
            .expect("request");
            let result = router.route_v2(&snap, &request).expect("route");
            let outcome = single_outcome(&request, &result).expect("conserves");
            let trade = routed(outcome);
            if trade.is_none_or(|t| t.amount_in > caps) {
                return Err(format!(
                    "caps {caps} buy {bought}, target {target}, ceiling {ceiling}: {outcome:?}"
                ));
            }
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(()));
}

/// A 30 bp constant-product pool selling token 1 at about two token 0 each (10⁶ token 1 deep),
/// next to the `caps` of 1:1 vaults: the differential review's B and D fixtures.
fn amm_and_vaults(premium_pct: u128, caps: &[u128]) -> Vec<PairPool> {
    core::iter::once(PairPool::Cp(10_000 * WAD * premium_pct, 1_000_000 * WAD))
        .chain(caps.iter().map(|&cap| par_vault(cap)))
        .collect()
}

#[test]
fn exact_out_b_capped_vaults_route_behind_a_covering_pool_that_breaches_its_floor() {
    // Differential review B: the pool covers 100 tokens alone (for about 200.6) but misses the
    // reference floor; the two vaults capped at 60 cover with 100 and clear it. Splits must be
    // searched even though a single path covers.
    let (snap, block, assets) =
        pair_snapshot(&amm_and_vaults(200, &[60 * WAD, 60 * WAD])).expect("pools");
    let target = U256::from(100 * WAD);
    for (reference_floor, label) in [(270 * WAD, "floor"), (0, "no floor")] {
        for max_splits in [2, 3, 4] {
            let request = cover_request(
                block,
                assets,
                U256::from(300 * WAD),
                target,
                U256::from(reference_floor),
                max_splits,
            )
            .expect("request");
            let outcome = route_one(&snap, &request).expect("conserves");
            let trade = routed(&outcome);
            assert!(
                trade
                    .is_some_and(|t| t.amount_in == target
                        && t.legs.iter().all(|leg| leg.pool_id != PoolId(0))),
                "{label}, max_splits {max_splits}: {outcome:?}"
            );
        }
    }
    // Control: with single paths only, the pool alone breaches the floor.
    let request = cover_request(
        block,
        assets,
        U256::from(300 * WAD),
        target,
        U256::from(270 * WAD),
        1,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        matches!(
            unroutable(&outcome),
            Some((_, RoutingError::PriceDeviation { .. }))
        ),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_b_capped_vaults_clear_a_three_percent_mandate_the_pool_misses() {
    // Differential review B, realistic: the pool trades 30 % above the reference, vaults capped
    // at 30, 30 and 45 tokens cover 100 at the reference, and the mandate allows 3 %.
    let (snap, block, assets) =
        pair_snapshot(&amm_and_vaults(130, &[30 * WAD, 30 * WAD, 45 * WAD])).expect("pools");
    let ceiling = 1_000 * WAD;
    let request = cover_request(
        block,
        assets,
        U256::from(ceiling),
        U256::from(100 * WAD),
        U256::from(ceiling / 10_000 * 9_700),
        RouteRequest::DEFAULT_MAX_SPLITS,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome).is_some_and(|t| t.amount_in == U256::from(100 * WAD)),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_d_fills_the_capped_vault_before_topping_up_from_the_pool() {
    // Differential review D: a vault capped at 60 tokens and the pool, which covers 100 alone
    // for about 200.6. The cheapest cover fills the vault and buys the remaining 40 from the
    // pool (about 140.24 in all). Weighting the pool by the whole ceiling starved the vault
    // (about 154.21).
    let (snap, block, assets) = pair_snapshot(&amm_and_vaults(200, &[60 * WAD])).expect("pools");
    let remainder =
        least_pool_input(&snap, 0, U256::from(40 * WAD), U256::from(1_000 * WAD)).expect("pool");
    let fill = remainder + U256::from(60 * WAD);
    for max_splits in [2, 4] {
        let request = cover_request(
            block,
            assets,
            U256::from(1_000 * WAD),
            U256::from(100 * WAD),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let outcome = route_one(&snap, &request).expect("conserves");
        assert!(
            routed(&outcome).is_some_and(|t| t.amount_in <= fill),
            "max_splits {max_splits}, fill point {fill}: {outcome:?}"
        );
    }
}

#[test]
fn exact_out_d_capped_legs_are_not_starved_by_an_uncapped_one() {
    // Differential review D, shrunk from the campaign (raw units): two capped vaults and a tick
    // window cover 94 only together (brute force: 182); the uncapped volatile pool buys only
    // about 13 at the 300 ceiling. Weighting it by the ceiling starved the capped legs, and the
    // trade was `CoverUnreachable`. Filled to their capacities, the capped legs cover.
    let (snap, block, assets) = pair_snapshot(&[
        vault(395, 57, 78),
        PairPool::AeroVolatile {
            reserve0: 2_930,
            reserve1: 141,
            fee_ppm: 0,
        },
        PairPool::ClmmRange {
            liquidity: 12_796,
            fee_ppm: 3_000,
            lower: -50,
            upper: 200,
        },
        vault(40, 29, 72),
    ])
    .expect("pools");
    let request = cover_request(
        block,
        assets,
        U256::from(300u64),
        U256::from(94u64),
        U256::ZERO,
        3,
    )
    .expect("request");
    let capacity = |pool: u32| {
        let hop = PathHop {
            pool_id: PoolId(pool),
            token_in: TokenId(0),
            token_out: TokenId(1),
        };
        (1..=300u64)
            .rev()
            .find(|&x| quote_single_hop_readonly(&snap, hop, U256::from(x)).is_ok())
            .unwrap_or(0)
    };
    let full: u64 = [0, 2, 3].into_iter().map(capacity).sum();
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome).is_some_and(|t| t.amount_in <= U256::from(full)),
        "the capped legs are full at {full}: {outcome:?}"
    );
}

#[test]
fn exact_out_largest_capped_legs_cover_when_the_cheapest_run_out_of_legs() {
    // Two 1:1 vaults capped at 10 are the cheapest legs, but with two legs they buy only 20 of
    // the 150 target; the two vaults issuing 9 shares per 10 assets, capped at 100, buy 180
    // together. No path buys the 140 left after one cheap vault, and no vault covers alone.
    let (snap, block, assets) = pair_snapshot(&[
        vault(1_000_000, 1_000_000, 10),
        vault(1_000_000, 1_000_000, 10),
        vault(10_000_000, 9_000_000, 100),
        vault(10_000_000, 9_000_000, 100),
    ])
    .expect("vaults");
    let request = cover_request(
        block,
        assets,
        U256::from(300u64),
        U256::from(150u64),
        U256::ZERO,
        2,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome)
            .is_some_and(|t| t.amount_in <= U256::from(200u64)
                && t.legs.iter().all(|leg| leg.pool_id.0 >= 2)),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_fills_the_cheapest_capped_legs_first() {
    // Two 1:1 vaults capped at 60 and 50 cover 105 for 105. The vault issuing one share per two
    // assets, capped at 200, buys the most (100 shares) but at half the rate; filling it first
    // would cost about 171.
    let (snap, block, assets) = pair_snapshot(&[
        vault(1_000_000, 1_000_000, 60),
        vault(1_000_000, 1_000_000, 50),
        vault(2_000_000, 1_000_000, 200),
    ])
    .expect("vaults");
    let request = cover_request(
        block,
        assets,
        U256::from(400u64),
        U256::from(105u64),
        U256::ZERO,
        2,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome).is_some_and(|t| t.amount_in == U256::from(105u64)),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_leaves_capped_legs_dearer_than_the_remainder_to_it() {
    // A 1:1 vault capped at 60, a vault issuing one share per 10 assets capped at 100, and an
    // uncapped vault issuing one share per 2 assets. Filling both capped vaults leaves 30 shares
    // for 60 (220 in all); the dear capped vault buys less per unit than that remainder, so
    // without it the cheap vault and 40 shares from the uncapped one cost 140.
    let (snap, block, assets) = pair_snapshot(&[
        vault(1_000_000, 1_000_000, 60),
        vault(10_000_000, 1_000_000, 100),
        vault(2_000_000, 1_000_000, u128::MAX >> 1),
    ])
    .expect("vaults");
    let request = cover_request(
        block,
        assets,
        U256::from(1_000u64),
        U256::from(100u64),
        U256::ZERO,
        3,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome).is_some_and(|t| t.amount_in == U256::from(140u64)),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_stage3_at_the_ceiling_finds_the_split_two_uncapped_pools_need() {
    // Rust review 1: neither pool covers 600 alone below the 1,000 ceiling (each buys at most
    // about 499) and neither is capped, so no capacity split exists; only the Stage-3 search at
    // the ceiling proposes the split that covers (about 332 from each at 1,000).
    let (snap, block, assets) =
        pair_snapshot(&[PairPool::Cp(1_000, 1_000), PairPool::Cp(1_000, 1_000)]).expect("pools");
    let request = cover_request(
        block,
        assets,
        U256::from(1_000u64),
        U256::from(600u64),
        U256::ZERO,
        RouteRequest::DEFAULT_MAX_SPLITS,
    )
    .expect("request");
    let outcome = route_one(&snap, &request).expect("conserves");
    assert!(
        routed(&outcome).is_some_and(|t| t.amount_in <= U256::from(1_000u64) && t.legs.len() == 2),
        "{outcome:?}"
    );
}

#[test]
fn exact_out_ranking_pays_for_the_gas_of_an_extra_leg() {
    // Rust review 2: two equal deep pools. Splitting 500 tokens of output saves about 0.13
    // tokens of input, but the second leg's 95,000 gas at 1 gwei is worth about 0.29 tokens
    // (ETH at 3,000), so with gas priced the single path ranks first.
    let (snap, block, assets) = pair_snapshot(&[
        PairPool::Cp(1_000_000 * WAD, 1_000_000 * WAD),
        PairPool::Cp(1_000_000 * WAD, 1_000_000 * WAD),
    ])
    .expect("pools");
    let legs_at = |gas_price_wei: u128| {
        let mut request = cover_request(
            block,
            assets,
            U256::from(1_000 * WAD),
            U256::from(500 * WAD),
            U256::ZERO,
            2,
        )
        .expect("request");
        request.gas_price_wei = gas_price_wei;
        let outcome = route_one(&snap, &request).expect("conserves");
        routed(&outcome).map(|t| (t.legs.len(), t.amount_in))
    };
    let (free_legs, free_in) = legs_at(0).expect("routes without gas");
    let (paid_legs, paid_in) = legs_at(1_000_000_000).expect("routes with gas");
    assert_eq!(
        (free_legs, paid_legs),
        (2, 1),
        "without gas the split, with gas one leg"
    );
    assert!(
        free_in < paid_in,
        "the split spends less input: {free_in} < {paid_in}"
    );
}

#[test]
fn exact_out_drops_a_covering_shape_whose_evaluation_fails() {
    // Rust review 6: the cheaper pool has no address, so its probes replay but its evaluation
    // fails. Like Stage 3, the search drops that candidate and routes through the other pool.
    let (mut snap, block, assets) = pair_snapshot(&[
        PairPool::Cp(1_000 * WAD, 1_000 * WAD),
        PairPool::Cp(1_000 * WAD, 2_000 * WAD),
    ])
    .expect("pools");
    snap.uni_v2.addresses.pop();
    let least =
        least_pool_input(&snap, 0, U256::from(100 * WAD), U256::from(1_000 * WAD)).expect("pool 0");
    for max_splits in SPLIT_LIMITS {
        let request = cover_request(
            block,
            assets,
            U256::from(1_000 * WAD),
            U256::from(100 * WAD),
            U256::ZERO,
            max_splits,
        )
        .expect("request");
        let outcome = route_one(&snap, &request).expect("an unpriceable candidate is dropped");
        assert!(
            routed(&outcome).is_some_and(
                |t| t.amount_in == least && t.legs.iter().all(|leg| leg.pool_id == PoolId(0))
            ),
            "max_splits {max_splits}: {outcome:?}"
        );
    }
}

/// Brute-force domain of the router differentials.
const MAX_CEILING: u64 = 300;

/// Replayed output of every input `0..=ceiling` through each pool alone, from token 0 to
/// token 1 (`None` where the pool rejects the input; input 0 buys 0). An independent oracle:
/// one read-only quote per input, no search and no split allocation.
fn pool_tables_up_to(
    snap: &PoolSnapshot,
    pools: usize,
    ceiling: u64,
) -> Option<Vec<Vec<Option<u64>>>> {
    (0..u32::try_from(pools).ok()?)
        .map(|pool| {
            let hop = PathHop {
                pool_id: PoolId(pool),
                token_in: TokenId(0),
                token_out: TokenId(1),
            };
            let table = (0..=ceiling)
                .map(|x| {
                    if x == 0 {
                        return Some(0);
                    }
                    quote_single_hop_readonly(snap, hop, U256::from(x))
                        .ok()
                        .and_then(|h| u64::try_from(h.amount_out).ok())
                })
                .collect();
            Some(table)
        })
        .collect()
}

fn pool_tables(snap: &PoolSnapshot, pools: usize) -> Option<Vec<Vec<Option<u64>>>> {
    pool_tables_up_to(snap, pools, MAX_CEILING)
}

/// Precomputed prefix-maximum index over a pool's brute-force replay table `0..=N`, answering
/// exact [`table_cover`] queries in O(log c) via binary search (exact even with `None` gaps and
/// non-monotone regions).
struct PoolTableOracle {
    prefix_max: Vec<u64>,
    first_feasible_pos: Option<u64>,
}

impl PoolTableOracle {
    fn from_table(table: &[Option<u64>]) -> Self {
        let mut prefix_max = Vec::with_capacity(table.len());
        let mut running = 0u64;
        let mut first_feasible_pos = None;
        for (idx, &entry) in table.iter().enumerate() {
            if idx == 0 {
                prefix_max.push(0);
                continue;
            }
            if let Some(out) = entry {
                if first_feasible_pos.is_none() {
                    first_feasible_pos = u64::try_from(idx).ok();
                }
                running = running.max(out);
            }
            prefix_max.push(running);
        }
        Self {
            prefix_max,
            first_feasible_pos,
        }
    }

    /// Exact equivalent of `table_cover(table, t, c)` in O(log c).
    fn cover(&self, t: u64, c: u64) -> (Option<u64>, u64) {
        let c_idx = usize::try_from(c).unwrap_or(0);
        let Some(&most) = self.prefix_max.get(c_idx) else {
            return (None, 0);
        };
        if t == 0 {
            let least = self.first_feasible_pos.filter(|&x| x <= c);
            return (least, most);
        }
        if most < t {
            return (None, most);
        }
        let slice = self.prefix_max.get(1..=c_idx).unwrap_or_default();
        let offset = slice.partition_point(|&m| m < t);
        let least = u64::try_from(offset.saturating_add(1)).ok();
        (least, most)
    }
}

/// Least input in `1..=c` covering `t` through `table`, and the largest output of an input in
/// `1..=c`.
fn table_cover(table: &[Option<u64>], t: u64, c: u64) -> (Option<u64>, u64) {
    let feasible = (1..=c).filter_map(|x| Some((x, (*table.get(usize::try_from(x).ok()?)?)?)));
    let mut least = None;
    let mut most = 0;
    for (x, out) in feasible {
        if out >= t && least.is_none() {
            least = Some(x);
        }
        most = most.max(out);
    }
    (least, most)
}

/// Single-pool fixtures of the `max_splits = 1` differential: zero regions, plateaus, caps and a
/// tick window.
fn single_path_fixtures() -> Vec<Vec<PairPool>> {
    vec![
        vec![
            PairPool::Cp(1_000, 1_000),
            PairPool::Cp(500, 2_000),
            vault(600, 3, 450),
        ],
        vec![
            vault(200, 1, 250),
            vault(50, 1, 120),
            PairPool::Cp(10, 150),
            PairPool::Cp(3_000, 100),
        ],
        vec![PairPool::Clmm { liquidity: 10_000 }, PairPool::Cp(400, 400)],
    ]
}

const MAX_ROUTING_WORKERS: usize = 12;

#[derive(Clone, Copy, Default)]
struct TwoSplitStats {
    cases: u32,
    gap_cases: u32,
    worst_gap: u64,
    uncovered: u32,
}

#[test]
fn exact_out_single_paths_match_brute_force_exactly() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::num::NonZeroUsize;
    use std::thread;

    // With `max_splits = 1` the router's answer is exact: the least covering input over all
    // paths, or `CoverUnreachable` with the largest feasible output exactly when none covers.
    let prepared: Vec<_> = single_path_fixtures()
        .into_iter()
        .map(|pools| {
            let (snap, block, assets) = pair_snapshot(&pools).expect("pools");
            let tables = pool_tables(&snap, pools.len()).expect("tables");
            let oracles: Vec<PoolTableOracle> = tables
                .iter()
                .map(|t| PoolTableOracle::from_table(t))
                .collect();
            (pools, snap, block, assets, oracles)
        })
        .collect();
    let mut work_items: Vec<(usize, u64)> = Vec::new();
    for fixture_idx in 0..prepared.len() {
        for c in 1..=MAX_CEILING {
            work_items.push((fixture_idx, c));
        }
    }

    let worker_count = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_ROUTING_WORKERS)
        .min(work_items.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let prepared_ref = &prepared;
    let items_ref = &work_items;

    let worker_results: Vec<(u32, Vec<String>)> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next = &next_idx;
            handles.push(scope.spawn(move || {
                let mut router = ConvexRouter::new();
                let mut local_checked = 0u32;
                let mut local_failures: Vec<String> = Vec::new();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(fixture_idx, c)) = items_ref.get(idx) else {
                        break;
                    };
                    let Some((pools, snap, block, assets, oracles)) = prepared_ref.get(fixture_idx)
                    else {
                        continue;
                    };
                    for t in (1..=6u64).chain([10, 25, 49, 50, 99, 150, 200, 299]) {
                        let mut least: Option<u64> = None;
                        let mut most = 0u64;
                        for oracle in oracles {
                            let (l, m) = oracle.cover(t, c);
                            if let Some(lv) = l {
                                least = Some(least.map_or(lv, |cur| cur.min(lv)));
                            }
                            most = most.max(m);
                        }
                        let request = cover_request(
                            *block,
                            *assets,
                            U256::from(c),
                            U256::from(t),
                            U256::ZERO,
                            1,
                        )
                        .expect("request");
                        let result = router.route_v2(snap, &request).expect("route");
                        let outcome = single_outcome(&request, &result);
                        let ok = match (least, outcome) {
                            (Some(least), Ok(TradeOutcome::Routed(trade))) => {
                                trade.amount_in == U256::from(least)
                            }
                            (
                                None,
                                Ok(TradeOutcome::Unroutable {
                                    reason:
                                        RoutingError::CoverUnreachable {
                                            amount_out,
                                            max_out,
                                        },
                                    ..
                                }),
                            ) => *amount_out == U256::from(t) && *max_out == U256::from(most),
                            _ => false,
                        };
                        local_checked += 1;
                        if !ok {
                            local_failures.push(format!(
                                "{pools:?} c={c} t={t}: want {least:?} (max {most}), got {result:?}"
                            ));
                        }
                    }
                }
                (local_checked, local_failures)
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("single-path routing worker panicked"))
            .collect()
    });

    let mut checked = 0u32;
    let mut failures: Vec<String> = Vec::new();
    for (local_checked, local_failures) in worker_results {
        checked += local_checked;
        failures.extend(local_failures);
    }
    assert!(
        failures.is_empty(),
        "{} of {checked} disagree with brute force; first: {:?}",
        failures.len(),
        failures.first()
    );
}

/// Exact maximum combined output achievable across `left` and `right` for every total input
/// `0..=MAX_CEILING` (`None` when no valid split replays at that total input).
fn precompute_two_split_max_out(left: &[Option<u64>], right: &[Option<u64>]) -> Vec<Option<u64>> {
    let max_total = usize::try_from(MAX_CEILING).unwrap_or(0);
    (0..=max_total)
        .map(|total| {
            (0..=total)
                .filter_map(|into_left| {
                    let out_left = (*left.get(into_left)?)?;
                    let out_right = (*right.get(total.checked_sub(into_left)?)?)?;
                    Some(out_left.saturating_add(out_right))
                })
                .max()
        })
        .collect()
}

/// Least input in `1..=ceiling` covering `target` using the exact precomputed `max_out` table.
fn two_split_cover_from_max(max_out: &[Option<u64>], target: u64, ceiling: u64) -> Option<u64> {
    (1..=ceiling).find(|&total| {
        usize::try_from(total)
            .ok()
            .and_then(|idx| max_out.get(idx).copied().flatten())
            .is_some_and(|best_out| best_out >= target)
    })
}

/// Exact O(c log c) equivalent of [`two_split_cover`] using a prefix-maximum index over `right`.
fn two_split_cover_fast(
    left: &[Option<u64>],
    right: &[Option<u64>],
    target: u64,
    ceiling: u64,
) -> Option<u64> {
    let c = usize::try_from(ceiling).ok()?;
    let right_limit = c.min(right.len().saturating_sub(1));
    let mut right_pmax = Vec::with_capacity(right_limit.saturating_add(1));
    let mut running = 0u64;
    let mut first_right_feasible: Option<usize> = None;
    for (b, &entry) in right.iter().take(right_limit.saturating_add(1)).enumerate() {
        if let Some(out) = entry {
            if first_right_feasible.is_none() {
                first_right_feasible = Some(b);
            }
            running = running.max(out);
        }
        right_pmax.push(running);
    }
    let first_r = first_right_feasible?;
    let mut best: Option<usize> = None;
    let left_limit = c.min(left.len().saturating_sub(1));
    for (a, &entry) in left.iter().take(left_limit.saturating_add(1)).enumerate() {
        let Some(out_left) = entry else {
            continue;
        };
        if best.is_some_and(|b_best| a >= b_best) {
            break;
        }
        let max_b = c.saturating_sub(a).min(right_limit);
        let b_cand = if out_left >= target {
            if a == 0 && first_r == 0 {
                // `total` must be in `1..=ceiling`; pick the first feasible positive `b`.
                right
                    .iter()
                    .enumerate()
                    .skip(1)
                    .take(max_b)
                    .find_map(|(idx, val)| val.map(|_| idx))
            } else if first_r <= max_b {
                Some(first_r)
            } else {
                None
            }
        } else {
            let need = target.saturating_sub(out_left);
            let slice = right_pmax.get(..=max_b).unwrap_or_default();
            let pos = slice.partition_point(|&m| m < need);
            if pos <= max_b && (a > 0 || pos > 0) {
                Some(pos)
            } else if pos == 0 && a == 0 {
                // `right[0] >= need` with `a == 0`; `total` must be `>= 1`.
                let slice_pos = right_pmax.get(1..=max_b).unwrap_or_default();
                let p1 = slice_pos.partition_point(|&m| m < need);
                (p1 < slice_pos.len()).then_some(p1.saturating_add(1))
            } else {
                None
            }
        };
        if let Some(b) = b_cand {
            let total = a.saturating_add(b);
            if total >= 1 && total <= c {
                best = Some(best.map_or(total, |cur| cur.min(total)));
            }
        }
    }
    best.and_then(|v| u64::try_from(v).ok())
}

/// Least input in `1..=ceiling` covering `target` by any split of it over two pool-disjoint
/// pools (naive O(c²) brute-force oracle retained for differential verification).
fn two_split_cover(
    left: &[Option<u64>],
    right: &[Option<u64>],
    target: u64,
    ceiling: u64,
) -> Option<u64> {
    let get = |table: &[Option<u64>], amount: u64| {
        usize::try_from(amount)
            .ok()
            .and_then(|i| table.get(i).copied().flatten())
    };
    (1..=ceiling).find(|&total| {
        (0..=total).any(|into_left| {
            matches!(
                (get(left, into_left), get(right, total - into_left)),
                (Some(out_left), Some(out_right)) if out_left + out_right >= target
            )
        })
    })
}

/// Largest input the pool replays in `1..=c` (0 when none) and its output.
fn table_capacity(table: &[Option<u64>], c: u64) -> (u64, u64) {
    (1..=c)
        .rev()
        .find_map(|x| Some((x, (*table.get(usize::try_from(x).ok()?)?)?)))
        .unwrap_or((0, 0))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive two-pool split differential across 4 fixtures with parallel worker aggregation"
)]
fn exact_out_two_pool_splits_are_safe_and_match_brute_force_on_the_fixtures() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::num::NonZeroUsize;
    use std::thread;

    // `max_splits = 2` over two pool-disjoint pools. Guarantees: conservation; never more than
    // the best single path's least input; never less than the exhaustive optimum; and, when
    // both pools are capped below the ceiling (capacities b₁ + b₂ ≤ c), a route whenever any
    // split covers. On these four fixtures (smooth curves, a capped vault beside a pool, two
    // tick windows, and two vaults whose share plateaus meet) the router also matches the
    // exhaustive optimum exactly and misses no cover: the fill split with a remainder leg fills
    // the cheaper leg and buys the rest at the start of the other's plateau. (Before the second
    // review round the plateau fixture missed the optimum in 23 of 216 cases, by up to 5.)
    let fixtures = [
        vec![PairPool::Cp(1_000, 1_000), PairPool::Cp(2_000, 1_000)],
        vec![vault(20_000, 1_000, 100), PairPool::Cp(500, 500)],
        vec![
            PairPool::Clmm { liquidity: 10_000 },
            PairPool::Clmm { liquidity: 20_000 },
        ],
        vec![vault(2_000, 1_000, 120), vault(4_000, 3_000, 90)],
    ];
    let prepared: Vec<_> = fixtures
        .into_iter()
        .filter_map(|pools| {
            let (snap, block, assets) = pair_snapshot(&pools).expect("pools");
            let tables = pool_tables(&snap, pools.len()).expect("tables");
            let max_out = match (tables.first(), tables.get(1)) {
                (Some(left), Some(right)) => precompute_two_split_max_out(left, right),
                _ => return None,
            };
            let oracles: Vec<PoolTableOracle> = tables
                .iter()
                .map(|t| PoolTableOracle::from_table(t))
                .collect();
            let max_out_oracle = PoolTableOracle::from_table(&max_out);
            Some((pools, snap, block, assets, tables, oracles, max_out_oracle))
        })
        .collect();

    let mut work_items: Vec<(usize, u64)> = Vec::new();
    for fixture_idx in 0..prepared.len() {
        for c in (1..=MAX_CEILING).step_by(13) {
            work_items.push((fixture_idx, c));
        }
    }

    let worker_count = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_ROUTING_WORKERS)
        .min(work_items.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let prepared_ref = &prepared;
    let items_ref = &work_items;
    let fixture_count = prepared.len();

    let worker_results: Vec<(Vec<TwoSplitStats>, Vec<String>)> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let next = &next_idx;
            handles.push(scope.spawn(move || {
                let mut router = ConvexRouter::new();
                let mut stats = vec![TwoSplitStats::default(); fixture_count];
                let mut local_failures: Vec<String> = Vec::new();
                loop {
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(fixture_idx, c)) = items_ref.get(idx) else {
                        break;
                    };
                    let Some((pools, snap, block, assets, tables, oracles, max_out_oracle)) =
                        prepared_ref.get(fixture_idx)
                    else {
                        continue;
                    };
                    let (Some(left), Some(right)) = (tables.first(), tables.get(1)) else {
                        continue;
                    };
                    let (Some(left_oracle), Some(right_oracle)) = (oracles.first(), oracles.get(1))
                    else {
                        continue;
                    };
                    let Some(stat) = stats.get_mut(fixture_idx) else {
                        continue;
                    };
                    let ((b1, m1), (b2, m2)) = (table_capacity(left, c), table_capacity(right, c));
                    for t in [1u64, 2, 5, 17, 40, 77, 120, 160, 230] {
                        let single = match (left_oracle.cover(t, c).0, right_oracle.cover(t, c).0) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                        let optimum = max_out_oracle.cover(t, c).0;
                        let request = cover_request(
                            *block,
                            *assets,
                            U256::from(c),
                            U256::from(t),
                            U256::ZERO,
                            2,
                        )
                        .expect("request");
                        let result = router.route_v2(snap, &request).expect("route");
                        let format_context = || format!("{pools:?} c={c} t={t}: {result:?}");
                        let outcome = match single_outcome(&request, &result) {
                            Ok(outcome) => outcome,
                            Err(breach) => {
                                local_failures.push(format!("{breach}: {}", format_context()));
                                continue;
                            }
                        };
                        stat.cases += 1;
                        match (outcome, optimum) {
                            (TradeOutcome::Routed(trade), Some(best)) => {
                                let spent = u64::try_from(trade.amount_in).unwrap_or(u64::MAX);
                                if spent < best || single.is_some_and(|s| spent > s) {
                                    local_failures.push(format!(
                                        "spent {spent} outside [{best}, {single:?}]: {}",
                                        format_context()
                                    ));
                                }
                                if spent > best {
                                    stat.gap_cases += 1;
                                    stat.worst_gap = stat.worst_gap.max(spent - best);
                                }
                            }
                            (TradeOutcome::Routed(_), None) => {
                                local_failures.push(format!(
                                    "routes what brute force cannot cover: {}",
                                    format_context()
                                ));
                            }
                            (TradeOutcome::Unroutable { reason, .. }, Some(best)) => {
                                let capped = b1 < c && b2 < c && b1 + b2 <= c && m1 > 0 && m2 > 0;
                                if single.is_some() || capped {
                                    local_failures.push(format!(
                                        "{reason} although {best} covers: {}",
                                        format_context()
                                    ));
                                } else {
                                    stat.uncovered += 1;
                                }
                            }
                            (TradeOutcome::Unroutable { reason, .. }, None) => {
                                if !matches!(reason, RoutingError::CoverUnreachable { .. }) {
                                    local_failures.push(format!(
                                        "unexpected reason {reason}: {}",
                                        format_context()
                                    ));
                                }
                            }
                        }
                    }
                }
                (stats, local_failures)
            }));
        }
        handles
            .into_iter()
            .map(|handle| handle.join().expect("two-split routing worker panicked"))
            .collect()
    });

    let mut totals = vec![TwoSplitStats::default(); fixture_count];
    let mut failures: Vec<String> = Vec::new();
    for (stats, local_failures) in worker_results {
        for (dst, src) in totals.iter_mut().zip(stats) {
            dst.cases += src.cases;
            dst.gap_cases += src.gap_cases;
            dst.worst_gap = dst.worst_gap.max(src.worst_gap);
            dst.uncovered += src.uncovered;
        }
        failures.extend(local_failures);
    }

    let mut report: Vec<String> = Vec::with_capacity(fixture_count);
    for ((pools, _, _, _, _, _, _), stat) in prepared.iter().zip(&totals) {
        let TwoSplitStats {
            cases,
            gap_cases,
            worst_gap,
            uncovered,
        } = *stat;
        report.push(format!(
            "{pools:?}: {cases} cases, {gap_cases} above the optimum (worst +{worst_gap}), \
             {uncovered} covers missed outside the capped tier"
        ));
        if gap_cases > 0 || uncovered > 0 {
            failures.push(format!(
                "{gap_cases} cases above the optimum (worst +{worst_gap}), {uncovered} covers \
                 missed: {pools:?}"
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures, first: {:?}\n{report:#?}",
        failures.len(),
        failures.first()
    );
    println!("{report:#?}");
}

/// Assumptions A1 and A2 of the exact-output search for one pool: a dust input replays, an
/// input above a rejected one is rejected too, and the output never falls as the input grows.
fn monotone_breach(
    quote: impl Fn(U256) -> Result<U256, RoutingError>,
    x: U256,
    step: U256,
) -> Option<String> {
    // A1 from the smallest input: a pool that rejects one unit (paused, expired, beyond its
    // market bounds) rejects everything.
    if let Err(err) = quote(U256::from(1u64))
        && let Ok(out) = quote(x)
    {
        return Some(format!("one unit is rejected ({err}) but {x} buys {out}"));
    }
    let small = quote(x);
    for grown in [x + U256::from(1u64), x.saturating_add(step)] {
        match (&small, quote(grown)) {
            (Ok(a), Ok(b)) if b < *a => {
                return Some(format!("output falls: {x} -> {a}, {grown} -> {b}"));
            }
            (Err(err), Ok(b)) => {
                return Some(format!("{x} is rejected ({err}) but {grown} buys {b}"));
            }
            _ => {}
        }
    }
    None
}

/// Exact-input replay of a 2-coin Curve NG pool with `balances` and amplification `amp`.
fn curve_quote(balances: (u128, u128), amp: u64) -> impl Fn(U256) -> Result<U256, RoutingError> {
    move |amount| {
        let rates = [U256::from(WAD), U256::from(WAD)];
        let mut bals = [U256::from(balances.0), U256::from(balances.1)];
        curve_ng_swap_exact_in(
            PoolId(0),
            &mut bals,
            &rates,
            amp.saturating_mul(100),
            4_000_000,
            20_000_000_000,
            5_000_000_000,
            0,
            1,
            amount,
        )
        .map(|o| o.amount_out)
    }
}

/// Exact-input replay of a Pendle market with `(PT, SY)` reserves, five million seconds before
/// expiry.
fn pendle_quote(
    reserves: (u128, u128),
    direction: SwapDirection,
) -> impl Fn(U256) -> Result<U256, RoutingError> {
    move |amount| {
        let mut pt = i128::try_from(reserves.0).map_err(|_| RoutingError::MathOverflow)?;
        let mut sy = i128::try_from(reserves.1).map_err(|_| RoutingError::MathOverflow)?;
        pendle_swap_exact_in(
            PoolId(0),
            &mut pt,
            &mut sy,
            1_800_000_000,
            1_795_000_000,
            50 * 1_000_000_000_000_000_000i128,
            1_050_000_000_000_000_000i128,
            2_000_000_000_000_000,
            50_000_000_000_000_000,
            U256::from(WAD),
            direction,
            amount,
        )
        .map(|o| o.amount_out)
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn prop_univ2_replay_is_monotone(
        reserves in (1_000u128..1_000_000_000_000_000_000_000_000u128, 1_000u128..1_000_000_000_000_000_000_000_000u128),
        fee_bps in proptest::sample::select(vec![0u16, 5, 30, 100]),
        zero_for_one in proptest::bool::ANY,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let direction = if zero_for_one { SwapDirection::ZeroForOne } else { SwapDirection::OneForZero };
        let quote = |amount| {
            let (mut r0, mut r1) = reserves;
            univ2_swap_exact_in(PoolId(0), &mut r0, &mut r1, fee_bps, direction, amount).map(|o| o.amount_out)
        };
        let breach = monotone_breach(quote, U256::from(x % (reserves.0 * 4)), U256::from(step % reserves.0 + 1));
        assert_eq!(breach, None, "univ2 {reserves:?} fee {fee_bps}");
    }

    #[test]
    fn prop_aerov2_replay_is_monotone(
        reserves in (1_000_000u128..1_000_000_000_000_000_000_000u128, 1_000_000u128..1_000_000_000_000_000_000_000u128),
        stable in proptest::bool::ANY,
        fee_ppm in proptest::sample::select(vec![0u32, 100, 400, 3_000]),
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let kind = if stable { SolidlyCurveKind::Stable } else { SolidlyCurveKind::Volatile };
        let quote = |amount| {
            let (mut r0, mut r1) = (U256::from(reserves.0), U256::from(reserves.1));
            aerov2_swap_exact_in(
                PoolId(0), kind, &mut r0, &mut r1, U256::from(1_000_000u64), U256::from(WAD),
                fee_ppm, SwapDirection::ZeroForOne, amount,
            ).map(|o| o.amount_out)
        };
        let breach = monotone_breach(quote, U256::from(x % (reserves.0 * 4)), U256::from(step % reserves.0 + 1));
        assert_eq!(breach, None, "aerov2 {kind:?} {reserves:?} fee {fee_ppm}");
    }

    #[test]
    fn prop_clmm_replay_is_monotone_inside_and_beyond_its_window(
        liquidity in 1_000u128..1_000_000_000_000_000_000_000_000u128,
        zero_for_one in proptest::bool::ANY,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let direction = if zero_for_one { SwapDirection::ZeroForOne } else { SwapDirection::OneForZero };
        let net = i128::try_from(liquidity).expect("fits");
        let sqrt0 = clmm_sqrt_ratio_at_tick(0).expect("tick 0");
        let quote = |amount| {
            let (mut sqrt, mut tick, mut liq) = (sqrt0, 0i32, liquidity);
            clmm_swap_exact_in(
                PoolId(0), &mut sqrt, &mut tick, &mut liq, 500, 10, &[-100, 100], &[net, -net],
                direction, amount,
            ).map(|o| o.amount_out)
        };
        // The window holds about liquidity / 200 of either token.
        let span = liquidity / 100 + 2;
        let breach = monotone_breach(quote, U256::from(x % span + 1), U256::from(step % span + 1));
        assert_eq!(breach, None, "clmm L={liquidity} {direction:?}");
    }

    #[test]
    fn prop_curve_ng_replay_is_monotone(
        balances in (1_000_000_000_000_000_000u128..1_000_000_000_000_000_000_000_000_000u128, 1_000_000_000_000_000_000u128..1_000_000_000_000_000_000_000_000_000u128),
        amp in 10u64..5_000,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        // Inputs up to the smaller balance: the region a route trades in.
        let span = balances.0.min(balances.1);
        let breach = monotone_breach(curve_quote(balances, amp), U256::from(x % span + 1), U256::from(step % span + 1));
        assert_eq!(breach, None, "curve {balances:?} A={amp}");
    }

    #[test]
    #[ignore = "known non-monotone: once an input several times the input balance drains the pool to within about 0.01 % of its output balance, the dynamic off-peg fee grows faster than the marginal output, so the output falls; pinned by curve_ng_output_falls_once_an_input_drains_the_pool"]
    fn prop_curve_ng_replay_is_monotone_into_the_drained_tail(
        balances in (1_000_000_000_000_000_000u128..1_000_000_000_000_000_000_000_000_000u128, 1_000_000_000_000_000_000u128..1_000_000_000_000_000_000_000_000_000u128),
        amp in 10u64..5_000,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let breach = monotone_breach(curve_quote(balances, amp), U256::from(x % (balances.0 * 4)), U256::from(step % balances.0 + 1));
        assert_eq!(breach, None, "curve {balances:?} A={amp}");
    }

    #[test]
    fn prop_balancer_weighted_replay_is_monotone(
        balances in (1_000_000u128..1_000_000_000_000_000_000_000_000u128, 1_000_000u128..1_000_000_000_000_000_000_000_000u128),
        heavy in proptest::bool::ANY,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let (w_in, w_out) = if heavy { (800_000_000_000_000_000u128, 200_000_000_000_000_000u128) } else { (WAD / 2, WAD / 2) };
        let weights = [U256::from(w_in), U256::from(w_out)];
        let scales = [U256::from(WAD), U256::from(WAD)];
        let quote = |amount| {
            let mut bals = [U256::from(balances.0), U256::from(balances.1)];
            balancer_swap_exact_in(PoolId(0), &mut bals, &weights, &scales, 1_000_000_000_000_000, 0, 0, 1, amount)
                .map(|o| o.amount_out)
        };
        let breach = monotone_breach(quote, U256::from(x % (balances.0 / 2 + 1) + 1), U256::from(step % balances.0 + 1));
        assert_eq!(breach, None, "balancer {balances:?} heavy={heavy}");
    }

    #[test]
    fn prop_erc4626_replay_is_monotone(
        assets in 1u128..1_000_000_000_000_000_000_000_000_000u128,
        supply in 1u128..1_000_000_000_000_000_000_000_000_000u128,
        cap in 1u128..u128::MAX >> 8,
        fee_bps in 0u16..200,
        deposit in proptest::bool::ANY,
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let direction = if deposit { SwapDirection::ZeroForOne } else { SwapDirection::OneForZero };
        let quote = |amount| {
            let (mut ta, mut ts) = (U256::from(assets), U256::from(supply));
            let (mut md, mut mr) = (U256::from(cap), U256::from(cap));
            erc4626_swap_exact_in(
                PoolId(0), &mut ta, &mut ts, &mut md, &mut mr, fee_bps, fee_bps,
                VaultPauseState::Active, direction, amount,
            ).map(|o| o.amount_out)
        };
        let span = cap.saturating_mul(2).max(2);
        let breach = monotone_breach(quote, U256::from(x % span + 1), U256::from(step % span + 1));
        assert_eq!(breach, None, "erc4626 assets={assets} supply={supply} cap={cap} deposit={deposit}");
    }

    #[test]
    fn prop_pendle_pt_to_sy_replay_is_monotone(
        reserves in (100_000_000_000_000_000_000u128..10_000_000_000_000_000_000_000_000u128, 100_000_000_000_000_000_000u128..10_000_000_000_000_000_000_000_000u128),
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let span = reserves.0.min(reserves.1);
        let quote = pendle_quote(reserves, SwapDirection::ZeroForOne);
        let breach = monotone_breach(quote, U256::from(x % span + 1), U256::from(step % span + 1));
        assert_eq!(breach, None, "pendle PT -> SY {reserves:?}");
    }

    #[test]
    fn prop_pendle_sy_to_pt_replay_is_monotone(
        reserves in (100_000_000_000_000_000_000u128..10_000_000_000_000_000_000_000_000u128, 100_000_000_000_000_000_000u128..10_000_000_000_000_000_000_000_000u128),
        x in 1u128..u128::MAX >> 8,
        step in 1u128..u128::MAX >> 8,
    ) {
        let span = reserves.0.min(reserves.1);
        let quote = pendle_quote(reserves, SwapDirection::OneForZero);
        let breach = monotone_breach(quote, U256::from(x % span + 1), U256::from(step % span + 1));
        assert_eq!(breach, None, "pendle SY -> PT {reserves:?}");
    }
}

// The known exceptions to monotone exact-input replay (design §5.5), one pinned counterexample
// per pool kind. The ignored proptests above search for more; these run in CI. If the pool math
// changes and one of them starts to hold, update the exceptions in `exact_out.rs` and §5.5.

#[test]
fn curve_ng_output_falls_once_an_input_drains_the_pool() {
    // Past about 3.5 times the input balance the pool is drained to within 0.01 % of its output
    // balance, and the dynamic off-peg fee grows faster than the marginal output.
    let quote = curve_quote((772_798_995 * WAD, 717_149_723 * WAD), 2_405);
    let peak = quote(U256::from(2_704_796_482 * WAD)).expect("replays");
    let beyond = quote(U256::from(3_091_195_980 * WAD)).expect("replays");
    assert!(beyond < peak, "{peak} -> {beyond}");
}

#[test]
fn pendle_sy_to_pt_rejects_over_capacity_near_proportion_bound() {
    // Previously, over-capacity inputs near the proportion bound silently plateaued and then fell
    // while swallowing unconsumed SY. Now Pendle SY -> PT fails closed with InsufficientLiquidity.
    let quote = pendle_quote((38_670 * WAD, 3_433_000 * WAD), SwapDirection::OneForZero);
    for over_cap in [
        U256::from(38_670 * WAD),
        U256::from(72_312_900 * WAD / 1_000),
        U256::from(73_473 * WAD),
    ] {
        assert!(
            matches!(
                quote(over_cap),
                Err(RoutingError::InsufficientLiquidity { .. })
            ),
            "over-capacity SY -> PT input {over_cap} MUST return InsufficientLiquidity"
        );
    }
}

#[test]
fn aerov2_stable_output_falls_below_one_token_of_reserves() {
    // With reserves below one 18-decimal token the stable curve loses precision: a little more
    // input buys less. From one token of reserves upward the review found no disagreement.
    let quote = |amount| {
        let (mut r0, mut r1) = (
            U256::from(30_000_000_000_000u64),
            U256::from(22_500_000_000_000u64),
        );
        aerov2_swap_exact_in(
            PoolId(0),
            SolidlyCurveKind::Stable,
            &mut r0,
            &mut r1,
            U256::from(WAD),
            U256::from(WAD),
            0,
            SwapDirection::ZeroForOne,
            amount,
        )
        .map(|o| o.amount_out)
    };
    let less = quote(U256::from(693_000_000_000u64)).expect("replays");
    let more = quote(U256::from(696_000_000_000u64)).expect("replays");
    assert!(more < less, "{less} -> {more}");
}

/// A random pool of the brute-force domain: a small constant-product pool, a vault with a cap
/// and a share-price plateau, or a narrow tick window.
fn small_pool() -> impl proptest::strategy::Strategy<Value = PairPool> {
    use proptest::strategy::Strategy;
    proptest::prop_oneof![
        (5u128..=5_000, 5u128..=5_000).prop_map(|(a, b)| PairPool::Cp(a, b)),
        (1u128..=1_000, 1u128..=50, 1u128..=400)
            .prop_map(|(assets, supply, cap)| vault(assets, supply, cap)),
        (1_000u128..=40_000).prop_map(|liquidity| PairPool::Clmm { liquidity }),
    ]
}

#[test]
fn fast_two_split_cover_and_pool_oracle_match_naive_brute_force() {
    let fixtures = [
        vec![PairPool::Cp(1_000, 1_000), PairPool::Cp(2_000, 1_000)],
        vec![vault(20_000, 1_000, 100), PairPool::Cp(500, 500)],
        vec![
            PairPool::Clmm { liquidity: 10_000 },
            PairPool::Clmm { liquidity: 20_000 },
        ],
        vec![vault(2_000, 1_000, 120), vault(4_000, 3_000, 90)],
    ];
    for pools in fixtures {
        let (snap, _, _) = pair_snapshot(&pools).expect("pools");
        let tables = pool_tables_up_to(&snap, pools.len(), 120).expect("tables");
        let (left, right) = (tables.first().expect("left"), tables.get(1).expect("right"));
        let left_oracle = PoolTableOracle::from_table(left);
        let max_out = precompute_two_split_max_out(left, right);
        let max_oracle = PoolTableOracle::from_table(&max_out);
        for c in [1u64, 7, 35, 90, 120] {
            for t in [1u64, 2, 10, 45, 90, 120] {
                assert_eq!(left_oracle.cover(t, c), table_cover(left, t, c));
                let naive = two_split_cover(left, right, t, c);
                assert_eq!(two_split_cover_fast(left, right, t, c), naive);
                assert_eq!(two_split_cover_from_max(&max_out, t, c), naive);
                assert_eq!(max_oracle.cover(t, c).0, naive);
            }
        }
    }
}

#[test]
fn prop_exact_out_single_paths_spend_exactly_the_brute_force_minimum() {
    let strategy = (
        prop_vec(small_pool(), 1..=3),
        1u64..=MAX_CEILING,
        1u64..=MAX_CEILING,
    );
    let outcome = run_proptest_cases_parallel(
        128,
        strategy,
        ConvexRouter::new,
        |&(ref pools, c, _)| pools.len().saturating_mul(usize::try_from(c).unwrap_or(0)),
        |router, &(ref pools, c, t)| {
            let (snap, block, assets) = pair_snapshot(pools).expect("pools");
            let tables = pool_tables_up_to(&snap, pools.len(), c).expect("tables");
            let mut least: Option<u64> = None;
            let mut most = 0u64;
            for table in &tables {
                let (l, m) = table_cover(table, t, c);
                if let Some(lv) = l {
                    least = Some(least.map_or(lv, |cur| cur.min(lv)));
                }
                most = most.max(m);
            }
            let request = cover_request(block, assets, U256::from(c), U256::from(t), U256::ZERO, 1)
                .expect("request");
            let result = router.route_v2(&snap, &request).expect("route");
            let outcome = single_outcome(&request, &result).expect("conserves");
            let exact = match (least, outcome) {
                (Some(least), TradeOutcome::Routed(trade)) => trade.amount_in == U256::from(least),
                (None, TradeOutcome::Unroutable { reason, .. }) => matches!(
                    reason,
                    RoutingError::CoverUnreachable { max_out, .. } if *max_out == U256::from(most)
                ),
                _ => false,
            };
            if !exact {
                return Err(format!(
                    "{pools:?} c={c} t={t}: want {least:?} (max {most}), got {outcome:?}"
                ));
            }
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(()));
}

#[test]
fn prop_exact_out_two_pool_splits_are_safe_and_complete_on_capped_pools() {
    let strategy = (
        [small_pool(), small_pool()],
        1u64..=MAX_CEILING,
        1u64..=MAX_CEILING,
    );
    let outcome = run_proptest_cases_parallel(
        64,
        strategy,
        ConvexRouter::new,
        |&(_, c, _)| usize::try_from(c).unwrap_or(0),
        |router, &(ref pools, c, t)| {
            let (snap, block, assets) = pair_snapshot(pools).expect("pools");
            let tables = pool_tables_up_to(&snap, pools.len(), c).expect("tables");
            let (left, right) = (tables.first().expect("left"), tables.get(1).expect("right"));
            let single = [left, right]
                .iter()
                .filter_map(|table| table_cover(table, t, c).0)
                .min();
            let optimum = two_split_cover_fast(left, right, t, c);
            let ((b1, m1), (b2, m2)) = (table_capacity(left, c), table_capacity(right, c));
            let request = cover_request(block, assets, U256::from(c), U256::from(t), U256::ZERO, 2)
                .expect("request");
            let result = router.route_v2(&snap, &request).expect("route");
            let outcome = single_outcome(&request, &result).expect("conserves");
            let capped = b1 < c && b2 < c && b1 + b2 <= c && m1 > 0 && m2 > 0;
            match outcome {
                TradeOutcome::Routed(trade) => {
                    let spent = u64::try_from(trade.amount_in).expect("small");
                    let best = optimum.expect("a route covers, so brute force does");
                    if spent < best {
                        return Err(format!(
                            "never below the exhaustive optimum {best}: {spent}"
                        ));
                    }
                    if single.is_some_and(|s| spent > s) {
                        return Err(format!("never above the best path {single:?}: {spent}"));
                    }
                }
                TradeOutcome::Unroutable { reason, .. } => {
                    if !(optimum.is_none() || (single.is_none() && !capped)) {
                        return Err(format!(
                            "{reason} although {optimum:?} covers: {pools:?} c={c} t={t}"
                        ));
                    }
                }
            }
            Ok(())
        },
    );
    assert_eq!(outcome, Ok(()));
}

#[test]
fn stage1_depth_preserves_clmm_tick_gap_and_empty_erc4626_with_max_deposit() {
    let header = PoolSnapshotHeader::from_block_ref(sample_block(Chain::Base));
    let tokens = vec![
        make_token(synth_addr(0x01), 18, 2_000u128 * WAD, CustodyKind::Native),
        make_token(synth_addr(0x02), 6, WAD, CustodyKind::FungibleErc20),
        make_token(synth_addr(0x03), 6, WAD, CustodyKind::FungibleErc20),
    ];
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let csr = PoolGraphCsr::build(
        3,
        &[&[TokenId(0), TokenId(1)], &[TokenId(1), TokenId(2)]],
        locators,
    )
    .expect("csr");
    let bitmaps = PoolBitmaps::from_csr(&csr);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Pool 0: CLMM currently inside a zero-liquidity tick gap, with deep hydrated adjacent ticks.
    snap.uni_v3.pool_ids.push(PoolId(0));
    snap.uni_v3
        .addresses
        .push(AddressBytes::from(synth_addr(0x10)));
    snap.uni_v3
        .sqrt_price_x96
        .push(U256Bytes::from(clmm_sqrt_ratio_at_tick(0).expect("sqrt")));
    snap.uni_v3.tick.push(0);
    snap.uni_v3.liquidity.push(0);
    snap.uni_v3.fee_ppm.push(500);
    snap.uni_v3.tick_spacing.push(10);
    snap.uni_v3
        .tick_page_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.uni_v3
        .hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-10, 10));
    snap.uni_v3.ticks.tick_idx.extend([-100, 100]);
    snap.uni_v3
        .ticks
        .liquidity_net
        .extend([500_000_000_000_000_000i128, -500_000_000_000_000_000i128]);

    // Pool 1: Newly launched empty ERC-4626 vault (`total_assets == 0`) with `max_deposit > 0`.
    snap.erc4626.pool_ids.push(PoolId(1));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(synth_addr(0x20)));
    snap.erc4626.asset_token.push(TokenId(1));
    snap.erc4626.share_token.push(TokenId(2));
    snap.erc4626.total_assets.push(U256Bytes::from(U256::ZERO));
    snap.erc4626.total_supply.push(U256Bytes::from(U256::ZERO));
    snap.erc4626
        .max_deposit
        .push(U256Bytes::from(U256::from(1_000_000_000_000u64)));
    snap.erc4626.max_redeem.push(U256Bytes::from(U256::ZERO));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);

    assert!(
        hpm_routing::fast_pool_depth_score(&snap, PoolId(0)) > 0,
        "CLMM tick-gap pool with hydrated adjacent ticks MUST NOT be pruned"
    );
    assert!(
        hpm_routing::fast_pool_depth_score(&snap, PoolId(1)) > 0,
        "empty ERC-4626 vault with max_deposit > 0 MUST NOT be pruned"
    );
}

#[test]
fn gas_pool_fallback_filters_verified_deep_pools_and_rounds_small_l2_gas_up_to_at_least_one() {
    let header = PoolSnapshotHeader::from_block_ref(sample_block(Chain::Base));
    // Zero price hints to force pool-fallback pricing path.
    let tokens = vec![
        make_token(synth_addr(0x01), 18, 0, CustodyKind::Native),
        make_token(synth_addr(0x02), 6, 0, CustodyKind::FungibleErc20),
    ];
    let locators = vec![
        // Pool 0: unverified / unsafe hook pool with manipulated 1:1_000_000_000 price!
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: PoolFlags::new(PoolFlags::ACTIVE),
            row_index: 0,
        },
        // Pool 1: verified, hook-safe deep ETH/USDC pool (~3000 USDC/ETH).
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 1,
        },
    ];
    let csr = PoolGraphCsr::build(
        2,
        &[&[TokenId(0), TokenId(1)], &[TokenId(0), TokenId(1)]],
        locators,
    )
    .expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.active_pools.insert(0);
    bitmaps.liquid_tier_pools.insert(1);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Pool 0 (unverified): wildly distorted price (1 ETH -> 1_000_000_000 USDC)
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x31)));
    snap.uni_v2.reserve0.push(1_000_000_000_000_000_000u128);
    snap.uni_v2.reserve1.push(1_000_000_000_000_000u128);
    snap.uni_v2.fee_bps.push(30);

    // Pool 1 (verified & hook-safe): 100 ETH / 300,000 USDC
    snap.uni_v2.pool_ids.push(PoolId(1));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x32)));
    snap.uni_v2.reserve0.push(100_000_000_000_000_000_000u128);
    snap.uni_v2.reserve1.push(300_000_000_000u128);
    snap.uni_v2.fee_bps.push(30);

    // Tiny L2 gas fee (0.1 gwei = 1e8 wei -> ~0.3 raw USDC units) quotes to 0 USDC under floor
    // rounding, so conservative ceiling MUST return >= 1 instead of failing with GasUnpriced!
    let tiny_l2_fee_wei = U256::from(100_000_000u64);
    let tiny_usdc = convert_wei_fee_to_token_units_ceil(&snap, tiny_l2_fee_wei, TokenId(1))
        .expect("tiny L2 gas fee MUST round up to >= 1 instead of GasUnpriced");
    assert_eq!(tiny_usdc, U256::from(1u64));

    // Normal 0.01 ETH gas fee must use verified Pool 1 (~30 USDC = 30_000_000), NOT unverified Pool 0!
    let normal_fee_wei = U256::from(10_000_000_000_000_000u64);
    let normal_usdc = convert_wei_fee_to_token_units_ceil(&snap, normal_fee_wei, TokenId(1))
        .expect("normal gas conversion");
    assert!(
        normal_usdc >= U256::from(29_000_000u64) && normal_usdc <= U256::from(31_000_000u64),
        "must price from verified Pool 1 (~30 USDC), got {normal_usdc}"
    );
}

#[test]
fn curve_ng_swap_uses_exact_ramped_amp_precise_without_100x_reinflation() {
    let ramped = hpm_routing::curve_ramped_a(20_000, 20_000, 0, 0, 0); // A = 200 -> A * 100 = 20_000
    let amp_precise = u64::try_from(ramped).expect("fits u64");
    assert_eq!(amp_precise, 20_000);

    let mut bals_direct = [
        U256::from(1_000_000u128 * WAD),
        U256::from(500_000u128 * WAD),
    ];
    let rates = [U256::from(WAD), U256::from(WAD)];
    let out_direct = curve_ng_swap_exact_in(
        PoolId(1),
        &mut bals_direct,
        &rates,
        amp_precise,
        4_000_000,
        0,
        0,
        0,
        1,
        U256::from(100_000u128 * WAD),
    )
    .expect("curve direct");

    let bals_ref = [
        U256::from(1_000_000u128 * WAD),
        U256::from(500_000u128 * WAD),
    ];
    let q_ref = hpm_protocols::math::curve_ng::quote_curve_ng_exchange(
        &hpm_protocols::math::curve_ng::CurveNgPoolView {
            balances: &bals_ref,
            stored_rates: &rates,
            initial_a: amp_precise,
            future_a: amp_precise,
            initial_a_time: 0,
            future_a_time: 0,
            fee: 4_000_000,
            offpeg_fee_multiplier: 0,
            admin_fee: 0,
            now_timestamp: 0,
        },
        0,
        1,
        U256::from(100_000u128 * WAD),
    )
    .expect("protocol reference");
    assert_eq!(
        out_direct.amount_out, q_ref.amount_out,
        "curve_ng_swap_exact_in must pass amp_precise directly matching curve_ramped_a"
    );
}

const fn wad_i128(units: i128) -> i128 {
    units.saturating_mul(1_000_000_000_000_000_000)
}

#[expect(
    clippy::too_many_arguments,
    reason = "self-contained CLMM SoA row builder for 9-family parity integration tests"
)]
fn push_clmm_row(
    clmm: &mut hpm_pool_state::ClmmSoA,
    pid: PoolId,
    addr: Address,
    liquidity: u128,
    fee_ppm: u32,
    fee_cap_ppm: u32,
    tick_spacing: i32,
    ticks: &[(i32, i128)],
) -> Option<()> {
    let start = u32::try_from(clmm.ticks.tick_idx.len()).ok()?;
    for &(t, ln) in ticks {
        clmm.ticks.tick_idx.push(t);
        clmm.ticks.liquidity_net.push(ln);
        clmm.ticks.liquidity_gross.push(ln.unsigned_abs().max(1));
    }
    let len = u32::try_from(ticks.len()).ok()?;
    let sqrt_p0 = clmm_sqrt_ratio_at_tick(0).ok()?;
    clmm.pool_ids.push(pid);
    clmm.addresses.push(AddressBytes::from(addr));
    clmm.sqrt_price_x96.push(U256Bytes::from(sqrt_p0));
    clmm.tick.push(0);
    clmm.liquidity.push(liquidity);
    clmm.fee_ppm.push(fee_ppm);
    clmm.fee_cap_ppm.push(fee_cap_ppm);
    clmm.tick_spacing.push(tick_spacing);
    clmm.tick_page_range.push(RangeU32 { start, len });
    clmm.hydrated_word_bounds
        .push(TickWordCoverage::inclusive(-16, 16));
    Some(())
}

#[test]
fn nine_family_hydrated_snapshot_routes_every_protocol_cleanly_without_panics() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);

    // 10 ERC-20 tokens chained across all 9 protocol families + native ETH (TokenId(10)) for gas.
    let mut tokens = Vec::with_capacity(11);
    for i in 0u8..10 {
        tokens.push(make_token(
            synth_addr(0x40 + i),
            18,
            WAD,
            CustodyKind::FungibleErc20,
        ));
    }
    tokens.push(make_token(Address::ZERO, 18, WAD, CustodyKind::Native));

    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV2,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroV2,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroCl,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::UniV4,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::CurveNg,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Balancer,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Pendle,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let pair_tokens: [&[TokenId]; 9] = [
        &[TokenId(0), TokenId(1)],
        &[TokenId(1), TokenId(2)],
        &[TokenId(2), TokenId(3)],
        &[TokenId(3), TokenId(4)],
        &[TokenId(4), TokenId(5)],
        &[TokenId(5), TokenId(6)],
        &[TokenId(6), TokenId(7)],
        &[TokenId(7), TokenId(8)],
        &[TokenId(8), TokenId(9)],
    ];
    let csr = PoolGraphCsr::build(11, &pair_tokens, locators).expect("9-family csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    for pid in 0u32..9 {
        bitmaps.liquid_tier_pools.insert(pid);
    }
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // 0: UniV2
    snap.uni_v2.pool_ids.push(PoolId(0));
    snap.uni_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x80)));
    snap.uni_v2.reserve0.push(10_000u128 * WAD);
    snap.uni_v2.reserve1.push(10_000u128 * WAD);
    snap.uni_v2.fee_bps.push(30);
    snap.uni_v2.gas_overhead.push(110_000);

    // 1: AeroV2 Stable with explicit fee cap > fee_ppm
    snap.aero_v2.pool_ids.push(PoolId(1));
    snap.aero_v2
        .addresses
        .push(AddressBytes::from(synth_addr(0x81)));
    snap.aero_v2.curve_kind.push(SolidlyCurveKind::Stable);
    snap.aero_v2
        .reserve0
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.aero_v2
        .reserve1
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.aero_v2
        .dec0_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2
        .dec1_scale
        .push(U256Bytes::from(U256::from(WAD)));
    snap.aero_v2.fee_ppm.push(100);
    snap.aero_v2.fee_cap_ppm.push(500);

    // 2: UniV3 CLMM with hydrated ticks
    let clmm_ticks = [
        (-600, wad_i128(5_000)),
        (-200, wad_i128(10_000)),
        (200, -wad_i128(10_000)),
        (600, -wad_i128(5_000)),
    ];
    push_clmm_row(
        &mut snap.uni_v3,
        PoolId(2),
        synth_addr(0x82),
        15_000u128 * WAD,
        500,
        500,
        10,
        &clmm_ticks,
    );

    // 3: AeroCl CLMM with hydrated ticks + explicit fee cap
    push_clmm_row(
        &mut snap.aero_cl,
        PoolId(3),
        synth_addr(0x83),
        15_000u128 * WAD,
        100,
        1_000,
        10,
        &clmm_ticks,
    );

    // 4: UniV4 hookless CLMM with hydrated ticks + explicit fee cap
    snap.uni_v4.pool_keys.push(UniV4PoolKey {
        currency0: AddressBytes::from(synth_addr(0x44)),
        currency1: AddressBytes::from(synth_addr(0x45)),
        fee: 500,
        tick_spacing: 10,
        hooks: AddressBytes::from(Address::ZERO),
    });
    snap.uni_v4.hook_policy.push(HookPolicy::Hookless);
    push_clmm_row(
        &mut snap.uni_v4.clmm,
        PoolId(4),
        synth_addr(0x84),
        15_000u128 * WAD,
        500,
        1_500,
        10,
        &clmm_ticks,
    );

    // 5: CurveNg StableSwap-NG
    snap.curve_ng.pool_ids.push(PoolId(5));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(synth_addr(0x85)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_ng.initial_a.push(20_000);
    snap.curve_ng.future_a.push(20_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(0);
    snap.curve_ng.admin_fee.push(0);

    // 6: Balancer Weighted 50/50
    snap.balancer.pool_ids.push(PoolId(6));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_addr(0x86)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(WAD / 2)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(WAD / 2)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer.swap_fee_wad.push(3_000_000_000_000_000);
    snap.balancer.amplification.push(0);

    // 7: Pendle pre-maturity logit market (T7 = PT, T8 = SY)
    snap.pendle.pool_ids.push(PoolId(7));
    snap.pendle
        .addresses
        .push(AddressBytes::from(synth_addr(0x87)));
    snap.pendle.total_pt.push(wad_i128(10_000));
    snap.pendle.total_sy.push(wad_i128(10_000));
    snap.pendle.total_lp.push(wad_i128(10_000));
    snap.pendle.expiry.push(block.timestamp + 30 * 86_400);
    snap.pendle.scalar_root.push(wad_i128(50));
    snap.pendle
        .initial_anchor
        .push(1_050_000_000_000_000_000i128);
    snap.pendle.ln_fee_rate_root.push(1_000_000_000_000_000);
    snap.pendle.reserve_fee_percent.push(50);
    snap.pendle
        .last_ln_implied_rate
        .push(50_000_000_000_000_000);
    snap.pendle
        .py_index_stored
        .push(U256Bytes::from(U256::from(WAD)));
    snap.pendle.py_index_last_updated.push(block.timestamp);

    // 8: ERC-4626 Vault (T8 = asset, T9 = share)
    snap.erc4626.pool_ids.push(PoolId(8));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(synth_addr(0x88)));
    snap.erc4626.asset_token.push(TokenId(8));
    snap.erc4626.share_token.push(TokenId(9));
    snap.erc4626
        .total_assets
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.erc4626
        .total_supply
        .push(U256Bytes::from(U256::from(10_000u128 * WAD)));
    snap.erc4626
        .max_deposit
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.erc4626
        .max_redeem
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);

    snap.validate_invariants()
        .expect("9-family hydrated snapshot must pass all structural invariants");

    let mut router = ConvexRouter::new();
    let expected_tags = [
        PoolKindTag::UniV2,
        PoolKindTag::AeroV2,
        PoolKindTag::UniV3,
        PoolKindTag::AeroCl,
        PoolKindTag::UniV4,
        PoolKindTag::CurveNg,
        PoolKindTag::Balancer,
        PoolKindTag::Pendle,
        PoolKindTag::Erc4626,
    ];

    for (idx, expected_tag) in expected_tags.iter().copied().enumerate() {
        let idx_u8 = u8::try_from(idx).expect("fits u8");
        let t_in = AssetId::erc20(chain, synth_addr(0x40 + idx_u8));
        let t_out = AssetId::erc20(chain, synth_addr(0x41 + idx_u8));
        let amount_in = U256::from(10u128 * WAD);
        let demand = TokenDemand::simple(t_in, t_out, amount_in, U256::from(1u64));
        let mut req = RouteRequest::single_swap(block, demand.clone(), t_out, 1_000_000);
        req.max_hops = 2;
        req.max_splits = 2;
        req.top_m_candidates = 2;
        req.budget = SolveBudget::DETERMINISTIC;

        let res = router.route(&snap, &req);
        assert!(
            res.is_ok(),
            "family {expected_tag:?} route failed: {:?}",
            res.as_ref().err()
        );
        let Ok(res) = res else { return };
        assert_eq!(res.best.legs.len(), 1);
        let leg = res.best.legs.first().expect("single leg");
        assert_eq!(leg.protocol_tag, expected_tag);
        assert!(leg.expected_amount_out > U256::ZERO);

        // Verify exact bit-for-bit Stage-4 parity with canonical protocol math!
        let pid = PoolId(u32::try_from(idx).expect("pid"));
        let direct = hpm_protocols::math::quote_pool_swap(
            &snap,
            pid,
            TokenId(u32::try_from(idx).expect("tid")),
            TokenId(u32::try_from(idx + 1).expect("tid+1")),
            amount_in,
        )
        .expect("direct quote");
        assert_eq!(leg.expected_amount_out, direct.amount_out);

        // Also verify `route_v2` routes cleanly on the same 9-family snapshot!
        let v2_req = v2_request(block, t_out, &[demand]).expect("v2 req");
        let v2 = router.route_v2(&snap, &v2_req);
        assert!(
            v2.is_ok(),
            "family {expected_tag:?} route_v2 failed: {:?}",
            v2.as_ref().err()
        );
        let Ok(v2) = v2 else { return };
        assert_eq!(v2.trades.len(), 1);
        assert!(
            matches!(v2.trades.first(), Some(TradeOutcome::Routed(_))),
            "route_v2 must route {expected_tag:?}"
        );
    }
}

#[test]
fn clmm_multi_tick_window_traversal_uses_live_fee_below_cap() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);
    let tok0_addr = synth_addr(0x60);
    let tok1_addr = synth_addr(0x61);
    let tokens = vec![
        make_token(tok0_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(tok1_addr, 18, WAD, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, WAD, CustodyKind::Native),
    ];
    let locators = vec![PoolLocator {
        protocol_tag: PoolKindTag::AeroCl,
        flags: default_pool_flags(),
        row_index: 0,
    }];
    let csr = PoolGraphCsr::build(3, &[&[TokenId(0), TokenId(1)]], locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    bitmaps.liquid_tier_pools.insert(0);
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    // Multi-tick ladder crossing ticks -100, -200, -400 with fee_ppm=500 and fee_cap_ppm=2_500!
    let ticks = [
        (-600, wad_i128(100)),
        (-400, wad_i128(100)),
        (-200, wad_i128(100)),
        (-100, wad_i128(100)),
        (100, -wad_i128(100)),
        (200, -wad_i128(100)),
        (400, -wad_i128(100)),
        (600, -wad_i128(100)),
    ];
    push_clmm_row(
        &mut snap.aero_cl,
        PoolId(0),
        synth_addr(0x90),
        400u128 * WAD,
        500,
        2_500,
        10,
        &ticks,
    );

    // Swap 5 WAD (large enough to push sqrtPriceX96 across initialized tick -100!)
    let amount_in = U256::from(5u128 * WAD);
    let a0 = AssetId::erc20(chain, tok0_addr);
    let a1 = AssetId::erc20(chain, tok1_addr);
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a1, amount_in, U256::from(1u64)),
        a1,
        1_000_000,
    );
    req.max_hops = 1;
    req.max_splits = 1;
    req.top_m_candidates = 1;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let res = router.route(&snap, &req).expect("route aero_cl");
    let leg = res.best.legs.first().expect("leg");
    assert!(
        leg.crossed_ticks >= 1,
        "swap must cross >= 1 initialized CLMM tick boundary, got {}",
        leg.crossed_ticks
    );

    // Compare against explicit clmm_swap_exact_in at fee_cap_ppm = 2_500 vs uncapped fee_ppm = 500
    let tick_idx: Vec<i32> = ticks.iter().map(|&(t, _)| t).collect();
    let liq_net: Vec<i128> = ticks.iter().map(|&(_, l)| l).collect();
    let mut sp_cap = clmm_sqrt_ratio_at_tick(0).expect("t0");
    let mut tk_cap = 0i32;
    let mut lq_cap = 400u128 * WAD;
    let out_at_cap = clmm_swap_exact_in(
        PoolId(0),
        &mut sp_cap,
        &mut tk_cap,
        &mut lq_cap,
        2_500,
        10,
        &tick_idx,
        &liq_net,
        SwapDirection::ZeroForOne,
        amount_in,
    )
    .expect("clmm at cap");

    let mut sp_low = clmm_sqrt_ratio_at_tick(0).expect("t0");
    let mut tk_low = 0i32;
    let mut lq_low = 400u128 * WAD;
    let out_at_low = clmm_swap_exact_in(
        PoolId(0),
        &mut sp_low,
        &mut tk_low,
        &mut lq_low,
        500,
        10,
        &tick_idx,
        &liq_net,
        SwapDirection::ZeroForOne,
        amount_in,
    )
    .expect("clmm at raw fee");

    assert_eq!(
        leg.expected_amount_out, out_at_low.amount_out,
        "Stage-4 replay prices the pinned live fee below the admission cap"
    );
    assert!(
        leg.expected_amount_out > out_at_cap.amount_out,
        "the fee cap does not replace the pinned live quote"
    );
}

#[test]
fn mixed_family_multihop_split_route_and_stage0_non_cp_cow_netting() {
    let chain = Chain::Base;
    let block = sample_block(chain);
    let header = PoolSnapshotHeader::from_block_ref(block);
    let t0 = synth_addr(0x70);
    let t1 = synth_addr(0x71);
    let t2 = synth_addr(0x72);
    // Zero price hints on T0/T1/T2 to exercise 9-family reserve scaling AND Stage-0 CoW spot probing!
    let tokens = vec![
        make_token(t0, 18, 0, CustodyKind::FungibleErc20),
        make_token(t1, 18, 0, CustodyKind::FungibleErc20),
        make_token(t2, 18, 0, CustodyKind::FungibleErc20),
        make_token(Address::ZERO, 18, WAD, CustodyKind::Native),
    ];

    // Parallel split T0->T1 via UniV3 (Pool 0) + AeroCl (Pool 1) + CurveNg (Pool 2),
    // then hop T1->T2 via Balancer (Pool 3) + Erc4626 (Pool 4).
    let locators = vec![
        PoolLocator {
            protocol_tag: PoolKindTag::UniV3,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::AeroCl,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::CurveNg,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Balancer,
            flags: default_pool_flags(),
            row_index: 0,
        },
        PoolLocator {
            protocol_tag: PoolKindTag::Erc4626,
            flags: default_pool_flags(),
            row_index: 0,
        },
    ];
    let pair_tokens: [&[TokenId]; 5] = [
        &[TokenId(0), TokenId(1)],
        &[TokenId(0), TokenId(1)],
        &[TokenId(0), TokenId(1)],
        &[TokenId(1), TokenId(2)],
        &[TokenId(1), TokenId(2)],
    ];
    let csr = PoolGraphCsr::build(4, &pair_tokens, locators).expect("csr");
    let mut bitmaps = PoolBitmaps::from_csr(&csr);
    for pid in 0u32..5 {
        bitmaps.liquid_tier_pools.insert(pid);
    }
    let mut snap = PoolSnapshot::new(header, tokens, csr, bitmaps);

    let ticks = [(-2000, wad_i128(1_500)), (2000, -wad_i128(1_500))];
    push_clmm_row(
        &mut snap.uni_v3,
        PoolId(0),
        synth_addr(0x91),
        1_500u128 * WAD,
        500,
        500,
        10,
        &ticks,
    );
    push_clmm_row(
        &mut snap.aero_cl,
        PoolId(1),
        synth_addr(0x92),
        1_500u128 * WAD,
        500,
        500,
        10,
        &ticks,
    );

    snap.curve_ng.pool_ids.push(PoolId(2));
    snap.curve_ng
        .addresses
        .push(AddressBytes::from(synth_addr(0x93)));
    snap.curve_ng.coin_range.push(RangeU32 { start: 0, len: 2 });
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.curve_ng
        .balances
        .push(U256Bytes::from(U256::from(2_000u128 * WAD)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_ng
        .stored_rates
        .push(U256Bytes::from(U256::from(WAD)));
    snap.curve_ng.initial_a.push(10_000);
    snap.curve_ng.future_a.push(10_000);
    snap.curve_ng.initial_a_time.push(0);
    snap.curve_ng.future_a_time.push(0);
    snap.curve_ng.fee.push(4_000_000);
    snap.curve_ng.offpeg_fee_multiplier.push(0);
    snap.curve_ng.admin_fee.push(0);

    snap.balancer.pool_ids.push(PoolId(3));
    snap.balancer
        .addresses
        .push(AddressBytes::from(synth_addr(0x94)));
    snap.balancer
        .token_range
        .push(RangeU32 { start: 0, len: 2 });
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.balancer
        .balances
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(WAD / 2)));
    snap.balancer
        .weights_wad
        .push(U256Bytes::from(U256::from(WAD / 2)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer
        .scaling_factors
        .push(U256Bytes::from(U256::from(WAD)));
    snap.balancer.swap_fee_wad.push(3_000_000_000_000_000);
    snap.balancer.amplification.push(0);

    snap.erc4626.pool_ids.push(PoolId(4));
    snap.erc4626
        .vault_addresses
        .push(AddressBytes::from(synth_addr(0x95)));
    snap.erc4626.asset_token.push(TokenId(1));
    snap.erc4626.share_token.push(TokenId(2));
    snap.erc4626
        .total_assets
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.erc4626
        .total_supply
        .push(U256Bytes::from(U256::from(5_000u128 * WAD)));
    snap.erc4626
        .max_deposit
        .push(U256Bytes::from(U256::from(300u128 * WAD)));
    snap.erc4626
        .max_redeem
        .push(U256Bytes::from(U256::from(300u128 * WAD)));
    snap.erc4626.entry_fee_bps.push(0);
    snap.erc4626.exit_fee_bps.push(0);
    snap.erc4626.pause_state.push(VaultPauseState::Active);

    // 1. Multi-hop mixed-family split route T0 -> T1 -> T2 (gas_price = 0 to test pure split synergy)
    let amount_in = U256::from(200u128 * WAD);
    let a0 = AssetId::erc20(chain, t0);
    let a1 = AssetId::erc20(chain, t1);
    let a2 = AssetId::erc20(chain, t2);
    let mut req = RouteRequest::single_swap(
        block,
        TokenDemand::simple(a0, a2, amount_in, U256::from(1u64)),
        a2,
        0,
    );
    req.max_hops = 3;
    req.max_splits = 3;
    req.top_m_candidates = 2;
    req.budget = SolveBudget::DETERMINISTIC;

    let mut router = ConvexRouter::new();
    let res = router
        .route(&snap, &req)
        .expect("mixed-family multi-hop split route must succeed");
    assert!(
        res.best.legs.len() >= 2,
        "T0 -> T1 -> T2 must span at least 2 hops, got {}",
        res.best.legs.len()
    );
    let root_in_sum = res
        .best
        .legs
        .iter()
        .filter(|l| l.token_in == a0)
        .fold(U256::ZERO, |acc, l| acc.saturating_add(l.amount_in));
    assert_eq!(root_in_sum, amount_in, "exact root input conservation");
    assert!(
        res.best.legs.iter().any(|l| l.token_out == a2),
        "must deliver terminal asset T2"
    );

    // 2. Stage-0 CoW netting on non-CP pools (UniV3 + AeroCl + CurveNg, zero price hints!)
    let domain = [0x44u8; 32];
    let mut cow_req = RouteRequest::single_swap(
        block,
        TokenDemand {
            position_id: PositionId::new("cow_buy").ok(),
            token_in: a0,
            token_out: a1,
            amount_in: U256::from(50u128 * WAD),
            min_amount_out: U256::from(45u128 * WAD),
            kind: SwapDemandKind::SpendBucket,
            custody_domain: domain,
            checkpoint: CheckpointAttestation::NotSensitive,
        },
        a1,
        0,
    );
    cow_req.demands.push(TokenDemand {
        position_id: PositionId::new("cow_sell").ok(),
        token_in: a1,
        token_out: a0,
        amount_in: U256::from(50u128 * WAD),
        min_amount_out: U256::from(45u128 * WAD),
        kind: SwapDemandKind::SpendBucket,
        custody_domain: domain,
        checkpoint: CheckpointAttestation::NotSensitive,
    });
    cow_req.budget = SolveBudget::DETERMINISTIC;

    let cow_outcome = router
        .route(&snap, &cow_req)
        .expect("Stage-0 CoW over non-CP pools must succeed");
    assert!(
        !cow_outcome.best.cow_netting.is_empty(),
        "Stage-0 CoW netting MUST clear opposing flows using non-CP CurveNg/CLMM spot probing"
    );
    let cow_alloc_a = cow_outcome
        .best
        .position_allocations
        .first()
        .expect("cow alloc A");
    let cow_alloc_b = cow_outcome
        .best
        .position_allocations
        .get(1)
        .expect("cow alloc B");
    // Symmetric round-trip zero-fee geometric mid-price over CurveNg clears >= 99.99% of 50 WAD
    // (zero directional swap-fee bias!).
    let min_cleared = U256::from(49_999u128 * (WAD / 1_000));
    assert!(
        cow_alloc_a.cow_netted_in >= min_cleared && cow_alloc_b.cow_netted_in >= min_cleared,
        "symmetric CurveNg round-trip mid-price must clear >= 49.999 WAD on both sides, got A={}, B={}",
        cow_alloc_a.cow_netted_in,
        cow_alloc_b.cow_netted_in
    );

    // When CLMM (exact sqrt_price_x96 mid-price) is deepest, equal 50/50 opposing flows clear
    // 100% internally with ZERO external AMM legs!
    for bal in &mut snap.curve_ng.balances {
        *bal = U256Bytes::from(U256::from(1_000u128 * WAD));
    }
    let clmm_cow = router
        .route(&snap, &cow_req)
        .expect("Stage-0 CoW over CLMM sqrt_price_x96 must succeed");
    assert_eq!(
        clmm_cow.best.telemetry.solver_backend,
        Some(ConvexBackendUsed::CowOnlyZeroExternal),
        "exact CLMM sqrt_price_x96 1:1 mid-price must clear equal opposing flows with zero external AMM legs"
    );
}

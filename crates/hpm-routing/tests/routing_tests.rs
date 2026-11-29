//! Comprehensive unit, integration, adversarial, and `proptest` verification suite for
//! `hpm-routing` (`SPEC-06 §1, §5, §6, §7`).

#![expect(
    clippy::too_many_lines,
    reason = "integration tests construct self-contained multi-pool snapshots inline"
)]

use alloy_primitives::{Address, B256, U256};
use hpm_domain::{
    AlertSeverity, AnomalyAlert, AnomalyKind, AssetId, BlockRef, Chain, DiagCode, DualValuation,
    FrictionBreakdown, GasBreakdown, InefficiencyStatus, PlanId, PositionId, SCHEMA_VERSION,
    SimulationCertificate, SimulationReport, StateDiffSummary, TokenDeltaDto,
    ValuationCompleteness, ValuationOutcome,
};
use hpm_kernel::CheckpointAttestation;
use hpm_pool_state::{
    AddressBytes, CustodyKind, HookPolicy, PoolBitmaps, PoolFlags, PoolGraphCsr, PoolId,
    PoolKindTag, PoolLocator, PoolSnapshot, PoolSnapshotHeader, RangeU32, SolidlyCurveKind,
    SubgraphFilterFlags, TickWordCoverage, TokenFlags, TokenId, TokenMeta, U256Bytes, UniV4PoolKey,
    VaultPauseState,
};
use hpm_routing::num::{f64_fraction_to_weight, f64_to_u128_floor, u64_to_f64};
use hpm_routing::{
    CandidatePath, ConvexBackendUsed, ConvexRouter, ExternalQuoteOptIn,
    ExternalQuoteSimulationEvidence, ExternalQuoteSubmission, PathHop, PoolStateOverlay,
    ProtocolMask, RevmVerificationState, RouteRequest, RoutingError, RoutingScratchpad,
    SwapDirection, SwapRouter, TokenDemand, VerifiedExternalQuoteReceipt, aerov2_swap_exact_in,
    balancer_swap_exact_in, clmm_sqrt_ratio_at_tick, clmm_swap_exact_in,
    compare_local_vs_external_quote, compute_external_calldata_hash,
    convert_wei_fee_to_token_units_ceil, curve_ng_swap_exact_in, erc4626_swap_exact_in,
    extract_candidate_subgraph, filter_eligible_pools, net_same_token_flows, pendle_swap_exact_in,
    quantize_split_amounts_u256, replay_split_sequential, rerank_candidates_with_revm,
    solve_clarabel_conic, solve_dual_decomposition, univ2_swap_exact_in,
};
use proptest::prelude::{ProptestConfig, proptest};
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
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph =
        extract_candidate_subgraph(&snap, &eligible, TokenId(0), TokenId(1), 2, &mut scratch)
            .expect("subgraph");
    let conic = solve_clarabel_conic(&snap, &subgraph, trade_in, 150, &mut scratch)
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
    let dual = solve_dual_decomposition(&snap, &subgraph, trade_in)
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
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph =
        extract_candidate_subgraph(&snap, &eligible, TokenId(0), TokenId(1), 1, &mut scratch)
            .expect("subgraph");
    let conic = solve_clarabel_conic(&snap, &subgraph, U256::from(50 * WAD), 150, &mut scratch)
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
        2_000,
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
    let winner = rerank_candidates_with_revm(&mut res.finalists).expect("REVM rerank");
    assert_eq!(winner.rank, 1);
    assert_eq!(
        winner.revm_verified,
        RevmVerificationState::Verified {
            observed_net_out: f1_better,
            observed_gas_used: 150_000,
            observed_net_value_base: f1_better,
        }
    );

    // 2. External 1inch comparison gates (`M18` / `R2-M7`: sealed `VerifiedExternalQuoteReceipt`):
    let build_sim_report = |block_ref: BlockRef,
                            exec_id: B256,
                            outcome_digest: B256,
                            sender: Address,
                            recipient: Address,
                            debited_in: U256,
                            credited_out: U256,
                            gas_used: u64,
                            fee_wei: U256,
                            net_val_base: U256|
     -> SimulationReport {
        let cert = SimulationCertificate::new_authenticated(
            exec_id,
            block_ref,
            B256::repeat_byte(0x71),
            block_ref.timestamp.saturating_add(300),
            outcome_digest,
        );
        SimulationReport {
            schema_version: SCHEMA_VERSION.to_owned(),
            plan_id: PlanId(B256::repeat_byte(0x72)),
            bundle_id: 0,
            block_ref,
            success: true,
            revert_reason: None,
            token_deltas: vec![
                TokenDeltaDto {
                    account: sender,
                    asset: weth,
                    delta_raw_signed: format!("-{debited_in}"),
                    display: format!("-{debited_in} raw"),
                },
                TokenDeltaDto {
                    account: recipient,
                    asset: usdc,
                    delta_raw_signed: format!("+{credited_out}"),
                    display: format!("+{credited_out} raw"),
                },
            ],
            approval_deltas: Vec::new(),
            dual_valuation: DualValuation {
                base_currency: usdc,
                mark_outcome: ValuationOutcome::Valued,
                unwind_outcome: ValuationOutcome::Valued,
                onchain_mark_base: Some(net_val_base.to_string()),
                swap_realizable_base: Some(net_val_base.to_string()),
                joint_realizable_base: None,
                inefficiency_gap_base: Some("0".to_owned()),
                inefficiency_gap_bps: Some(0),
                friction_breakdown: FrictionBreakdown {
                    slippage_base: "0".to_owned(),
                    protocol_exit_fees_base: "0".to_owned(),
                    gas_cost_base: "0".to_owned(),
                    unexplained_leak_base: "0".to_owned(),
                },
                status: InefficiencyStatus::Nominal,
                completeness: ValuationCompleteness::Complete,
            },
            gas_breakdown: GasBreakdown {
                chain: block_ref.chain,
                tx_gas_used: gas_used,
                gas_limit: gas_used.saturating_mul(2),
                base_fee_wei: "50000000".to_owned(),
                priority_fee_wei: "0".to_owned(),
                effective_gas_price_wei: "50000000".to_owned(),
                execution_fee_wei: fee_wei.to_string(),
                l1_data_fee_wei: "0".to_owned(),
                operator_fee_wei: "0".to_owned(),
                total_native_fee_wei: fee_wei.to_string(),
                total_fee_base_raw: "0".to_owned(),
            },
            decoded_events: Vec::new(),
            state_diff_summary: StateDiffSummary {
                touched_accounts: 3,
                storage_writes: 2,
                emitted_logs: 2,
            },
            risk_alerts: Vec::new(),
            approval_digest: cert.approval_digest,
            certificate: Some(cert),
        }
    };

    let ext_target = synth_addr(0x1C);
    let ext_sender = synth_addr(0x2A);
    let ext_recipient = synth_addr(0x2B);
    let ext_calldata = [0x12u8, 0xaa, 0x3c, 0xaf, 0xde, 0xad, 0xbe, 0xef];
    let ext_calldata_hash = compute_external_calldata_hash(&ext_calldata);
    let ext_exec_id = B256::repeat_byte(0x61);
    let ext_outcome_digest = B256::repeat_byte(0x55);
    let ext_fee_wei = U256::from(240_000u64) * U256::from(50_000_000u64);
    let ext_gas_cost_usdc = convert_wei_fee_to_token_units_ceil(&snap, ext_fee_wei, TokenId(1))
        .expect("REVM wei fee conversion");
    assert!(ext_gas_cost_usdc > U256::ZERO);

    let mut ext = ExternalQuoteSubmission {
        source: SwapRouter::ExternalOneInchV6,
        snapshot_block_hash: block.hash,
        token_in: weth,
        token_out: usdc,
        amount_in: trade_in,
        target: ext_target,
        calldata_hash: ext_calldata_hash,
        quoted_gross_out: f1_better * U256::from(10u64), // wildly inflated provider quote!
        quoted_gas_units: 240_000,
        quote_latency_us: 180_000,
        block_delta: 0,
    };

    let ext_worse_out = f1_better - U256::from(500_000_000u64); // $500 worse on ~$140k (~35 bps)
    let report_worse = build_sim_report(
        block,
        ext_exec_id,
        ext_outcome_digest,
        ext_sender,
        ext_recipient,
        trade_in,
        ext_worse_out,
        240_000,
        ext_fee_wei,
        ext_worse_out.saturating_sub(ext_gas_cost_usdc),
    );
    let receipt =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_worse,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect("authenticated SimulationReport must mint sealed receipt");
    assert!(!receipt.receipt_digest().is_zero());
    assert_eq!(receipt.snapshot_block_hash(), block.hash);
    assert_eq!(receipt.quoted_target(), ext_target);
    assert_eq!(receipt.quoted_calldata_hash(), ext_calldata_hash);
    assert_eq!(receipt.sender(), ext_sender);
    assert_eq!(receipt.recipient(), ext_recipient);
    assert_eq!(receipt.input_token(), weth);
    assert_eq!(receipt.input_amount_debited(), trade_in);
    assert_eq!(receipt.output_token(), usdc);
    assert_eq!(receipt.output_amount_credited(), ext_worse_out);
    assert_eq!(receipt.revm_gas_used(), 240_000);
    assert_eq!(receipt.revm_total_native_fee_wei(), ext_fee_wei);
    assert_eq!(receipt.fee_in_output_units(), ext_gas_cost_usdc);
    assert_eq!(
        receipt.simulation_certificate_digest(),
        report_worse.approval_digest
    );

    // Disabled opt-in -> E4021!
    let err_disabled =
        compare_local_vs_external_quote(winner, &ext, Some(&receipt), ExternalQuoteOptIn::Disabled)
            .expect_err("disabled external quote MUST fail with E4021");
    assert_eq!(err_disabled.diag_code(), DiagCode::E4021);

    // Opt-in enabled, but NO bound REVM receipt (`None`) -> E7004 fail-closed!
    let err_unverified =
        compare_local_vs_external_quote(winner, &ext, None, ExternalQuoteOptIn::AllowedOneInchV6)
            .expect_err("missing REVM receipt MUST fail closed");
    assert_eq!(err_unverified.diag_code(), DiagCode::E7004);

    // R2-M7: Tampered certificate digest, zero outcome digest, reverted report, blocking alert,
    // wrong block pin, empty calldata, zero target/sender/recipient, zero gas, or call-attribution
    // mismatch (multi-call balance inflation!) MUST all fail closed at receipt minting (E7004)!
    let mut bad_cert_report = report_worse.clone();
    bad_cert_report.approval_digest = B256::repeat_byte(0x99);
    if let Some(cert) = bad_cert_report.certificate.as_mut() {
        cert.approval_digest = B256::repeat_byte(0x99);
    }
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &bad_cert_report,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect_err("forged certificate approval_digest MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    let report_zero_outcome = build_sim_report(
        block,
        ext_exec_id,
        B256::ZERO,
        ext_sender,
        ext_recipient,
        trade_in,
        ext_worse_out,
        240_000,
        ext_fee_wei,
        ext_worse_out,
    );
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_zero_outcome,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect_err("zero simulation_outcome_digest MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    let mut report_blocking_alert = report_worse.clone();
    report_blocking_alert.risk_alerts.push(AnomalyAlert {
        alert_id: "drain".to_owned(),
        severity: AlertSeverity::Critical,
        kind: AnomalyKind::RecipientMismatch {
            asset: usdc,
            expected_recipient: ext_recipient,
            actual_recipient: synth_addr(0xEE),
            amount_raw: ext_worse_out.to_string(),
        },
        summary: "recipient mismatch".to_owned(),
        blocks_approval: true,
    });
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_blocking_alert,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect_err("blocking risk alert MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    // Call-attributed output mismatch (e.g. extra unrelated bundle call inflated report delta) -> E7004!
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_worse,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out.saturating_sub(U256::from(1u64)),
        })
        .expect_err("single-call output attribution divergence MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    // Empty calldata, zero target, zero sender, or zero gas MUST fail closed (E7004)!
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_worse,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &[],
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect_err("empty calldata MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );
    assert_eq!(
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_worse,
            expected_execution_id: ext_exec_id,
            quoted_target: Address::ZERO,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect_err("zero target MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    // Understated zero gas fee on a non-zero gas local block MUST fail closed in comparator (E7004)!
    let report_zero_fee = build_sim_report(
        block,
        ext_exec_id,
        ext_outcome_digest,
        ext_sender,
        ext_recipient,
        trade_in,
        ext_worse_out,
        240_000,
        U256::ZERO,
        ext_worse_out,
    );
    let receipt_zero_fee =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_zero_fee,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect("zero-fee receipt builds on zero-fee report");
    assert_eq!(
        compare_local_vs_external_quote(
            winner,
            &ext,
            Some(&receipt_zero_fee),
            ExternalQuoteOptIn::AllowedOneInchV6,
        )
        .expect_err("zero external fee on non-zero gas local block MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    // Receipt minted for a different target or debited amount MUST fail closed against submission (E7004)!
    let receipt_other_target =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_worse,
            expected_execution_id: ext_exec_id,
            quoted_target: synth_addr(0xEE),
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect("other target receipt");
    assert_eq!(
        compare_local_vs_external_quote(
            winner,
            &ext,
            Some(&receipt_other_target),
            ExternalQuoteOptIn::AllowedOneInchV6,
        )
        .expect_err("mismatched receipt target MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    let report_wrong_debit = build_sim_report(
        block,
        ext_exec_id,
        ext_outcome_digest,
        ext_sender,
        ext_recipient,
        trade_in + U256::from(WAD),
        ext_worse_out,
        240_000,
        ext_fee_wei,
        ext_worse_out,
    );
    let receipt_wrong_debit =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_wrong_debit,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in + U256::from(WAD),
            call_attributed_output_credited: ext_worse_out,
        })
        .expect("wrong debit receipt");
    assert_eq!(
        compare_local_vs_external_quote(
            winner,
            &ext,
            Some(&receipt_wrong_debit),
            ExternalQuoteOptIn::AllowedOneInchV6,
        )
        .expect_err("mismatched receipt input_amount_debited MUST fail closed")
        .diag_code(),
        DiagCode::E7004
    );

    // Even with a 10x inflated `ext.quoted_gross_out`, Stage 5 uses STRICTLY `receipt.output_amount_credited()`:
    // LocalConvex beats external net of gas by ~35 bps -> LocalConvex wins with positive net_bps_delta!
    let cmp_local_wins = compare_local_vs_external_quote(
        winner,
        &ext,
        Some(&receipt),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect("verified comparison");
    assert_eq!(cmp_local_wins.selected_winner, SwapRouter::LocalConvex);
    assert_eq!(cmp_local_wins.external_gross_out, ext_worse_out);
    assert_eq!(cmp_local_wins.external_receipt, receipt);
    assert!(
        cmp_local_wins.net_bps_delta > 0,
        "expected positive bps advantage, got {}",
        cmp_local_wins.net_bps_delta
    );

    // Sealed REVM receipt beating local by ~50 bps -> ExternalOneInchV6 wins with negative net_bps_delta!
    let ext_better_out = f1_better + U256::from(800_000_000u64);
    let ext_better_fee_wei = U256::from(180_000u64) * U256::from(50_000_000u64);
    let report_better = build_sim_report(
        block,
        ext_exec_id,
        B256::repeat_byte(0x56),
        ext_sender,
        ext_recipient,
        trade_in,
        ext_better_out,
        180_000,
        ext_better_fee_wei,
        ext_better_out.saturating_sub(ext_gas_cost_usdc),
    );
    let receipt_better =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_better,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: weth,
            output_token: usdc,
            call_attributed_input_debited: trade_in,
            call_attributed_output_credited: ext_better_out,
        })
        .expect("better authenticated receipt");
    ext.quoted_gross_out = ext_better_out;
    let cmp_ext_wins = compare_local_vs_external_quote(
        winner,
        &ext,
        Some(&receipt_better),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect("verified external winner");
    assert_eq!(cmp_ext_wins.selected_winner, SwapRouter::ExternalOneInchV6);
    assert_eq!(cmp_ext_wins.external_receipt, receipt_better);
    assert!(
        cmp_ext_wins.net_bps_delta < 0,
        "expected negative bps delta when external wins, got {}",
        cmp_ext_wins.net_bps_delta
    );

    // Mismatched snapshot block hash MUST fail closed (preventing torn-read comparison!).
    ext.snapshot_block_hash = B256::repeat_byte(0xFF);
    let err_pin = compare_local_vs_external_quote(
        winner,
        &ext,
        Some(&receipt_better),
        ExternalQuoteOptIn::AllowedOneInchV6,
    )
    .expect_err("mismatched snapshot_block_hash must fail closed");
    assert_eq!(err_pin.diag_code(), DiagCode::E3020);

    // Major 1 regression: mismatched token_in, token_out, or inflated amount_in MUST fail closed!
    ext.snapshot_block_hash = block.hash;
    ext.amount_in = trade_in + U256::from(1u64);
    assert!(
        matches!(
            compare_local_vs_external_quote(
                winner,
                &ext,
                Some(&receipt_better),
                ExternalQuoteOptIn::AllowedOneInchV6
            ),
            Err(RoutingError::InvalidRequest(_))
        ),
        "mismatched external amount_in MUST fail closed"
    );

    ext.amount_in = trade_in;
    ext.token_out = AssetId::erc20(Chain::Base, synth_addr(0x77));
    assert!(
        matches!(
            compare_local_vs_external_quote(
                winner,
                &ext,
                Some(&receipt_better),
                ExternalQuoteOptIn::AllowedOneInchV6
            ),
            Err(RoutingError::InvalidRequest(_))
        ),
        "mismatched external token_out MUST fail closed"
    );

    ext.token_out = usdc;
    ext.token_in = AssetId::erc20(Chain::Base, synth_addr(0x78));
    assert!(
        matches!(
            compare_local_vs_external_quote(
                winner,
                &ext,
                Some(&receipt_better),
                ExternalQuoteOptIn::AllowedOneInchV6
            ),
            Err(RoutingError::InvalidRequest(_))
        ),
        "mismatched external token_in MUST fail closed"
    );

    // Multi-pair local plan MUST be rejected from single-pair external comparison.
    let mut multi_local = winner.clone();
    multi_local.plan.net_in_by_token.push((
        AssetId::erc20(Chain::Base, synth_addr(0x79)),
        U256::from(1u64),
    ));
    ext.token_in = weth;
    assert!(
        matches!(
            compare_local_vs_external_quote(
                &multi_local,
                &ext,
                Some(&receipt_better),
                ExternalQuoteOptIn::AllowedOneInchV6
            ),
            Err(RoutingError::InvalidRequest(_))
        ),
        "multi-pair local plan MUST fail closed against single-pair external quote"
    );

    // Native ETH single-call attribution parity (separating tx gas fee from swap input/output):
    let native_eth = AssetId::native(Chain::Base);
    let eth_in = U256::from(WAD);
    let mut report_native_in = report_worse.clone();
    report_native_in.token_deltas = vec![
        TokenDeltaDto {
            account: ext_sender,
            asset: native_eth,
            delta_raw_signed: format!("-{}", eth_in + ext_fee_wei),
            display: "native debit + gas".to_owned(),
        },
        TokenDeltaDto {
            account: ext_recipient,
            asset: usdc,
            delta_raw_signed: format!("+{ext_worse_out}"),
            display: "usdc out".to_owned(),
        },
    ];
    let receipt_native_in =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_native_in,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_recipient,
            input_token: native_eth,
            output_token: usdc,
            call_attributed_input_debited: eth_in,
            call_attributed_output_credited: ext_worse_out,
        })
        .expect("native ETH input debit must strip total_native_fee_wei cleanly");
    assert_eq!(receipt_native_in.input_amount_debited(), eth_in);

    let eth_out = U256::from(2 * WAD);
    let mut report_native_out_self = report_worse;
    report_native_out_self.token_deltas = vec![
        TokenDeltaDto {
            account: ext_sender,
            asset: usdc,
            delta_raw_signed: format!("-{ext_worse_out}"),
            display: "usdc in".to_owned(),
        },
        TokenDeltaDto {
            account: ext_sender,
            asset: native_eth,
            delta_raw_signed: format!("+{}", eth_out - ext_fee_wei),
            display: "native out minus gas".to_owned(),
        },
    ];
    let receipt_native_out_self =
        VerifiedExternalQuoteReceipt::from_verified_simulation(ExternalQuoteSimulationEvidence {
            snapshot: &snap,
            report: &report_native_out_self,
            expected_execution_id: ext_exec_id,
            quoted_target: ext_target,
            quoted_calldata: &ext_calldata,
            sender: ext_sender,
            recipient: ext_sender,
            input_token: usdc,
            output_token: native_eth,
            call_attributed_input_debited: ext_worse_out,
            call_attributed_output_credited: eth_out,
        })
        .expect("self-recipient native ETH output must add back total_native_fee_wei cleanly");
    assert_eq!(receipt_native_out_self.output_amount_credited(), eth_out);
    assert_eq!(receipt_native_out_self.fee_in_output_units(), ext_fee_wei);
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

    // 3. Target output token has base_price_hint_e18 == 0 and no direct native pool -> InvalidSnapshot!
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
        matches!(err_zero_hint, RoutingError::InvalidSnapshot(_)),
        "expected InvalidSnapshot, got {err_zero_hint:?}"
    );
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
            custody_domain: domain,
            checkpoint: CheckpointAttestation::NotSensitive,
        },
    ];

    let cow = hpm_routing::run_cow_netting(&snap, &demands).expect("AeroV2 Stable CoW netting");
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
    );
    let mut scratch = RoutingScratchpad::new();
    let subgraph =
        extract_candidate_subgraph(&snap, &eligible, TokenId(0), TokenId(1), 3, &mut scratch)
            .expect("subgraph");
    let conic = solve_clarabel_conic(&snap, &subgraph, U256::from(80 * WAD), 150, &mut scratch)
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

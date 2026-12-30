//! Reproducible 2-vCPU Criterion benchmark for `hpm-flow`:
//! 250-position multi-chain DAG planning + all 5 optimization passes + dual-strategy async
//! boundary splitting (`FLOW-001` SLO target: `< 50 ms`), plus a single-borrow scaling case.

use std::hint::black_box;

use alloy_primitives::{Address, B256, address};
use bytes::Bytes;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Availability, BatchId, Chain, DependencyKind, ExecutionTarget,
    FlowNodeKind, GraphIdx, NodeStateDto, PositionId, ProtocolId, SnapshotId, Stage,
};
use hpm_execution_ir::{AccessMode, CustodyDomain, ResourceAccess, ResourceKey};
use hpm_flow::{
    AmountResolution, CheckpointSensitivity, EntitlementClass, FlowDagArena, FlowDirection,
    FlowGraphEdge, FlowNodePayload, FlowPlanner, FlowPlannerConfig, FlowVertex,
    IntermediateYieldRequirement, MakinaLockStatus, PreAsyncSafetyFlags, SwapMergePolicy,
};
use smallvec::smallvec;

const OWNER: Address = address!("1111111111111111111111111111111111111111");
const ALT_OWNER: Address = address!("2222222222222222222222222222222222222222");
const EXECUTOR: Address = address!("3333333333333333333333333333333333333333");
const ROUTER: Address = address!("4444444444444444444444444444444444444444");
const BASE_USDC_ADDR: Address = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const BASE_WETH_ADDR: Address = address!("4200000000000000000000000000000000000006");
const MAINNET_WETH_ADDR: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");

fn make_bench_vertex(
    label: String,
    kind: FlowNodeKind,
    chain: Chain,
    pos_id: Option<PositionId>,
    sender: Address,
    safety: PreAsyncSafetyFlags,
    payload: FlowNodePayload,
) -> FlowVertex {
    let is_read = kind == FlowNodeKind::OffchainRead;
    FlowVertex {
        idx: GraphIdx(0),
        label,
        kind,
        chain,
        position_id: pos_id,
        pool_id: None,
        target: ExecutionTarget::Weiroll,
        sender,
        executor: EXECUTOR,
        wave: 0,
        batch_id: None,
        bundle_id: None,
        produced_boundary: None,
        required_boundaries: smallvec![],
        stage: if is_read {
            Stage::Snapshot
        } else {
            Stage::Transaction
        },
        availability: if is_read {
            Availability::Snapshot(SnapshotId(B256::repeat_byte(0x01)))
        } else {
            Availability::InTx(BatchId(0))
        },
        state: NodeStateDto::Ready,
        custody: Some(CustodyDomain {
            chain,
            owner: OWNER,
            scope_tag: "treasury".to_owned(),
        }),
        resources: smallvec![],
        entitlements: smallvec![],
        token_in: smallvec![],
        token_out: smallvec![],
        min_amount_out: None,
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: safety,
        payload,
        source_span: None,
    }
}

fn push_bench_bridges(
    arena: &mut FlowDagArena,
    mainnet_weth: AssetId,
    base_weth: AssetId,
) -> GraphIdx {
    let fwd = make_bench_vertex(
        "bridge_eth_base".to_owned(),
        FlowNodeKind::Bridge,
        Chain::EthereumMainnet,
        PositionId::new("bridge_fwd").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "WETH".to_owned(),
            asset_in: mainnet_weth,
            asset_out: base_weth,
            amount: 50_000,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount: 49_800,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    );
    let rev = make_bench_vertex(
        "bridge_base_eth".to_owned(),
        FlowNodeKind::Bridge,
        Chain::Base,
        PositionId::new("bridge_rev").ok(),
        OWNER,
        PreAsyncSafetyFlags::default(),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::Base,
            dest_chain: Chain::EthereumMainnet,
            asset_family: "WETH".to_owned(),
            asset_in: base_weth,
            asset_out: mainnet_weth,
            amount: 20_000,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount: 19_900,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    );
    let fwd_idx = arena.push_vertex(fwd).unwrap_or(GraphIdx(0));
    let _ = arena.push_vertex(rev);
    fwd_idx
}

#[derive(Clone, Copy)]
struct BenchSliceCtx {
    idx: u32,
    chain: Chain,
    sender: Address,
    safety: PreAsyncSafetyFlags,
    base_usdc: AssetId,
    base_weth: AssetId,
    mainnet_weth: AssetId,
}

fn push_position_flow_and_swap(
    arena: &mut FlowDagArena,
    ctx: BenchSliceCtx,
    pos_id: Option<PositionId>,
) -> (GraphIdx, GraphIdx) {
    let (asset, swap_out) = if ctx.chain == Chain::EthereumMainnet {
        (ctx.mainnet_weth, AssetId::native(Chain::EthereumMainnet))
    } else {
        (ctx.base_usdc, ctx.base_weth)
    };
    let (flow_kind, dir) = if ctx.idx.is_multiple_of(2) {
        (FlowNodeKind::Withdraw, FlowDirection::Supply)
    } else {
        (FlowNodeKind::Deposit, FlowDirection::Demand)
    };
    let flow_idx = arena
        .push_vertex(make_bench_vertex(
            format!("flow_{}", ctx.idx),
            flow_kind,
            ctx.chain,
            pos_id.clone(),
            ctx.sender,
            ctx.safety,
            FlowNodePayload::TokenObligation {
                asset,
                direction: dir,
                amount: 2_000,
                min_child_output: 1_950,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))
        .unwrap_or(GraphIdx(0));
    let swap_idx = arena
        .push_vertex(make_bench_vertex(
            format!("swap_{}", ctx.idx),
            FlowNodeKind::ConvexSwap,
            ctx.chain,
            pos_id,
            ctx.sender,
            ctx.safety,
            FlowNodePayload::SwapLeg {
                asset_in: asset,
                asset_out: swap_out,
                amount_in: 500,
                expected_out: 495,
                min_amount_out: 490,
                exact_min_amount_out: None,
                max_slippage_bps: 30,
                isolated_gas_units: 140_000,
            },
        ))
        .unwrap_or(GraphIdx(0));
    (flow_idx, swap_idx)
}

fn push_position_slice(
    arena: &mut FlowDagArena,
    idx: u32,
    bridge_fwd: GraphIdx,
    base_usdc: AssetId,
    base_weth: AssetId,
    mainnet_weth: AssetId,
) {
    let pos_id = PositionId::new(format!("pos_{idx}")).ok();
    let chain = if idx < 125 {
        Chain::EthereumMainnet
    } else {
        Chain::Base
    };
    let sender = if idx >= 200 { ALT_OWNER } else { OWNER };
    let safety = if idx >= 200 {
        PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS)
    } else {
        PreAsyncSafetyFlags::default()
    };
    let ctx = BenchSliceCtx {
        idx,
        chain,
        sender,
        safety,
        base_usdc,
        base_weth,
        mainnet_weth,
    };

    let read_idx = arena
        .push_vertex(make_bench_vertex(
            format!("read_{idx}"),
            FlowNodeKind::OffchainRead,
            chain,
            pos_id.clone(),
            sender,
            safety,
            FlowNodePayload::OffchainRead {
                snapshot_id: B256::repeat_byte(0x01),
                target: ROUTER,
                selector: [0x11, 0x22, 0x33, 0x44],
                encoded_args: Bytes::new(),
            },
        ))
        .unwrap_or(GraphIdx(0));

    let mut app_v = make_bench_vertex(
        format!("approve_{idx}"),
        FlowNodeKind::Update,
        chain,
        pos_id.clone(),
        sender,
        safety,
        FlowNodePayload::Approval {
            token: BASE_USDC_ADDR,
            spender: ROUTER,
            amount: 1_000,
            requires_zero_reset: false,
        },
    );
    app_v.resources.push(ResourceAccess {
        key: ResourceKey::Allowance {
            chain,
            owner: OWNER,
            token: BASE_USDC_ADDR,
            spender: ROUTER,
        },
        mode: AccessMode::Write,
    });
    let app_idx = arena.push_vertex(app_v).unwrap_or(GraphIdx(0));
    let (flow_idx, swap_idx) = push_position_flow_and_swap(arena, ctx, pos_id);

    for (from, to, kind) in [
        (read_idx, app_idx, DependencyKind::SnapshotGuard),
        (app_idx, flow_idx, DependencyKind::ResourceOrder),
        (flow_idx, swap_idx, DependencyKind::TokenFlow),
    ] {
        let _ = arena.push_edge(FlowGraphEdge {
            from,
            to,
            kind,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        });
    }
    if (125..160).contains(&idx) {
        let _ = arena.push_edge(FlowGraphEdge {
            from: bridge_fwd,
            to: flow_idx,
            kind: DependencyKind::AsyncBridgeArrival,
            asset: Some(base_weth),
            amount_raw: Some(100),
            base_value_raw: None,
        });
    }
}

fn build_250_position_multichain_dag() -> FlowDagArena {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let base_weth = AssetId::erc20(Chain::Base, BASE_WETH_ADDR);
    let mainnet_weth = AssetId::erc20(Chain::EthereumMainnet, MAINNET_WETH_ADDR);

    let mut arena = FlowDagArena::with_capacity(1_100, 1_100);
    let bridge_fwd = push_bench_bridges(&mut arena, mainnet_weth, base_weth);
    for i in 0u32..250 {
        push_position_slice(
            &mut arena,
            i,
            bridge_fwd,
            base_usdc,
            base_weth,
            mainnet_weth,
        );
    }
    arena
}

fn bench_flow_plan_250_positions(c: &mut Criterion) {
    let base_usdc = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let template = build_250_position_multichain_dag();

    let mut group = c.benchmark_group("hpm_flow/250_positions");
    let mut cfg_par = FlowPlannerConfig::new(base_usdc);
    cfg_par.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
    cfg_par.reserved_native_gas_wei.insert(
        (Chain::Base, ALT_OWNER),
        hpm_flow::DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI,
    );
    cfg_par.observed_balances.insert(
        (Chain::Base, ALT_OWNER, AssetId::native(Chain::Base)),
        hpm_flow::DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(500),
    );
    cfg_par
        .observed_balances
        .insert((Chain::Base, OWNER, base_usdc), 1_000_000_000);
    let planner_par = FlowPlanner::new(cfg_par);
    group.bench_function("parallel_pre_async_5_passes", |b| {
        b.iter(|| planner_par.plan(black_box(template.clone()), Vec::new()));
    });
    group.bench_function("parallel_pre_async_5_passes_pure_plan", |b| {
        b.iter_batched(
            || template.clone(),
            |arena| black_box(planner_par.plan(black_box(arena), Vec::new())),
            BatchSize::LargeInput,
        );
    });

    let mut cfg_seq = FlowPlannerConfig::new(base_usdc);
    cfg_seq.async_strategy = AsyncExecutionStrategy::SequentialSourceFirst;
    cfg_seq.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
    let planner_seq = FlowPlanner::new(cfg_seq);
    group.bench_function("sequential_source_first_5_passes", |b| {
        b.iter(|| planner_seq.plan(black_box(template.clone()), Vec::new()));
    });
    group.bench_function("sequential_source_first_5_passes_pure_plan", |b| {
        b.iter_batched(
            || template.clone(),
            |arena| black_box(planner_seq.plan(black_box(arena), Vec::new())),
            BatchSize::LargeInput,
        );
    });
    group.finish();
}

/// Ordered deposits and a separate borrow share a risk account. Pass 4 must preserve
/// every deposit-to-borrow edge in source order, even when later edges imply earlier ones.
fn bench_single_borrow(c: &mut Criterion) {
    let asset = AssetId::erc20(Chain::Base, BASE_USDC_ADDR);
    let planner = FlowPlanner::new(FlowPlannerConfig::new(asset));
    let mut group = c.benchmark_group("hpm_flow/single_borrow");
    group.sample_size(10);
    for n in [4, 250, 8_000, 16_000] {
        let mut template = FlowDagArena::new();
        for i in 0..=n {
            let kind = if i == n {
                FlowNodeKind::Borrow
            } else {
                FlowNodeKind::Deposit
            };
            let mut vertex = make_bench_vertex(
                format!("lend_{i}"),
                kind,
                Chain::Base,
                PositionId::new(format!("pos_{i}")).ok(),
                OWNER,
                PreAsyncSafetyFlags::default(),
                FlowNodePayload::LendingAction {
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                    asset,
                    amount: 100,
                },
            );
            vertex.resources.push(ResourceAccess {
                key: ResourceKey::ProtocolRiskAccount {
                    chain: Chain::Base,
                    owner: OWNER,
                    protocol: ProtocolId::AaveV3,
                    market: B256::ZERO,
                },
                mode: AccessMode::Write,
            });
            assert_eq!(template.push_vertex(vertex), Ok(GraphIdx(i)), "vertex {i}");
        }
        for i in 1..n {
            let edge = FlowGraphEdge {
                from: GraphIdx(i - 1),
                to: GraphIdx(i),
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            };
            assert!(template.push_edge(edge).is_ok(), "deposit edge {i}");
        }
        let expected_edges = template.edge_count() + template.node_count() - 1;
        assert!(
            planner
                .plan(template.clone(), Vec::new())
                .is_ok_and(|plan| {
                    plan.ready_for_simulation && plan.arena.edge_count() == expected_edges
                }),
            "expected one edge from each of {n} deposits to the borrow"
        );
        group.bench_function(n.to_string(), |b| {
            b.iter_batched(
                || template.clone(),
                |arena| black_box(planner.plan(black_box(arena), Vec::new())),
                BatchSize::PerIteration,
            );
        });
    }
    group.finish();
}

criterion_group!(benches, bench_flow_plan_250_positions, bench_single_borrow);
criterion_main!(benches);

//! Comprehensive unit, security (`FC-06`, `FLOW-001`, `FLOW-002`), dual-async-strategy,
//! 250-position scale, and property tests for `hpm-flow`.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Availability, BatchId, Chain, DependencyKind, DiagCode,
    ExecutionTarget, FlowNodeKind, GraphIdx, Known, NodeStateDto, PositionId, ProtocolId,
    SCHEMA_VERSION, SnapshotId, Stage, TokenAmountDto, UnavailableReason, UnixMs,
};
use hpm_execution_ir::{AccessMode, CustodyDomain, ResourceAccess, ResourceKey};
use hpm_flow::{
    CheckpointSensitivity, DesiredPositionSpec, EntitlementClass, FlowDagArena, FlowDirection,
    FlowGraphEdge, FlowGraphError, FlowNodePayload, FlowPlanner, FlowPlannerConfig, FlowVertex,
    IntermediateYieldRequirement, MAINNET_USDT_ADDRESS, MakinaLockStatus, ObservedPositionState,
    PositionChangeKind, PreAsyncSafetyFlags, SwapGroupQuote, SwapMergePolicy, WaveAdmissionOutcome,
    reconcile_positions, validate_rewrite_witness,
};
use proptest::prelude::{ProptestConfig, any, proptest};
use smallvec::smallvec;

const OWNER: Address = address!("1111111111111111111111111111111111111111");
const OTHER_OWNER: Address = address!("2222222222222222222222222222222222222222");
const EXECUTOR: Address = address!("3333333333333333333333333333333333333333");
const ROUTER: Address = address!("4444444444444444444444444444444444444444");
const GAUGE: Address = address!("5555555555555555555555555555555555555555");
const VAULT: Address = address!("6666666666666666666666666666666666666666");

const fn base_usdc() -> AssetId {
    AssetId::erc20(
        Chain::Base,
        address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
    )
}

const fn base_weth() -> AssetId {
    AssetId::erc20(
        Chain::Base,
        address!("4200000000000000000000000000000000000006"),
    )
}

const fn mainnet_weth() -> AssetId {
    AssetId::erc20(
        Chain::EthereumMainnet,
        address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
    )
}

fn make_vertex(
    label: &str,
    kind: FlowNodeKind,
    chain: Chain,
    pos: Option<&str>,
    payload: FlowNodePayload,
) -> FlowVertex {
    let is_read = kind == FlowNodeKind::OffchainRead;
    FlowVertex {
        idx: GraphIdx(0),
        label: label.to_owned(),
        kind,
        chain,
        position_id: pos.and_then(|p| PositionId::new(p).ok()),
        target: ExecutionTarget::Weiroll,
        sender: OWNER,
        executor: EXECUTOR,
        wave: 0,
        bundle_id: None,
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
        makina_lock: MakinaLockStatus::Unlocked,
        pre_async_safety: PreAsyncSafetyFlags::default(),
        payload,
        source_span: None,
    }
}

fn desired_spec(id: PositionId, target: u64, hyst: u64, hash_byte: u8) -> DesiredPositionSpec {
    DesiredPositionSpec {
        position_id: id,
        chain: Chain::Base,
        protocol: ProtocolId::AaveV3,
        asset: base_usdc(),
        target_amount: U256::from(target),
        hysteresis_amount: U256::from(hyst),
        params_hash: B256::repeat_byte(hash_byte),
    }
}

#[test]
fn terraform_reconciliation_classifies_all_changes_and_blocks_unavailable_oracle() {
    let desired = vec![
        desired_spec(PositionId::new("pos_create").unwrap(), 10_000, 100, 0x01),
        desired_spec(PositionId::new("pos_noop").unwrap(), 10_050, 100, 0x02),
        desired_spec(PositionId::new("pos_update").unwrap(), 10_000, 100, 0xFF),
        desired_spec(PositionId::new("pos_destroy").unwrap(), 0, 0, 0x00),
        desired_spec(PositionId::new("pos_unavailable").unwrap(), 5_000, 0, 0x00),
        desired_spec(PositionId::new("pos_too_stale").unwrap(), 5_000, 0, 0x00),
    ];
    let observed = vec![
        ObservedPositionState {
            position_id: PositionId::new("pos_noop").unwrap(),
            observed_amount: Known::Known(U256::from(10_000u64)),
            params_hash: B256::repeat_byte(0x02),
        },
        ObservedPositionState {
            position_id: PositionId::new("pos_update").unwrap(),
            observed_amount: Known::Known(U256::from(10_000u64)),
            params_hash: B256::repeat_byte(0x11),
        },
        ObservedPositionState {
            position_id: PositionId::new("pos_destroy").unwrap(),
            observed_amount: Known::Known(U256::from(8_000u64)),
            params_hash: B256::ZERO,
        },
        ObservedPositionState {
            position_id: PositionId::new("pos_unavailable").unwrap(),
            observed_amount: Known::Unavailable(UnavailableReason::RpcTimeout),
            params_hash: B256::ZERO,
        },
        ObservedPositionState {
            position_id: PositionId::new("pos_too_stale").unwrap(),
            observed_amount: Known::Stale {
                value: U256::from(1_000u64),
                observed_at: UnixMs(1_700_000_000_000),
                older_than_blocks: 12,
            },
            params_hash: B256::ZERO,
        },
    ];

    let report = reconcile_positions(&desired, &observed, 3);
    assert_eq!(report.diffs.len(), 4);
    assert_eq!(
        report.diffs.first().map(|d| d.change),
        Some(PositionChangeKind::Create)
    );
    assert_eq!(
        report.diffs.get(1).map(|d| d.change),
        Some(PositionChangeKind::NoOp)
    );
    assert_eq!(
        report.diffs.get(2).map(|d| d.change),
        Some(PositionChangeKind::UpdateInPlace)
    );
    assert_eq!(
        report.diffs.get(3).map(|d| d.change),
        Some(PositionChangeKind::Destroy)
    );
    assert_eq!(report.diagnostics.len(), 2);
    assert!(report.diagnostics.iter().all(|d| d.code == DiagCode::E6001));
}

#[test]
fn pass1_read_pooling_respects_intervening_writes() {
    let mut arena = FlowDagArena::new();
    let payload = FlowNodePayload::OffchainRead {
        snapshot_id: B256::repeat_byte(0x77),
        target: MAINNET_USDT_ADDRESS,
        selector: [0x70, 0xa0, 0x82, 0x31],
        encoded_args: Bytes::from_static(&[1, 2, 3, 4]),
    };

    let r0 = arena
        .push_vertex(make_vertex(
            "r0",
            FlowNodeKind::OffchainRead,
            Chain::EthereumMainnet,
            Some("p1"),
            payload.clone(),
        ))
        .unwrap();
    let r1 = arena
        .push_vertex(make_vertex(
            "r1",
            FlowNodeKind::OffchainRead,
            Chain::EthereumMainnet,
            Some("p2"),
            payload.clone(),
        ))
        .unwrap();
    let w_mid = arena
        .push_vertex(make_vertex(
            "mid_write",
            FlowNodeKind::Update,
            Chain::EthereumMainnet,
            Some("p3"),
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let r2 = arena
        .push_vertex(make_vertex(
            "r2_after_write",
            FlowNodeKind::OffchainRead,
            Chain::EthereumMainnet,
            Some("p3"),
            payload,
        ))
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: r0,
            to: w_mid,
            kind: DependencyKind::SnapshotGuard,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: w_mid,
            to: r2,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.response.optimization_summary.pooled_reads_count, 1);
    assert_eq!(
        out.arena.get(r1).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert_eq!(
        out.arena.get(r2).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
}

#[test]
fn pass1_coalesces_exact_approvals_and_flags_usdt() {
    let mut arena = FlowDagArena::new();
    let mut a0 = make_vertex(
        "approve_usdt_0",
        FlowNodeKind::Update,
        Chain::EthereumMainnet,
        Some("p1"),
        FlowNodePayload::Approval {
            token: MAINNET_USDT_ADDRESS,
            spender: ROUTER,
            amount: 100_000,
            requires_zero_reset: false,
        },
    );
    a0.token_in.push(TokenAmountDto {
        asset: AssetId::erc20(Chain::EthereumMainnet, MAINNET_USDT_ADDRESS),
        amount_raw: "100000".to_owned(),
        display: "100000 USDT".to_owned(),
    });
    let a0_idx = arena.push_vertex(a0).unwrap();
    let a1_idx = arena
        .push_vertex(make_vertex(
            "approve_usdt_1",
            FlowNodeKind::Update,
            Chain::EthereumMainnet,
            Some("p2"),
            FlowNodePayload::Approval {
                token: MAINNET_USDT_ADDRESS,
                spender: ROUTER,
                amount: 250_000,
                requires_zero_reset: false,
            },
        ))
        .unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(
        out.response.optimization_summary.coalesced_approvals_count,
        1
    );
    assert_eq!(
        out.arena.get(a1_idx).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert!(matches!(
        out.arena.get(a0_idx).map(|n| &n.payload),
        Some(FlowNodePayload::Approval {
            amount: 350_000,
            requires_zero_reset: true,
            ..
        })
    ));
    assert!(out.zero_reset_approvals.contains(&(
        Chain::EthereumMainnet,
        MAINNET_USDT_ADDRESS,
        ROUTER
    )));
}

#[test]
fn pass1_pools_unlocked_claims_and_preserves_makina_locked_leaf() {
    let mut arena = FlowDagArena::new();
    let claim_payload = FlowNodePayload::GaugeClaim {
        protocol: ProtocolId::AerodromeV2,
        gauge: GAUGE,
        reward_asset: base_usdc(),
    };
    let c0 = arena
        .push_vertex(make_vertex(
            "c0",
            FlowNodeKind::Claim,
            Chain::Base,
            Some("p1"),
            claim_payload.clone(),
        ))
        .unwrap();
    let c1 = arena
        .push_vertex(make_vertex(
            "c1",
            FlowNodeKind::Claim,
            Chain::Base,
            Some("p2"),
            claim_payload.clone(),
        ))
        .unwrap();
    let mut c_locked = make_vertex(
        "c_locked",
        FlowNodeKind::Claim,
        Chain::Base,
        Some("p3"),
        claim_payload,
    );
    c_locked.makina_lock = MakinaLockStatus::LockedInApprovedLeaf;
    let c_locked_idx = arena.push_vertex(c_locked).unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.pooled_claims_count, 1);
    assert_eq!(
        out.arena.get(c0).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
    assert_eq!(
        out.arena.get(c1).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert_eq!(
        out.arena.get(c_locked_idx).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
}

#[test]
fn pass2_netting_validates_rewrite_witness_and_respects_custody_domain() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();
    let sup_ok = arena
        .push_vertex(make_vertex(
            "pos_a_sup",
            FlowNodeKind::Withdraw,
            Chain::Base,
            Some("pos_a"),
            FlowNodePayload::TokenObligation {
                asset: usdc,
                direction: FlowDirection::Supply,
                amount: 50_000,
                min_child_output: 49_500,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))
        .unwrap();
    let dem_ok = arena
        .push_vertex(make_vertex(
            "pos_b_dem",
            FlowNodeKind::Deposit,
            Chain::Base,
            Some("pos_b"),
            FlowNodePayload::TokenObligation {
                asset: usdc,
                direction: FlowDirection::Demand,
                amount: 35_000,
                min_child_output: 35_000,
                entitlement: EntitlementClass::FungibleWallet,
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))
        .unwrap();
    let mut cross_owner = make_vertex(
        "other_dem",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("pos_other"),
        FlowNodePayload::TokenObligation {
            asset: usdc,
            direction: FlowDirection::Demand,
            amount: 15_000,
            min_child_output: 15_000,
            entitlement: EntitlementClass::FungibleWallet,
            checkpoint: CheckpointSensitivity::Insensitive,
        },
    );
    cross_owner.custody = Some(CustodyDomain {
        chain: Chain::Base,
        owner: OTHER_OWNER,
        scope_tag: "treasury".to_owned(),
    });
    let _ = arena.push_vertex(cross_owner).unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.response.optimization_summary.netted_flows.len(), 1);
    assert_eq!(
        out.response
            .optimization_summary
            .netted_flows
            .first()
            .map(|r| r.netted_amount_raw.as_str()),
        Some("35000")
    );
    assert!(matches!(
        out.arena.get(sup_ok).map(|n| &n.payload),
        Some(FlowNodePayload::TokenObligation { amount: 15_000, .. })
    ));
    assert!(matches!(
        out.arena.get(dem_ok).map(|n| &n.payload),
        Some(FlowNodePayload::TokenObligation { amount: 0, .. })
    ));

    let witness = out.rewrite_witnesses.first().unwrap();
    assert!(validate_rewrite_witness(witness).is_ok());
    let mut bad = witness.clone();
    bad.child_outputs = vec![49_499, 35_000];
    bad.witness_digest = bad.compute_digest();
    assert!(matches!(
        validate_rewrite_witness(&bad),
        Err(FlowGraphError::RewriteWitnessRejected { .. })
    ));
}

#[test]
fn pass2_fc06_blocks_checkpointed_and_distinct_share_minima_netting() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();
    for (name, kind, dir) in [
        ("chk_sup", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("chk_dem", FlowNodeKind::Deposit, FlowDirection::Demand),
    ] {
        let _ = arena
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 20_000,
                    min_child_output: 20_000,
                    entitlement: EntitlementClass::RewardCheckpointed {
                        gauge: GAUGE,
                        checkpoint_id: 42,
                    },
                    checkpoint: CheckpointSensitivity::RequiresOnchainCheckpoint {
                        checkpoint_tag: B256::repeat_byte(0xAA),
                    },
                },
            ))
            .unwrap();
    }
    for (name, kind, dir, min_out) in [
        (
            "v_sup",
            FlowNodeKind::Withdraw,
            FlowDirection::Supply,
            9_900,
        ),
        ("v_dem", FlowNodeKind::Deposit, FlowDirection::Demand, 9_950),
    ] {
        let _ = arena
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 10_000,
                    min_child_output: min_out,
                    entitlement: EntitlementClass::VaultShare { vault: VAULT },
                    checkpoint: CheckpointSensitivity::Insensitive,
                },
            ))
            .unwrap();
    }
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.response.optimization_summary.netted_flows.len(), 0);
}

#[test]
fn pass2_netting_allows_checkpointed_flows_with_explicit_preserving_witness() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();
    for (name, kind, dir) in [
        ("chk_sup", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("chk_dem", FlowNodeKind::Deposit, FlowDirection::Demand),
    ] {
        let _ = arena
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 25_000,
                    min_child_output: 25_000,
                    entitlement: EntitlementClass::RewardCheckpointed {
                        gauge: GAUGE,
                        checkpoint_id: 9,
                    },
                    checkpoint: CheckpointSensitivity::PreservedByWitness {
                        proof_digest: B256::repeat_byte(0x55),
                    },
                },
            ))
            .unwrap();
    }

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.response.optimization_summary.netted_flows.len(), 1);
    assert!(validate_rewrite_witness(out.rewrite_witnesses.first().unwrap()).is_ok());
}

#[test]
fn pass3_swap_consolidation_merges_optimal_and_rejects_worse_quotes() {
    let weth = base_weth();
    let usdc = base_usdc();

    let mut arena = FlowDagArena::new();
    for idx in 0..3 {
        let _ = arena
            .push_vertex(make_vertex(
                &format!("swap_{idx}"),
                FlowNodeKind::ConvexSwap,
                Chain::Base,
                Some(&format!("pos_{idx}")),
                FlowNodePayload::SwapLeg {
                    asset_in: weth,
                    asset_out: usdc,
                    amount_in: 100,
                    expected_out: 333,
                    min_amount_out: 330,
                    max_slippage_bps: 30,
                    isolated_gas_units: 140_000,
                },
            ))
            .unwrap();
    }
    let mut quotes = BTreeMap::new();
    quotes.insert(
        (Chain::Base, weth, usdc, 300u128),
        SwapGroupQuote {
            merged_expected_out: 1_000,
            merged_gas_units: 210_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    );
    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(quotes);
    let out = FlowPlanner::new(cfg).plan(arena, Vec::new()).unwrap();
    assert_eq!(out.response.optimization_summary.merged_swap_groups, 1);
    let cons = out.swap_consolidations.first().unwrap();
    assert_eq!(cons.rounding_remainder, 1);
    assert_eq!(cons.child_allocations.iter().copied().sum::<u128>(), 1_000);

    // Tick-crossing penalty makes merged output strictly worse -> MUST NOT merge!
    let mut arena_bad = FlowDagArena::new();
    for idx in 0..2 {
        let _ = arena_bad
            .push_vertex(make_vertex(
                &format!("swap_bad_{idx}"),
                FlowNodeKind::ConvexSwap,
                Chain::Base,
                Some(&format!("pos_{idx}")),
                FlowNodePayload::SwapLeg {
                    asset_in: weth,
                    asset_out: usdc,
                    amount_in: 500,
                    expected_out: 1_000,
                    min_amount_out: 995,
                    max_slippage_bps: 30,
                    isolated_gas_units: 140_000,
                },
            ))
            .unwrap();
    }
    let mut bad_quotes = BTreeMap::new();
    bad_quotes.insert(
        (Chain::Base, weth, usdc, 1_000u128),
        SwapGroupQuote {
            merged_expected_out: 1_950,
            merged_gas_units: 200_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    );
    let mut cfg_bad = FlowPlannerConfig::new(usdc);
    cfg_bad.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(bad_quotes);
    let out_bad = FlowPlanner::new(cfg_bad)
        .plan(arena_bad, Vec::new())
        .unwrap();
    assert_eq!(out_bad.response.optimization_summary.merged_swap_groups, 0);
}

#[test]
fn pass4_orders_approve_before_repay_before_withdraw() {
    let usdc = base_usdc();
    let usdc_addr = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let mut arena = FlowDagArena::new();
    let risk_key = ResourceKey::ProtocolRiskAccount {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        market: B256::ZERO,
    };
    let allow_key = ResourceKey::Allowance {
        chain: Chain::Base,
        owner: OWNER,
        token: usdc_addr,
        spender: ROUTER,
    };

    let mut withdraw_node = make_vertex(
        "withdraw_collateral",
        FlowNodeKind::Withdraw,
        Chain::Base,
        Some("lend_1"),
        FlowNodePayload::LendingAction {
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
            asset: usdc,
            amount: 500,
        },
    );
    withdraw_node.resources.push(ResourceAccess {
        key: risk_key,
        mode: AccessMode::Write,
    });
    let withdraw_idx = arena.push_vertex(withdraw_node).unwrap();

    let mut repay_node = make_vertex(
        "repay_debt",
        FlowNodeKind::Repay,
        Chain::Base,
        Some("lend_1"),
        FlowNodePayload::LendingAction {
            protocol: ProtocolId::AaveV3,
            market: B256::ZERO,
            asset: usdc,
            amount: 400,
        },
    );
    repay_node.resources.push(ResourceAccess {
        key: risk_key,
        mode: AccessMode::Write,
    });
    repay_node.resources.push(ResourceAccess {
        key: allow_key,
        mode: AccessMode::Read,
    });
    let repay_idx = arena.push_vertex(repay_node).unwrap();

    let mut approve_node = make_vertex(
        "approve_usdc",
        FlowNodeKind::Update,
        Chain::Base,
        Some("lend_1"),
        FlowNodePayload::Approval {
            token: usdc_addr,
            spender: ROUTER,
            amount: 400,
            requires_zero_reset: false,
        },
    );
    approve_node.resources.push(ResourceAccess {
        key: allow_key,
        mode: AccessMode::Write,
    });
    let approve_idx = arena.push_vertex(approve_node).unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    let pos_a = out
        .topo_order
        .iter()
        .position(|&x| x == approve_idx)
        .unwrap();
    let pos_r = out.topo_order.iter().position(|&x| x == repay_idx).unwrap();
    let pos_w = out
        .topo_order
        .iter()
        .position(|&x| x == withdraw_idx)
        .unwrap();
    assert!(pos_a < pos_r, "Approve must precede Repay");
    assert!(pos_r < pos_w, "Repay must precede Withdraw");
}

#[test]
fn pass4_blocks_wallet_double_spend_with_e6005() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();
    let bal_key = ResourceKey::WalletBalance {
        chain: Chain::Base,
        owner: OWNER,
        asset: usdc,
    };
    for (name, pos, amount) in [("first_spend", "p1", 400u128), ("over_budget", "p2", 800)] {
        let mut node = make_vertex(
            name,
            FlowNodeKind::Deposit,
            Chain::Base,
            Some(pos),
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::MoonwellCore,
                market: B256::repeat_byte(0x02),
                asset: usdc,
                amount,
            },
        );
        node.resources.push(ResourceAccess {
            key: bal_key,
            mode: AccessMode::Write,
        });
        let _ = arena.push_vertex(node).unwrap();
    }

    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.observed_balances
        .insert((Chain::Base, OWNER, usdc), 1_000);
    let out = FlowPlanner::new(cfg).plan(arena, Vec::new()).unwrap();
    assert_eq!(
        out.arena.get(GraphIdx(1)).map(|n| n.state),
        Some(NodeStateDto::Failed)
    );
    assert!(!out.response.can_approve);
    assert!(
        out.response
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E6005)
    );
}

struct CrossChainFixture {
    arena: FlowDagArena,
    b_fwd: GraphIdx,
    b_rev: GraphIdx,
    post_idx: GraphIdx,
    safe_idx: GraphIdx,
    unsafe_idx: GraphIdx,
    conflict_idx: GraphIdx,
}

fn push_cross_chain_bridges(
    arena: &mut FlowDagArena,
) -> Result<(GraphIdx, GraphIdx), FlowGraphError> {
    let b_fwd = arena.push_vertex(make_vertex(
        "bridge_eth_to_base",
        FlowNodeKind::Bridge,
        Chain::EthereumMainnet,
        Some("pos_m_to_b"),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "WETH".to_owned(),
            asset_in: mainnet_weth(),
            asset_out: base_weth(),
            amount: 20_000,
            min_dest_amount: 19_900,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    ))?;
    let b_rev = arena.push_vertex(make_vertex(
        "bridge_base_to_eth",
        FlowNodeKind::Bridge,
        Chain::Base,
        Some("pos_b_to_m"),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::Base,
            dest_chain: Chain::EthereumMainnet,
            asset_family: "WETH".to_owned(),
            asset_in: base_weth(),
            asset_out: mainnet_weth(),
            amount: 12_000,
            min_dest_amount: 11_900,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    ))?;
    Ok((b_fwd, b_rev))
}

fn build_cross_chain_fixture() -> Result<CrossChainFixture, FlowGraphError> {
    let mut arena = FlowDagArena::new();
    let (b_fwd, b_rev) = push_cross_chain_bridges(&mut arena)?;
    let shared_nonce = ResourceKey::NonceDomain {
        chain: Chain::Base,
        sender: OWNER,
    };
    let mut post_v = make_vertex(
        "base_post_lp",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("post"),
        FlowNodePayload::Generic,
    );
    post_v.resources.push(ResourceAccess {
        key: shared_nonce,
        mode: AccessMode::Write,
    });
    let post_idx = arena.push_vertex(post_v)?;
    arena.push_edge(FlowGraphEdge {
        from: b_fwd,
        to: post_idx,
        kind: DependencyKind::AsyncBridgeArrival,
        asset: Some(base_weth()),
        amount_raw: Some(8_000),
        base_value_raw: None,
    })?;

    let mut pre_safe = make_vertex(
        "pre_safe",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("safe"),
        FlowNodePayload::Generic,
    );
    pre_safe.sender = OTHER_OWNER;
    pre_safe.pre_async_safety =
        PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let safe_idx = arena.push_vertex(pre_safe)?;

    let mut pre_unsafe = make_vertex(
        "pre_unsafe",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("unsafe"),
        FlowNodePayload::Generic,
    );
    pre_unsafe.sender = OTHER_OWNER;
    pre_unsafe.pre_async_safety = PreAsyncSafetyFlags::new(
        PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS & !PreAsyncSafetyFlags::SAFE_IF_SOURCE_FAILS,
    );
    let unsafe_idx = arena.push_vertex(pre_unsafe)?;

    let mut pre_conflict = make_vertex(
        "pre_conflict",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("conflict"),
        FlowNodePayload::Generic,
    );
    pre_conflict.pre_async_safety =
        PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    pre_conflict.resources.push(ResourceAccess {
        key: shared_nonce,
        mode: AccessMode::Write,
    });
    let conflict_idx = arena.push_vertex(pre_conflict)?;

    Ok(CrossChainFixture {
        arena,
        b_fwd,
        b_rev,
        post_idx,
        safe_idx,
        unsafe_idx,
        conflict_idx,
    })
}

#[test]
fn pass5_parallel_pre_async_cancels_bridges_and_enforces_5_preconditions() {
    let fx = build_cross_chain_fixture().unwrap();
    let cfg = FlowPlannerConfig::new(base_usdc());
    assert_eq!(cfg.async_strategy, AsyncExecutionStrategy::ParallelPreAsync);
    let out = FlowPlanner::new(cfg).plan(fx.arena, Vec::new()).unwrap();

    assert_eq!(
        out.arena.get(fx.b_rev).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert!(matches!(
        out.arena.get(fx.b_fwd).map(|n| &n.payload),
        Some(FlowNodePayload::BridgeLeg { amount: 8_000, .. })
    ));
    assert_eq!(
        out.response.optimization_summary.eliminated_bridges_count,
        1
    );
    assert_eq!(out.arena.get(fx.b_fwd).map(|n| n.wave), Some(0));
    assert_eq!(out.arena.get(fx.safe_idx).map(|n| n.wave), Some(0));
    assert_eq!(out.arena.get(fx.unsafe_idx).map(|n| n.wave), Some(1));
    assert_eq!(out.arena.get(fx.conflict_idx).map(|n| n.wave), Some(1));
    assert_eq!(out.arena.get(fx.post_idx).map(|n| n.wave), Some(1));

    let boundary = out.response.dag.async_boundaries.first().unwrap();
    assert!(boundary.requires_fresh_resimulation);
    assert!(boundary.requires_explicit_approval);
    assert!(out.pre_async_decisions.iter().any(|d| {
        d.node == fx.conflict_idx
            && d.outcome == WaveAdmissionOutcome::DeferredPostAsync
            && (d.missing_preconditions_mask
                & PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN)
                != 0
    }));
}

#[test]
fn pass5_sequential_source_first_defers_all_destination_atomics() {
    let fx = build_cross_chain_fixture().unwrap();
    let mut cfg = FlowPlannerConfig::new(base_usdc());
    cfg.async_strategy = AsyncExecutionStrategy::SequentialSourceFirst;
    let out = FlowPlanner::new(cfg).plan(fx.arena, Vec::new()).unwrap();

    assert_eq!(out.arena.get(fx.b_fwd).map(|n| n.wave), Some(0));
    assert_eq!(out.arena.get(fx.safe_idx).map(|n| n.wave), Some(1));
    assert_eq!(out.arena.get(fx.unsafe_idx).map(|n| n.wave), Some(1));
    assert_eq!(out.arena.get(fx.conflict_idx).map(|n| n.wave), Some(1));
    assert_eq!(out.arena.get(fx.post_idx).map(|n| n.wave), Some(1));
}

fn push_scale_position_slice(
    arena: &mut FlowDagArena,
    idx: u32,
    usdc: AssetId,
    weth: AssetId,
) -> Result<(), FlowGraphError> {
    let pos_name = format!("pos_{idx}");
    let read_idx = arena.push_vertex(make_vertex(
        &format!("r_{idx}"),
        FlowNodeKind::OffchainRead,
        Chain::Base,
        Some(&pos_name),
        FlowNodePayload::OffchainRead {
            snapshot_id: B256::repeat_byte(0x11),
            target: ROUTER,
            selector: [0x11, 0x22, 0x33, 0x44],
            encoded_args: Bytes::new(),
        },
    ))?;
    let approve_idx = arena.push_vertex(make_vertex(
        &format!("a_{idx}"),
        FlowNodeKind::Update,
        Chain::Base,
        Some(&pos_name),
        FlowNodePayload::Approval {
            token: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            spender: ROUTER,
            amount: 1_000,
            requires_zero_reset: false,
        },
    ))?;
    let (kind, dir) = if idx.is_multiple_of(2) {
        (FlowNodeKind::Withdraw, FlowDirection::Supply)
    } else {
        (FlowNodeKind::Deposit, FlowDirection::Demand)
    };
    let flow_idx = arena.push_vertex(make_vertex(
        &format!("f_{idx}"),
        kind,
        Chain::Base,
        Some(&pos_name),
        FlowNodePayload::TokenObligation {
            asset: usdc,
            direction: dir,
            amount: 1_000,
            min_child_output: 990,
            entitlement: EntitlementClass::FungibleWallet,
            checkpoint: CheckpointSensitivity::Insensitive,
        },
    ))?;
    let swap_idx = arena.push_vertex(make_vertex(
        &format!("s_{idx}"),
        FlowNodeKind::ConvexSwap,
        Chain::Base,
        Some(&pos_name),
        FlowNodePayload::SwapLeg {
            asset_in: usdc,
            asset_out: weth,
            amount_in: 500,
            expected_out: 250,
            min_amount_out: 245,
            max_slippage_bps: 30,
            isolated_gas_units: 140_000,
        },
    ))?;
    for (from, to, dep) in [
        (read_idx, approve_idx, DependencyKind::SnapshotGuard),
        (approve_idx, flow_idx, DependencyKind::ResourceOrder),
        (flow_idx, swap_idx, DependencyKind::TokenFlow),
    ] {
        arena.push_edge(FlowGraphEdge {
            from,
            to,
            kind: dep,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })?;
    }
    Ok(())
}

#[test]
fn scale_250_positions_is_deterministic_and_json_roundtrips() {
    let usdc = base_usdc();
    let weth = base_weth();
    let mut arena = FlowDagArena::with_capacity(1_000, 1_000);
    for idx in 0u32..250 {
        push_scale_position_slice(&mut arena, idx, usdc, weth).unwrap();
    }

    let planner = FlowPlanner::new(FlowPlannerConfig::new(usdc));
    let out1 = planner.plan(arena.clone(), Vec::new()).unwrap();
    let out2 = planner.plan(arena, Vec::new()).unwrap();
    assert_eq!(out1.response.schema_version, SCHEMA_VERSION);
    assert_eq!(out1.response.plan_id, out2.response.plan_id);
    assert!(out1.response.can_approve);
    assert_eq!(out1.response.optimization_summary.pooled_reads_count, 249);
    assert_eq!(
        out1.response.optimization_summary.coalesced_approvals_count,
        249
    );
    assert_eq!(out1.response.optimization_summary.netted_flows.len(), 125);
    assert_eq!(out1.response.optimization_summary.merged_swap_groups, 1);

    let json = serde_json::to_string(&out1.response).unwrap();
    let decoded: hpm_domain::PlanResponse = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, out1.response);
}

#[test]
fn flow_001_independent_branch_failure_isolation_and_cycle_detection() {
    let planner = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()));
    let mut iso_arena = FlowDagArena::with_capacity(400, 200);
    let mut failed_child = GraphIdx(0);
    let mut healthy_child = GraphIdx(0);
    for i in 0u32..200 {
        let mut root = make_vertex(
            &format!("o_{i}"),
            FlowNodeKind::OffchainRead,
            Chain::Base,
            Some(&format!("p_{i}")),
            FlowNodePayload::Generic,
        );
        if i == 42 {
            root.state = NodeStateDto::Failed;
        }
        let r_idx = iso_arena.push_vertex(root).unwrap();
        let c_idx = iso_arena
            .push_vertex(make_vertex(
                &format!("d_{i}"),
                FlowNodeKind::Deposit,
                Chain::Base,
                Some(&format!("p_{i}")),
                FlowNodePayload::Generic,
            ))
            .unwrap();
        iso_arena
            .push_edge(FlowGraphEdge {
                from: r_idx,
                to: c_idx,
                kind: DependencyKind::SnapshotGuard,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
        if i == 42 {
            failed_child = c_idx;
        }
        if i == 43 {
            healthy_child = c_idx;
        }
    }
    let iso_out = planner.plan(iso_arena, Vec::new()).unwrap();
    assert!(!iso_out.response.can_approve);
    assert_eq!(
        iso_out.arena.get(failed_child).map(|n| n.state),
        Some(NodeStateDto::Blocked)
    );
    assert_eq!(
        iso_out.arena.get(healthy_child).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
    assert_eq!(
        iso_out
            .arena
            .vertices()
            .iter()
            .filter(|n| n.state == NodeStateDto::Ready)
            .count(),
        398
    );

    // Cycle detection returns minimal canonical cycle path.
    let mut cyc = FlowDagArena::new();
    let n0 = cyc
        .push_vertex(make_vertex(
            "n0",
            FlowNodeKind::Deposit,
            Chain::Base,
            None,
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let n1 = cyc
        .push_vertex(make_vertex(
            "n1",
            FlowNodeKind::Deposit,
            Chain::Base,
            None,
            FlowNodePayload::Generic,
        ))
        .unwrap();
    for (from, to) in [(n0, n1), (n1, n0)] {
        cyc.push_edge(FlowGraphEdge {
            from,
            to,
            kind: DependencyKind::TokenFlow,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();
    }
    assert!(matches!(
        planner.plan(cyc, Vec::new()),
        Err(FlowGraphError::CycleDetected { node_count: 2, cycle_path }) if cycle_path == vec![n0, n1]
    ));
}

#[test]
fn pass2_fc06_rejects_single_sided_vault_share_witness_and_combines_distinct_digests() {
    let usdc = base_usdc();
    let d1 = B256::repeat_byte(0x11);
    let d2 = B256::repeat_byte(0x22);

    // Single-sided witness on supplier MUST NOT waive consumer's non-zero vault-share minimum!
    let mut single_arena = FlowDagArena::new();
    let _ = single_arena
        .push_vertex(make_vertex(
            "v_sup_w",
            FlowNodeKind::Withdraw,
            Chain::Base,
            Some("v_sup_w"),
            FlowNodePayload::TokenObligation {
                asset: usdc,
                direction: FlowDirection::Supply,
                amount: 10_000,
                min_child_output: 9_900,
                entitlement: EntitlementClass::VaultShare { vault: VAULT },
                checkpoint: CheckpointSensitivity::PreservedByWitness { proof_digest: d1 },
            },
        ))
        .unwrap();
    let _ = single_arena
        .push_vertex(make_vertex(
            "v_dem_no_w",
            FlowNodeKind::Deposit,
            Chain::Base,
            Some("v_dem_no_w"),
            FlowNodePayload::TokenObligation {
                asset: usdc,
                direction: FlowDirection::Demand,
                amount: 10_000,
                min_child_output: 9_950,
                entitlement: EntitlementClass::VaultShare { vault: VAULT },
                checkpoint: CheckpointSensitivity::Insensitive,
            },
        ))
        .unwrap();
    let single_out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(single_arena, Vec::new())
        .unwrap();
    assert_eq!(
        single_out.response.optimization_summary.netted_flows.len(),
        0
    );

    // Dual-sided witnesses with distinct digests combine both digests without dropping d2!
    let mut dual_arena = FlowDagArena::new();
    for (name, kind, dir, digest) in [
        ("v_s", FlowNodeKind::Withdraw, FlowDirection::Supply, d1),
        ("v_d", FlowNodeKind::Deposit, FlowDirection::Demand, d2),
    ] {
        let _ = dual_arena
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 10_000,
                    min_child_output: 9_950,
                    entitlement: EntitlementClass::VaultShare { vault: VAULT },
                    checkpoint: CheckpointSensitivity::PreservedByWitness {
                        proof_digest: digest,
                    },
                },
            ))
            .unwrap();
    }
    let dual_out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(dual_arena, Vec::new())
        .unwrap();
    assert_eq!(dual_out.response.optimization_summary.netted_flows.len(), 1);
    let witness = dual_out.rewrite_witnesses.first().unwrap();
    assert!(matches!(
        witness.checkpoint_status,
        CheckpointSensitivity::PreservedByWitness { proof_digest }
            if proof_digest != d1 && proof_digest != d2
    ));
}

#[test]
fn pass5_round_trip_preserves_intervening_write_and_collapses_idle_round_trip() {
    let usdc = base_usdc();

    // Case 1: `b1 -> dest_write -> b2` MUST NOT collapse or cancel either leg!
    let mut guarded = FlowDagArena::new();
    let b1 = guarded
        .push_vertex(make_vertex(
            "rt_fwd",
            FlowNodeKind::Bridge,
            Chain::EthereumMainnet,
            Some("rt_1"),
            FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::EthereumMainnet,
                dest_chain: Chain::Base,
                asset_family: "WETH".to_owned(),
                asset_in: mainnet_weth(),
                asset_out: base_weth(),
                amount: 10_000,
                min_dest_amount: 9_950,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
        ))
        .unwrap();
    let mid_write = guarded
        .push_vertex(make_vertex(
            "dest_stake",
            FlowNodeKind::Deposit,
            Chain::Base,
            Some("rt_mid"),
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let b2 = guarded
        .push_vertex(make_vertex(
            "rt_back",
            FlowNodeKind::Bridge,
            Chain::Base,
            Some("rt_2"),
            FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::Base,
                dest_chain: Chain::EthereumMainnet,
                asset_family: "WETH".to_owned(),
                asset_in: base_weth(),
                asset_out: mainnet_weth(),
                amount: 10_000,
                min_dest_amount: 9_950,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
        ))
        .unwrap();
    for (from, to) in [(b1, mid_write), (mid_write, b2)] {
        guarded
            .push_edge(FlowGraphEdge {
                from,
                to,
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }
    let out_guarded = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(guarded, Vec::new())
        .unwrap();
    assert_eq!(
        out_guarded
            .response
            .optimization_summary
            .eliminated_bridges_count,
        0
    );
    assert_eq!(
        out_guarded.arena.get(b1).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
    assert_eq!(
        out_guarded.arena.get(b2).map(|n| n.state),
        Some(NodeStateDto::Ready)
    );
}

#[test]
fn pass5_round_trip_collapses_idle_bridge_pair() {
    let usdc = base_usdc();
    let mut idle = FlowDagArena::new();
    let b1 = idle
        .push_vertex(make_vertex(
            "idle_fwd",
            FlowNodeKind::Bridge,
            Chain::EthereumMainnet,
            Some("idle_1"),
            FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::EthereumMainnet,
                dest_chain: Chain::Base,
                asset_family: "WETH".to_owned(),
                asset_in: mainnet_weth(),
                asset_out: base_weth(),
                amount: 10_000,
                min_dest_amount: 9_950,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
        ))
        .unwrap();
    let b2 = idle
        .push_vertex(make_vertex(
            "idle_back",
            FlowNodeKind::Bridge,
            Chain::Base,
            Some("idle_2"),
            FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::Base,
                dest_chain: Chain::EthereumMainnet,
                asset_family: "WETH".to_owned(),
                asset_in: base_weth(),
                asset_out: mainnet_weth(),
                amount: 10_000,
                min_dest_amount: 9_950,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
        ))
        .unwrap();
    idle.push_edge(FlowGraphEdge {
        from: b1,
        to: b2,
        kind: DependencyKind::TokenFlow,
        asset: None,
        amount_raw: None,
        base_value_raw: None,
    })
    .unwrap();
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(idle, Vec::new())
        .unwrap();
    assert_eq!(
        out.response.optimization_summary.eliminated_bridges_count,
        2
    );
    assert_eq!(
        out.arena.get(b1).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert_eq!(
        out.arena.get(b2).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
}

#[test]
fn pass5_keeps_same_source_chain_outgoing_edges_in_wave_0() {
    let usdc = base_usdc();
    let shared_eth_nonce = ResourceKey::NonceDomain {
        chain: Chain::EthereumMainnet,
        sender: OWNER,
    };
    let mut arena = FlowDagArena::new();
    let mut bridge = make_vertex(
        "bridge_eth_base",
        FlowNodeKind::Bridge,
        Chain::EthereumMainnet,
        Some("p_br"),
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "WETH".to_owned(),
            asset_in: mainnet_weth(),
            asset_out: base_weth(),
            amount: 5_000,
            min_dest_amount: 4_950,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    );
    bridge.resources.push(ResourceAccess {
        key: shared_eth_nonce,
        mode: AccessMode::Write,
    });
    let br_idx = arena.push_vertex(bridge).unwrap();

    let mut same_chain_tx = make_vertex(
        "eth_followup",
        FlowNodeKind::Deposit,
        Chain::EthereumMainnet,
        Some("p_eth"),
        FlowNodePayload::Generic,
    );
    same_chain_tx.resources.push(ResourceAccess {
        key: shared_eth_nonce,
        mode: AccessMode::Write,
    });
    let same_idx = arena.push_vertex(same_chain_tx).unwrap();

    let dest_idx = arena
        .push_vertex(make_vertex(
            "base_arrival",
            FlowNodeKind::Deposit,
            Chain::Base,
            Some("p_base"),
            FlowNodePayload::Generic,
        ))
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: br_idx,
            to: dest_idx,
            kind: DependencyKind::TokenFlow,
            asset: Some(base_weth()),
            amount_raw: Some(5_000),
            base_value_raw: None,
        })
        .unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.arena.get(same_idx).map(|n| n.wave), Some(0));
    assert_eq!(
        out.arena.get(same_idx).map(|n| n.availability),
        Some(Availability::InTx(BatchId(0)))
    );
    assert_eq!(out.arena.get(dest_idx).map(|n| n.wave), Some(1));
    assert_eq!(
        out.arena.get(dest_idx).map(|n| n.availability),
        Some(Availability::AfterReceipt(hpm_domain::BoundaryId(0)))
    );
}

#[test]
fn plan_id_commits_node_kind_node_state_and_edge_kind() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();
    let n0 = arena
        .push_vertex(make_vertex(
            "n0",
            FlowNodeKind::Deposit,
            Chain::Base,
            Some("p0"),
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let n1 = arena
        .push_vertex(make_vertex(
            "n1",
            FlowNodeKind::Withdraw,
            Chain::Base,
            Some("p1"),
            FlowNodePayload::Generic,
        ))
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: n0,
            to: n1,
            kind: DependencyKind::TokenFlow,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    let base_id = out.response.plan_id;

    let mut dag_kind = out.response.dag.clone();
    if let Some(n) = dag_kind.nodes.first_mut() {
        n.kind = FlowNodeKind::Claim;
    }
    assert_ne!(
        hpm_flow::compute_plan_id(
            AsyncExecutionStrategy::ParallelPreAsync,
            usdc,
            &dag_kind,
            &out.response.optimization_summary
        ),
        base_id
    );

    let mut dag_state = out.response.dag.clone();
    if let Some(n) = dag_state.nodes.first_mut() {
        n.state = NodeStateDto::Blocked;
    }
    assert_ne!(
        hpm_flow::compute_plan_id(
            AsyncExecutionStrategy::ParallelPreAsync,
            usdc,
            &dag_state,
            &out.response.optimization_summary
        ),
        base_id
    );

    let mut dag_edge = out.response.dag;
    if let Some(e) = dag_edge.edges.first_mut() {
        e.kind = DependencyKind::SnapshotGuard;
    }
    assert_ne!(
        hpm_flow::compute_plan_id(
            AsyncExecutionStrategy::ParallelPreAsync,
            usdc,
            &dag_edge,
            &out.response.optimization_summary
        ),
        base_id
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn prop_netting_conservation_and_witness_validity(
        supply in 1u128..1_000_000_000u128,
        demand in 1u128..1_000_000_000u128,
        min_s_pct in 0u128..=100u128,
        min_d_pct in 0u128..=100u128,
    ) {
        let usdc = base_usdc();
        let min_s = supply.saturating_mul(min_s_pct) / 100;
        let min_d = demand.saturating_mul(min_d_pct) / 100;

        let mut arena = FlowDagArena::new();
        let s_idx = arena
            .push_vertex(make_vertex(
                "sup",
                FlowNodeKind::Withdraw,
                Chain::Base,
                Some("p_sup"),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: FlowDirection::Supply,
                    amount: supply,
                    min_child_output: min_s,
                    entitlement: EntitlementClass::FungibleWallet,
                    checkpoint: CheckpointSensitivity::Insensitive,
                },
            ))
            .unwrap();
        let d_idx = arena
            .push_vertex(make_vertex(
                "dem",
                FlowNodeKind::Deposit,
                Chain::Base,
                Some("p_dem"),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: FlowDirection::Demand,
                    amount: demand,
                    min_child_output: min_d,
                    entitlement: EntitlementClass::FungibleWallet,
                    checkpoint: CheckpointSensitivity::Insensitive,
                },
            ))
            .unwrap();

        let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
            .plan(arena, Vec::new())
            .unwrap();
        let expected_net = supply.min(demand);
        let witness = out.rewrite_witnesses.first().unwrap();
        assert_eq!(witness.netted_amount, expected_net);
        assert!(validate_rewrite_witness(witness).is_ok());

        let rem_s = match out.arena.get(s_idx).map(|n| &n.payload) {
            Some(FlowNodePayload::TokenObligation { amount, .. }) => *amount,
            _ => 0,
        };
        let rem_d = match out.arena.get(d_idx).map(|n| &n.payload) {
            Some(FlowNodePayload::TokenObligation { amount, .. }) => *amount,
            _ => 0,
        };
        assert_eq!(rem_s.saturating_add(expected_net), supply);
        assert_eq!(rem_d.saturating_add(expected_net), demand);
        assert!(rem_s == 0 || rem_d == 0);
    }

    #[test]
    fn prop_random_dag_plans_without_panics_and_preserves_topo_order(
        node_count in 4usize..24usize,
        edge_seed in any::<u64>(),
    ) {
        let usdc = base_usdc();
        let mut arena = FlowDagArena::with_capacity(node_count, node_count.saturating_mul(2));
        for i in 0..node_count {
            let kind = match i % 4 {
                0 => FlowNodeKind::Repay,
                1 => FlowNodeKind::Withdraw,
                2 => FlowNodeKind::Deposit,
                _ => FlowNodeKind::Borrow,
            };
            let _ = arena
                .push_vertex(make_vertex(
                    &format!("v_{i}"),
                    kind,
                    Chain::Base,
                    Some(&format!("p_{i}")),
                    FlowNodePayload::Generic,
                ))
                .unwrap();
        }
        let mut state = edge_seed;
        for u in 0..node_count {
            for v in u.saturating_add(1)..node_count {
                state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                if (state >> 61) == 0
                    && let (Ok(u32_u), Ok(u32_v)) = (u32::try_from(u), u32::try_from(v))
                {
                    arena
                        .push_edge(FlowGraphEdge {
                            from: GraphIdx(u32_u),
                            to: GraphIdx(u32_v),
                            kind: DependencyKind::TokenFlow,
                            asset: None,
                            amount_raw: None,
                            base_value_raw: None,
                        })
                        .unwrap();
                }
            }
        }
        let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
            .plan(arena, Vec::new())
            .unwrap();
        assert_eq!(out.topo_order.len(), out.arena.node_count());
    }
}

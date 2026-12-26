//! Comprehensive unit, security (`FC-06`, `FLOW-001`, `FLOW-002`), dual-async-strategy,
//! 250-position scale, and property tests for `hpm-flow`.

mod common;

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256, address};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{
    AssetId, AsyncExecutionStrategy, Availability, AvailabilityProvenance, BatchId, BoundaryId,
    BundleSimulationRef, Chain, DependencyKind, DiagCode, EffectSet, ExecutionTarget, FlowNodeKind,
    GraphIdx, Known, NodeStateDto, PositionId, ProtocolId, ReceiptStandard, SCHEMA_VERSION,
    Severity, SnapshotId, Stage, TokenAmountDto, UnavailableReason, UnixMs,
};
use hpm_execution_ir::{
    AccessMode, ActionGraph, CustodyDomain, EntitlementEffect, IrNode, IrOp, IrType, NodeId,
    PostConditionCommitment, ResourceAccess, ResourceKey,
};
use hpm_flow::{
    AmountResolution, BorrowCapEnforcement, CheckpointInvarianceProof, CheckpointSensitivity,
    DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI, DesiredPositionSpec, EntitlementClass, FlowDagArena,
    FlowDirection, FlowGraphEdge, FlowGraphError, FlowNodePayload, FlowPlanner, FlowPlannerConfig,
    FlowVertex, IntermediateYieldRequirement, MAINNET_USDT_ADDRESS, MakinaLockStatus,
    ObservedPositionState, PinnedVaultRate, PositionChangeKind, PreAsyncSafetyFlags,
    SwapGroupQuote, SwapMergePolicy, SwapQuoteProvenance, VerifiedBundleAttestation,
    WaveAdmissionOutcome, compute_strongest_child_aggregate_floor,
    mark_borrow_cap_enforced_by_guard, recompute_plan_output_approval_eligibility,
    reconcile_positions, validate_rewrite_witness, validate_rewrite_witness_against_nodes,
};
use proptest::prelude::{ProptestConfig, any, proptest};
use smallvec::{SmallVec, smallvec};

mod test_guard_abi {
    use super::sol;

    sol! {
        struct AaveHealthCheck {
            address pool;
            address account;
            uint256 minHealthFactor;
            uint256 maxTotalDebtBase;
        }
        struct CompoundLiquidityCheck {
            address comptroller;
            address account;
            uint256 minLiquidity;
            uint256 maxShortfall;
        }
        struct DebtTokenCapCheck {
            address debtToken;
            address account;
            uint256 maxDebtBalance;
        }
        function assertLendingInvariants(
            AaveHealthCheck[] aaveChecks,
            CompoundLiquidityCheck[] compoundChecks,
            DebtTokenCapCheck[] debtCaps
        ) external view;
        function assertDeadline(uint256 deadline) external view;
    }
}

fn encode_debt_cap_guard(
    debt_token: Address,
    account: Address,
    max_debt: U256,
) -> (Vec<u8>, PostConditionCommitment) {
    let calldata = test_guard_abi::assertLendingInvariantsCall {
        aaveChecks: Vec::new(),
        compoundChecks: Vec::new(),
        debtCaps: vec![test_guard_abi::DebtTokenCapCheck {
            debtToken: debt_token,
            account,
            maxDebtBalance: max_debt,
        }],
    }
    .abi_encode();
    let commitment = PostConditionCommitment {
        guard_address: common::GUARD_ADDR,
        mandatory_guard_call_index: 0,
        checks_digest: PostConditionCommitment::compute_checks_digest(&calldata),
        min_output_check_count: 0,
        codehash_pin_count: 0,
        health_check_count: 1,
    };
    (calldata, commitment)
}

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

const fn eth_usdc() -> AssetId {
    AssetId::erc20(
        Chain::EthereumMainnet,
        address!("A0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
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
        pool_id: None,
        target: ExecutionTarget::Weiroll,
        sender: OWNER,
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
    let claim_idx = arena
        .push_vertex(make_vertex(
            "gauge_checkpoint_claim",
            FlowNodeKind::Claim,
            Chain::Base,
            Some("gauge_chk"),
            FlowNodePayload::GaugeClaim {
                protocol: ProtocolId::AerodromeV2,
                gauge: GAUGE,
                reward_asset: usdc,
            },
        ))
        .unwrap();
    let proof = CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
        gauge: GAUGE,
        checkpoint_id: 9,
        checkpoint_node: claim_idx,
    };
    for (name, kind, dir) in [
        ("chk_sup", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("chk_dem", FlowNodeKind::Deposit, FlowDirection::Demand),
    ] {
        let idx = arena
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
                    checkpoint: CheckpointSensitivity::PreservedByWitness { proof },
                },
            ))
            .unwrap();
        // M9: ScheduledOnchainCheckpoint requires strict directed causal precedence (claim -> obligation).
        arena
            .push_edge(FlowGraphEdge {
                from: claim_idx,
                to: idx,
                kind: DependencyKind::ResourceOrder,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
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
                    exact_min_amount_out: None,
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
                    exact_min_amount_out: None,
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
            amount_resolution: AmountResolution::Resolved,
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
            amount_resolution: AmountResolution::Resolved,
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
    pre_safe.sender = ROUTER;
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
    let mut cfg = FlowPlannerConfig::new(base_usdc());
    assert_eq!(cfg.async_strategy, AsyncExecutionStrategy::ParallelPreAsync);
    cfg.reserved_native_gas_wei
        .insert((Chain::Base, ROUTER), DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI);
    cfg.observed_balances.insert(
        (Chain::Base, ROUTER, AssetId::native(Chain::Base)),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(2),
    );
    let out = FlowPlanner::new(cfg).plan(fx.arena, Vec::new()).unwrap();

    assert_eq!(
        out.arena.get(fx.b_rev).map(|n| n.state),
        Some(NodeStateDto::OptimizedAway)
    );
    assert!(matches!(
        out.arena.get(fx.b_fwd).map(|n| &n.payload),
        Some(FlowNodePayload::BridgeLeg {
            amount: 8_000,
            min_dest_amount: 7_900,
            ..
        })
    ));
    assert_eq!(
        out.response.optimization_summary.eliminated_bridges_count,
        1
    );
    // M12: Bidirectional bridge cancellation records BOTH Chain A and Chain B witnesses!
    assert_eq!(out.rewrite_witnesses.len(), 2);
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
fn bridge_cancellation_refuses_a_residual_smaller_than_its_fixed_fee() {
    let mut fixture = build_cross_chain_fixture().expect("bridge pair");
    let forward = fixture
        .arena
        .get_mut(fixture.b_fwd)
        .expect("forward bridge");
    assert!(
        matches!(forward.payload, FlowNodePayload::BridgeLeg { .. }),
        "bridge fixture"
    );
    if let FlowNodePayload::BridgeLeg {
        amount,
        min_dest_amount,
        ..
    } = &mut forward.payload
    {
        *amount = 12_050;
        *min_dest_amount = 11_950;
    }
    let plan = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(fixture.arena, Vec::new())
        .expect("plan");
    assert_eq!(
        plan.response.optimization_summary.eliminated_bridges_count,
        0
    );
    assert!(matches!(
        plan.arena.get(fixture.b_fwd).map(|node| &node.payload),
        Some(FlowNodePayload::BridgeLeg {
            amount: 12_050,
            min_dest_amount: 11_950,
            ..
        })
    ));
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
            exact_min_amount_out: None,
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
    for i in 0..arena.node_count() {
        if let Ok(idx) = u32::try_from(i)
            && let Some(v) = arena.get_mut(GraphIdx(idx))
        {
            v.target = ExecutionTarget::Multicall3;
            v.executor = common::MC3_STUB_ADDR;
        }
    }

    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(BTreeMap::from([(
        (Chain::Base, usdc, weth, 125_000u128),
        SwapGroupQuote {
            merged_expected_out: 62_500,
            merged_gas_units: 300_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    )]));
    let planner = FlowPlanner::new(cfg);
    let mut out1 = planner.plan(arena.clone(), Vec::new()).unwrap();
    let out2 = planner.plan(arena, Vec::new()).unwrap();
    assert_eq!(out1.response.schema_version, SCHEMA_VERSION);
    assert_eq!(out1.response.plan_id, out2.response.plan_id);
    assert!(out1.ready_for_simulation && !out1.response.can_approve);

    // Lower & simulate EVERY planned bundle via real hpm-lowering + real compiled Multicall3 in REVM 42!
    let mut pre_lowering_clone = out1.clone();
    let real_sims = common::lower_and_simulate_synthetic_plan_bundles(&mut out1).unwrap();
    let atts = common::attestations_for(&real_sims);
    let now = real_sims.first().map_or(0, |s| s.valid_now_secs);
    // Unlowered planned response MUST fail closed even with real lowered attestations!
    assert!(!recompute_plan_output_approval_eligibility(
        &mut pre_lowering_clone,
        &atts,
        now
    ));
    assert!(!recompute_plan_output_approval_eligibility(
        &mut out1,
        &[],
        now
    ));
    assert!(recompute_plan_output_approval_eligibility(
        &mut out1, &atts, now
    ));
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
fn pass2_fc06_rejects_single_sided_vault_share_witness_and_verifies_erc4626_math() {
    let usdc = base_usdc();
    let rate_proof = CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault: VAULT,
        snapshot_block_hash: B256::repeat_byte(0x11),
        total_assets: 1_000_000,
        total_shares: 1_000_000,
    };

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
                checkpoint: CheckpointSensitivity::PreservedByWitness { proof: rate_proof },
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
    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.pinned_vault_rates.insert(
        (Chain::Base, VAULT),
        PinnedVaultRate {
            snapshot_block_hash: B256::repeat_byte(0x11),
            total_assets: 1_000_000,
            total_shares: 1_000_000,
        },
    );
    let single_out = FlowPlanner::new(cfg.clone())
        .plan(single_arena, Vec::new())
        .unwrap();
    assert_eq!(
        single_out.response.optimization_summary.netted_flows.len(),
        0
    );

    // Dual-sided matching pinned exact ERC-4626 share-rate proof satisfies both floors and nets cleanly!
    let mut dual_arena = FlowDagArena::new();
    for (name, kind, dir) in [
        ("v_s", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("v_d", FlowNodeKind::Deposit, FlowDirection::Demand),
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
                    checkpoint: CheckpointSensitivity::PreservedByWitness { proof: rate_proof },
                },
            ))
            .unwrap();
    }
    let dual_out = FlowPlanner::new(cfg).plan(dual_arena, Vec::new()).unwrap();
    assert_eq!(dual_out.response.optimization_summary.netted_flows.len(), 1);
    let witness = dual_out.rewrite_witnesses.first().unwrap();
    assert_eq!(
        witness.checkpoint_status,
        CheckpointSensitivity::PreservedByWitness { proof: rate_proof }
    );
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
                amount_resolution: AmountResolution::Resolved,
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
                amount_resolution: AmountResolution::Resolved,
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
                amount_resolution: AmountResolution::Resolved,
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
                amount_resolution: AmountResolution::Resolved,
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
            amount_resolution: AmountResolution::Resolved,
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
        Some(Availability::AfterReceipt(BoundaryId(0)))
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

#[test]
fn pass1_prevents_cycle_on_pure_intermediate() {
    let usdc = base_usdc();
    let snap = B256::repeat_byte(0x77);
    let read_a = FlowNodePayload::OffchainRead {
        snapshot_id: snap,
        target: ROUTER,
        selector: [0x11, 0x22, 0x33, 0x44],
        encoded_args: Bytes::from_static(&[1]),
    };

    // Case 1: R1 -> pure_math -> R2 MUST NOT contract R1 and R2 (would form R1 -> pure -> R1!).
    let mut arena = FlowDagArena::new();
    let r1 = arena
        .push_vertex(make_vertex(
            "r1",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_a.clone(),
        ))
        .unwrap();
    let pure_mid = arena
        .push_vertex(make_vertex(
            "pure_mid",
            FlowNodeKind::CompilePure,
            Chain::Base,
            None,
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let r2 = arena
        .push_vertex(make_vertex(
            "r2",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_a,
        ))
        .unwrap();
    for (u, v) in [(r1, pure_mid), (pure_mid, r2)] {
        arena
            .push_edge(FlowGraphEdge {
                from: u,
                to: v,
                kind: DependencyKind::RuntimeBinding,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }
    let out1 = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out1.response.optimization_summary.pooled_reads_count, 0);
}

#[test]
fn pass1_prevents_cross_group_contraction_cycle() {
    let usdc = base_usdc();
    let snap = B256::repeat_byte(0x77);
    let read_a = FlowNodePayload::OffchainRead {
        snapshot_id: snap,
        target: ROUTER,
        selector: [0x11, 0x22, 0x33, 0x44],
        encoded_args: Bytes::from_static(&[1]),
    };
    let read_b = FlowNodePayload::OffchainRead {
        snapshot_id: snap,
        target: ROUTER,
        selector: [0x55, 0x66, 0x77, 0x88],
        encoded_args: Bytes::from_static(&[2]),
    };

    // Cross-group cycle hazard A1 -> B1 and B2 -> A2: contracting BOTH would form A <-> B!
    let mut cross = FlowDagArena::new();
    let a1 = cross
        .push_vertex(make_vertex(
            "a1",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_a.clone(),
        ))
        .unwrap();
    let b1 = cross
        .push_vertex(make_vertex(
            "b1",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_b.clone(),
        ))
        .unwrap();
    let b2 = cross
        .push_vertex(make_vertex(
            "b2",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_b,
        ))
        .unwrap();
    let a2 = cross
        .push_vertex(make_vertex(
            "a2",
            FlowNodeKind::OffchainRead,
            Chain::Base,
            None,
            read_a,
        ))
        .unwrap();
    for (u, v) in [(a1, b1), (b2, a2)] {
        cross
            .push_edge(FlowGraphEdge {
                from: u,
                to: v,
                kind: DependencyKind::SnapshotGuard,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }
    let out2 = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(cross, Vec::new())
        .unwrap();
    assert!(out2.arena.topo_order_verified().is_ok());
    assert!(out2.response.optimization_summary.pooled_reads_count <= 1);
}

#[test]
fn pass2_fc06_rejects_degenerate_witness_tampered_entitlement_and_node_mismatch() {
    let usdc = base_usdc();
    let vault = address!("8888888888888888888888888888888888888888");
    let rate_proof = CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault,
        snapshot_block_hash: B256::repeat_byte(0xAA),
        total_assets: 1_000_000,
        total_shares: 1_000_000,
    };

    let sup_node = make_vertex(
        "vs_sup",
        FlowNodeKind::Withdraw,
        Chain::Base,
        Some("p_sup"),
        FlowNodePayload::TokenObligation {
            asset: usdc,
            direction: FlowDirection::Supply,
            amount: 500,
            min_child_output: 490,
            entitlement: EntitlementClass::VaultShare { vault },
            checkpoint: CheckpointSensitivity::PreservedByWitness { proof: rate_proof },
        },
    );
    let dem_node = make_vertex(
        "vs_dem",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("p_dem"),
        FlowNodePayload::TokenObligation {
            asset: usdc,
            direction: FlowDirection::Demand,
            amount: 400,
            min_child_output: 395,
            entitlement: EntitlementClass::VaultShare { vault },
            checkpoint: CheckpointSensitivity::PreservedByWitness { proof: rate_proof },
        },
    );

    let mut arena = FlowDagArena::new();
    let s_idx = arena.push_vertex(sup_node.clone()).unwrap();
    let c_idx = arena.push_vertex(dem_node.clone()).unwrap();
    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.pinned_vault_rates.insert(
        (Chain::Base, vault),
        PinnedVaultRate {
            snapshot_block_hash: B256::repeat_byte(0xAA),
            total_assets: 1_000_000,
            total_shares: 1_000_000,
        },
    );
    let out = FlowPlanner::new(cfg).plan(arena, Vec::new()).unwrap();
    let valid_w = out.rewrite_witnesses.first().unwrap().clone();
    assert!(validate_rewrite_witness(&valid_w).is_ok());

    let after_s = out.arena.get(s_idx).unwrap();
    let after_c = out.arena.get(c_idx).unwrap();
    assert!(
        validate_rewrite_witness_against_nodes(&sup_node, &dem_node, after_s, after_c, &valid_w)
            .is_ok()
    );

    // 1. Degenerate empty-ledger witness MUST be rejected!
    let mut empty_w = valid_w.clone();
    empty_w.position_inflows.clear();
    empty_w.position_outflows.clear();
    empty_w.witness_digest = empty_w.compute_digest();
    assert!(validate_rewrite_witness(&empty_w).is_err());

    // 2. Tampering entitlement without recomputing digest MUST fail!
    let mut ent_tampered = valid_w.clone();
    ent_tampered.entitlement = EntitlementClass::FungibleWallet;
    assert!(validate_rewrite_witness(&ent_tampered).is_err());

    // 3. VaultShare with zero consumer checkpoint evidence MUST fail even with recomputed digest!
    let mut zero_ev = valid_w.clone();
    zero_ev.consumer_checkpoint_evidence = B256::ZERO;
    zero_ev.witness_digest = zero_ev.compute_digest();
    assert!(validate_rewrite_witness(&zero_ev).is_err());

    // 4. Node authentication rejects fabricated before balances!
    let mut wrong_before = sup_node;
    if let FlowNodePayload::TokenObligation { amount, .. } = &mut wrong_before.payload {
        *amount = 999;
    }
    assert!(
        validate_rewrite_witness_against_nodes(
            &wrong_before,
            &dem_node,
            after_s,
            after_c,
            &valid_w
        )
        .is_err()
    );
}

#[test]
fn pass3_requires_pinned_quote_and_seals_strongest_child_floor_9_to_1() {
    let usdc = base_usdc();
    let weth = base_weth();
    assert_eq!(
        compute_strongest_child_aggregate_floor(&[9, 1], &[80, 10], 10).unwrap(),
        100
    );

    let build_arena = || {
        let mut arena = FlowDagArena::new();
        for (lbl, pos, amt_in, exp_out, min_out) in
            [("s1", "p1", 9, 85, 80), ("s2", "p2", 1, 10, 10)]
        {
            arena
                .push_vertex(make_vertex(
                    lbl,
                    FlowNodeKind::ConvexSwap,
                    Chain::Base,
                    Some(pos),
                    FlowNodePayload::SwapLeg {
                        asset_in: usdc,
                        asset_out: weth,
                        amount_in: amt_in,
                        expected_out: exp_out,
                        min_amount_out: min_out,
                        exact_min_amount_out: None,
                        max_slippage_bps: 100,
                        isolated_gas_units: 140_000,
                    },
                ))
                .unwrap();
        }
        arena
    };

    // 1. Default fail-closed ExplicitQuotes with no pinned quote MUST NOT merge!
    let unquoted = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(build_arena(), Vec::new())
        .unwrap();
    assert_eq!(unquoted.response.optimization_summary.merged_swap_groups, 0);

    // 2. Pinned quote Q = 95 satisfies sum(m_i) = 90 but violates Child 2 pro-rata floor!
    let mut cfg_low = FlowPlannerConfig::new(usdc);
    cfg_low.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(BTreeMap::from([(
        (Chain::Base, usdc, weth, 10u128),
        SwapGroupQuote {
            merged_expected_out: 95,
            merged_gas_units: 160_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    )]));
    let low_out = FlowPlanner::new(cfg_low)
        .plan(build_arena(), Vec::new())
        .unwrap();
    assert_eq!(low_out.response.optimization_summary.merged_swap_groups, 0);

    // 3. Pinned quote Q = 100 merges AND seals aggregate floor = 100 (NOT 90)!
    let mut cfg_ok = FlowPlannerConfig::new(usdc);
    cfg_ok.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(BTreeMap::from([(
        (Chain::Base, usdc, weth, 10u128),
        SwapGroupQuote {
            merged_expected_out: 100,
            merged_gas_units: 160_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    )]));
    let ok_out = FlowPlanner::new(cfg_ok)
        .plan(build_arena(), Vec::new())
        .unwrap();
    assert_eq!(ok_out.response.optimization_summary.merged_swap_groups, 1);
    let cons = ok_out.swap_consolidations.first().unwrap();
    assert_eq!(cons.sealed_aggregate_floor, 100);
    assert!(matches!(
        ok_out.arena.get(cons.consolidated_node).map(|v| &v.payload),
        Some(FlowNodePayload::SwapLeg {
            min_amount_out: 100,
            ..
        })
    ));
}

#[test]
fn pass4_chains_exclusive_writers_and_flags_cross_margin_inversion() {
    let usdc = base_usdc();
    let weth = base_weth();

    // 1. Incomparable exclusive writers B -> A and B -> C on NonceDomain MUST be totally ordered.
    let mut arena = FlowDagArena::new();
    let nonce_lock = ResourceAccess {
        key: ResourceKey::NonceDomain {
            chain: Chain::Base,
            sender: OWNER,
        },
        mode: AccessMode::Write,
    };
    let mut ids = Vec::new();
    for lbl in ["b", "a", "c"] {
        let mut v = make_vertex(
            lbl,
            FlowNodeKind::Deposit,
            Chain::Base,
            None,
            FlowNodePayload::Generic,
        );
        v.resources.push(nonce_lock);
        ids.push(arena.push_vertex(v).unwrap());
    }
    let (ib, ia, ic) = (
        *ids.first().unwrap(),
        *ids.get(1).unwrap(),
        *ids.get(2).unwrap(),
    );
    for to in [ia, ic] {
        arena
            .push_edge(FlowGraphEdge {
                from: ib,
                to,
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    assert!(out.arena.has_path(ia, ic) || out.arena.has_path(ic, ia));

    // 2. Cross-margin AaveV3 Withdraw -> Repay MUST emit Severity::Error (E5001) even with distinct markets!
    let mut lend = FlowDagArena::new();
    let w = lend
        .push_vertex(make_vertex(
            "w_aave",
            FlowNodeKind::Withdraw,
            Chain::Base,
            None,
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::AaveV3,
                market: B256::repeat_byte(0x01),
                asset: weth,
                amount: 100,
            },
        ))
        .unwrap();
    let r = lend
        .push_vertex(make_vertex(
            "r_aave",
            FlowNodeKind::Repay,
            Chain::Base,
            None,
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::AaveV3,
                market: B256::repeat_byte(0x02),
                asset: usdc,
                amount: 100,
            },
        ))
        .unwrap();
    lend.push_edge(FlowGraphEdge {
        from: w,
        to: r,
        kind: DependencyKind::TokenFlow,
        asset: None,
        amount_raw: None,
        base_value_raw: None,
    })
    .unwrap();
    let lend_out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(lend, Vec::new())
        .unwrap();
    assert!(
        lend_out
            .response
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E5001 && d.severity == Severity::Error)
    );
}

#[test]
fn pass4_rejects_wallet_balance_reservation_u128_overflow() {
    let usdc = base_usdc();
    let mut ovf = FlowDagArena::new();
    for lbl in ["o1", "o2"] {
        let mut v = make_vertex(
            lbl,
            FlowNodeKind::Deposit,
            Chain::Base,
            None,
            FlowNodePayload::LendingAction {
                protocol: ProtocolId::AaveV3,
                market: B256::ZERO,
                asset: usdc,
                amount: u128::MAX,
            },
        );
        v.resources.push(ResourceAccess {
            key: ResourceKey::WalletBalance {
                chain: Chain::Base,
                owner: OWNER,
                asset: usdc,
            },
            mode: AccessMode::Write,
        });
        let _ = ovf.push_vertex(v).unwrap();
    }
    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.observed_balances
        .insert((Chain::Base, OWNER, usdc), u128::MAX);
    assert!(matches!(
        FlowPlanner::new(cfg).plan(ovf, Vec::new()),
        Err(FlowGraphError::CapacityExceeded)
    ));
}

#[expect(
    clippy::too_many_arguments,
    reason = "concise test builder avoiding duplicated BridgeLeg literals"
)]
fn make_bridge_leg(
    label: &str,
    pos: Option<&str>,
    source_chain: Chain,
    dest_chain: Chain,
    asset_in: AssetId,
    asset_out: AssetId,
    amount: u128,
    min_dest_amount: u128,
    intermediate_yield: IntermediateYieldRequirement,
) -> FlowVertex {
    make_vertex(
        label,
        FlowNodeKind::Bridge,
        source_chain,
        pos,
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain,
            dest_chain,
            asset_family: "USDC".to_owned(),
            asset_in,
            asset_out,
            amount,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount,
            expected_p50_secs: 40,
            expected_p95_secs: 120,
            intermediate_yield,
        },
    )
}

#[test]
fn pass5_preserves_yield_hop_and_recomputes_the_residual_floor() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();

    // 1. Bidirectional bridge with IntermediateYieldRequirement::Required MUST NOT cancel!
    let mut arena = FlowDagArena::new();
    arena
        .push_vertex(make_bridge_leg(
            "b_fwd",
            Some("p1"),
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            1_000,
            990,
            IntermediateYieldRequirement::Required,
        ))
        .unwrap();
    arena
        .push_vertex(make_bridge_leg(
            "b_rev",
            Some("p2"),
            Chain::Base,
            Chain::EthereumMainnet,
            usdc_base,
            usdc_eth,
            400,
            396,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let y_out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(
        y_out.response.optimization_summary.eliminated_bridges_count,
        0
    );

    // 2. The residual bears the original five-unit fee.
    let mut prop_arena = FlowDagArena::new();
    let f = prop_arena
        .push_vertex(make_bridge_leg(
            "p_fwd",
            Some("pf"),
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            1_000,
            995,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    prop_arena
        .push_vertex(make_bridge_leg(
            "p_rev",
            Some("pr"),
            Chain::Base,
            Chain::EthereumMainnet,
            usdc_base,
            usdc_eth,
            400,
            398,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let p_out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(prop_arena, Vec::new())
        .unwrap();
    assert!(matches!(
        p_out.arena.get(f).map(|v| &v.payload),
        Some(FlowNodePayload::BridgeLeg {
            amount: 600,
            min_dest_amount: 595,
            ..
        })
    ));
}

#[test]
fn pass5_enforces_multihop_destination_admission_on_relay_chain() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();
    let usdc_arb = AssetId::erc20(
        Chain::ArbitrumOne,
        address!("af88d065e77c8cC2239327C5EDb3A432268e5831"),
    );
    let mut mh = FlowDagArena::new();
    let leg1 = mh
        .push_vertex(make_bridge_leg(
            "eth_to_base",
            None,
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            500,
            495,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let leg2 = mh
        .push_vertex(make_bridge_leg(
            "base_to_arb",
            None,
            Chain::Base,
            Chain::ArbitrumOne,
            usdc_base,
            usdc_arb,
            200,
            198,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let base_indep = mh
        .push_vertex(make_vertex(
            "base_unverified_pre",
            FlowNodeKind::Deposit,
            Chain::Base,
            None,
            FlowNodePayload::Generic,
        ))
        .unwrap();
    mh.push_edge(FlowGraphEdge {
        from: leg1,
        to: leg2,
        kind: DependencyKind::TokenFlow,
        asset: Some(usdc_base),
        amount_raw: Some(200),
        base_value_raw: None,
    })
    .unwrap();
    let mh_out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(mh, Vec::new())
        .unwrap();
    assert_eq!(mh_out.arena.get(base_indep).map(|v| v.wave), Some(1));
}

#[test]
fn pass5_splits_cyclic_bundle_contraction_a1_b1_a2_and_honors_batch_id() {
    let usdc = base_usdc();
    let mut arena = FlowDagArena::new();

    let mut a1 = make_vertex(
        "a1",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::Generic,
    );
    a1.target = ExecutionTarget::Weiroll;
    let mut b1 = make_vertex(
        "b1",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::Generic,
    );
    b1.target = ExecutionTarget::Multicall3;
    let mut a2 = make_vertex(
        "a2",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::Generic,
    );
    a2.target = ExecutionTarget::Weiroll;

    let mut k1 = make_vertex(
        "k1",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::Generic,
    );
    k1.batch_id = Some(BatchId(10));
    let mut k2 = make_vertex(
        "k2",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::Generic,
    );
    k2.batch_id = Some(BatchId(11));

    let ia1 = arena.push_vertex(a1).unwrap();
    let ib1 = arena.push_vertex(b1).unwrap();
    let ia2 = arena.push_vertex(a2).unwrap();
    let ik1 = arena.push_vertex(k1).unwrap();
    let ik2 = arena.push_vertex(k2).unwrap();
    for (u, v) in [(ia1, ib1), (ib1, ia2)] {
        arena
            .push_edge(FlowGraphEdge {
                from: u,
                to: v,
                kind: DependencyKind::TokenFlow,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena, Vec::new())
        .unwrap();
    let ba1 = out.arena.get(ia1).and_then(|v| v.bundle_id).unwrap();
    let bb1 = out.arena.get(ib1).and_then(|v| v.bundle_id).unwrap();
    let ba2 = out.arena.get(ia2).and_then(|v| v.bundle_id).unwrap();
    assert_ne!(ba1, ba2);
    assert_ne!(ba1, bb1);
    assert_ne!(bb1, ba2);

    let bk1 = out.arena.get(ik1).and_then(|v| v.bundle_id).unwrap();
    let bk2 = out.arena.get(ik2).and_then(|v| v.bundle_id).unwrap();
    assert_ne!(bk1, bk2);
}

#[expect(
    clippy::too_many_arguments,
    reason = "concise test builder for synthetic ActionGraph IrNodes"
)]
fn make_ir_node(
    label: &str,
    chain: Chain,
    op: IrOp,
    inputs: SmallVec<[hpm_execution_ir::ValueId; 4]>,
    stage: Stage,
    provenance: AvailabilityProvenance,
    execution_target: Option<ExecutionTarget>,
    batch_id: Option<BatchId>,
) -> IrNode {
    let availability = provenance.primary_availability();
    let effects = if stage == Stage::Const {
        EffectSet::from_bits(EffectSet::PURE)
    } else {
        EffectSet::from_bits(EffectSet::ONCHAIN_WRITE)
    };
    IrNode {
        id: NodeId(0),
        label: label.to_owned(),
        chain,
        op,
        inputs,
        outputs: SmallVec::new(),
        stage,
        availability,
        provenance,
        execution_target,
        batch_id,
        produced_boundary: None,
        effects,
        custody: None,
        resources: SmallVec::new(),
        entitlements: SmallVec::new(),
        source_span: None,
    }
}

#[test]
fn makina_target_alone_leaves_lifted_nodes_unlocked() {
    let mut graph = ActionGraph::new();
    let target = ExecutionTarget::Makina {
        dialect: hpm_domain::MakinaDialect::MakinaCoreV2,
    };
    let _ = graph
        .push_node(make_ir_node(
            "makina_unbound",
            Chain::Base,
            IrOp::ConstLiteral {
                canonical_bytes: vec![0],
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::default(),
            Some(target),
            None,
        ))
        .expect("IR node");
    let arena =
        FlowDagArena::from_action_graph(&graph, target, OWNER, EXECUTOR).expect("flow graph");
    assert_eq!(
        arena.get(GraphIdx(0)).expect("node").makina_lock,
        MakinaLockStatus::Unlocked
    );
}

#[test]
fn blocker2_from_action_graph_resolves_bridge_ssa_preserves_target_and_emits_boundary() {
    let weth_eth = mainnet_weth();
    let weth_base = base_weth();
    let usdc_base = base_usdc();

    let mut graph = ActionGraph::new();
    let mut lit_bytes = vec![2u8];
    lit_bytes.extend_from_slice(&U256::from(1_000_000_000_000_000_000u128).to_be_bytes::<32>());
    let c_id = graph
        .push_node(make_ir_node(
            "amt_1_weth",
            Chain::EthereumMainnet,
            IrOp::ConstLiteral {
                canonical_bytes: lit_bytes,
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .unwrap();
    let amt_val = graph
        .push_value(
            c_id,
            IrType::Quantity { asset: weth_eth },
            Stage::Const,
            Availability::Const,
        )
        .unwrap();
    let mut bridge_node = make_ir_node(
        "bridge_eth_base",
        Chain::EthereumMainnet,
        IrOp::Bridge {
            protocol: ProtocolId::AcrossV3,
            dest_chain: Chain::Base,
            asset_in: weth_eth,
            asset_out: weth_base,
        },
        smallvec![amt_val],
        Stage::Transaction,
        AvailabilityProvenance::in_tx(BatchId(7)),
        Some(ExecutionTarget::Multicall3),
        Some(BatchId(7)),
    );
    bridge_node.produced_boundary = Some(BoundaryId(5));
    let b_id = graph.push_node(bridge_node).unwrap();
    let dest_prov = AvailabilityProvenance::after_receipt(BoundaryId(5));
    let s_id = graph
        .push_node(make_ir_node(
            "swap_on_base",
            Chain::Base,
            IrOp::Swap {
                asset_in: weth_base,
                asset_out: usdc_base,
                max_slippage_bps: 50,
                min_amount_out: None,
            },
            SmallVec::new(),
            Stage::Transaction,
            dest_prov,
            Some(ExecutionTarget::Weiroll),
            Some(BatchId(8)),
        ))
        .unwrap();
    graph
        .push_edge(b_id, s_id, DependencyKind::TokenFlow)
        .unwrap();

    let arena =
        FlowDagArena::from_action_graph(&graph, ExecutionTarget::Weiroll, OWNER, EXECUTOR).unwrap();
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena, Vec::new())
        .unwrap();
    assert!(out.ready_for_simulation);
    assert_eq!(out.response.dag.async_boundaries.len(), 1);
    assert_eq!(
        out.response
            .dag
            .async_boundaries
            .first()
            .map(|b| b.boundary_id),
        Some(5)
    );
    assert!(!out.response.can_approve);
    let src_bundle = out
        .response
        .dag
        .atomic_bundles
        .iter()
        .find(|b| b.chain == Chain::EthereumMainnet)
        .unwrap();
    assert_eq!(src_bundle.target, ExecutionTarget::Multicall3);
    let dst_bundle = out
        .response
        .dag
        .atomic_bundles
        .iter()
        .find(|b| b.chain == Chain::Base)
        .unwrap();
    assert_eq!(dst_bundle.wave, 1);
    assert_eq!(dst_bundle.required_boundaries, vec![BoundaryId(5)]);
}

#[test]
fn blocker2_unresolved_param_hole_bridge_still_emits_boundary_and_blocks_approval() {
    let weth_eth = mainnet_weth();
    let weth_base = base_weth();
    let usdc_base = base_usdc();

    let mut graph = ActionGraph::new();
    let p_id = graph
        .push_node(make_ir_node(
            "param_amount",
            Chain::EthereumMainnet,
            IrOp::ParamHole {
                name: "bridge_amt".to_owned(),
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .unwrap();
    let p_val = graph
        .push_value(
            p_id,
            IrType::Quantity { asset: weth_eth },
            Stage::Const,
            Availability::Const,
        )
        .unwrap();
    let b_id = graph
        .push_node(make_ir_node(
            "unresolved_bridge",
            Chain::EthereumMainnet,
            IrOp::Bridge {
                protocol: ProtocolId::AcrossV3,
                dest_chain: Chain::Base,
                asset_in: weth_eth,
                asset_out: weth_base,
            },
            smallvec![p_val],
            Stage::Transaction,
            AvailabilityProvenance::const_empty(),
            Some(ExecutionTarget::Weiroll),
            None,
        ))
        .unwrap();
    let d_id = graph
        .push_node(make_ir_node(
            "dest_swap",
            Chain::Base,
            IrOp::Swap {
                asset_in: weth_base,
                asset_out: usdc_base,
                max_slippage_bps: 50,
                min_amount_out: None,
            },
            SmallVec::new(),
            Stage::Transaction,
            AvailabilityProvenance::const_empty(),
            Some(ExecutionTarget::Weiroll),
            None,
        ))
        .unwrap();
    graph
        .push_edge(b_id, d_id, DependencyKind::TokenFlow)
        .unwrap();

    let arena =
        FlowDagArena::from_action_graph(&graph, ExecutionTarget::Weiroll, OWNER, EXECUTOR).unwrap();
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out.response.dag.async_boundaries.len(), 1);
    assert!(!out.ready_for_simulation);
    assert!(!out.response.can_approve);
    assert!(
        out.response
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E4007)
    );
}

const E2E_BRIDGE_HCL: &str = r#"
workspace "e2e" {
  default_backend = "multicall3"
}
asset "weth_mainnet" {
  chain    = "mainnet"
  address  = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
  decimals = 18
}
asset "usdc_mainnet" {
  chain    = "mainnet"
  address  = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
  decimals = 6
}
asset "weth_base" {
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}
asset "usdc_base" {
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}
contract "router_base" {
  chain            = "base"
  address          = "0x6111111111111111111111111111111111111111"
  runtime_bytecode = "0x608060405200"
  signatures       = ["join(uint256 a, uint256 b)"]
}
swap "s1" {
  chain     = "mainnet"
  asset_in  = asset.weth_mainnet
  asset_out = asset.usdc_mainnet
  amount_in = units("1.0", asset.weth_mainnet)
}
bridge "b1" {
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.weth_mainnet
  asset_out    = asset.weth_base
  amount       = units("1.5", asset.weth_mainnet)
}
bridge "b2" {
  source_chain = "mainnet"
  dest_chain   = "base"
  asset_in     = asset.usdc_mainnet
  asset_out    = asset.usdc_base
  amount       = units("2000.0", asset.usdc_mainnet)
}
call "join_bridges" {
  call = router_base::join(bridge.b1.outputs.dest_amount, bridge.b2.outputs.dest_amount)
}
"#;

const ROUTER_BASE_ADDR: Address = address!("6111111111111111111111111111111111111111");

fn compile_and_plan_e2e_bridge()
-> Result<(hpm_hcl::CompiledProgram, hpm_flow::FlowPlanOutput), String> {
    let compiled = hpm_hcl::compile_str(
        "e2e_bridge_parity.hcl",
        E2E_BRIDGE_HCL,
        None,
        &hpm_hcl::CompileOptions::default(),
    );
    let prog = compiled
        .program
        .ok_or_else(|| format!("HCL compile failed: {:?}", compiled.diagnostics))?;
    let arena = FlowDagArena::from_program_ir(
        &prog.ir,
        ExecutionTarget::Multicall3,
        OWNER,
        common::MC3_STUB_ADDR,
    )
    .map_err(|e| format!("from_program_ir failed: {e:?}"))?;
    let mut cfg = FlowPlannerConfig::new(base_usdc());
    cfg.observed_balances.insert(
        (Chain::EthereumMainnet, Address::ZERO, mainnet_weth()),
        10_000_000_000_000_000_000,
    );
    cfg.observed_balances.insert(
        (Chain::EthereumMainnet, Address::ZERO, eth_usdc()),
        10_000_000_000,
    );
    let out = FlowPlanner::new(cfg)
        .plan(arena, Vec::new())
        .map_err(|e| format!("plan failed: {e:?}"))?;
    Ok((prog, out))
}

#[test]
fn blocker2_e2e_hcl_compiled_bridge_preserves_1_to_1_boundary_ids_and_certificate_gate() {
    let (prog, mut out) = compile_and_plan_e2e_bridge().unwrap();
    assert_eq!(out.program_id, prog.program_id);
    assert!(
        out.ready_for_simulation,
        "diags: {:?}",
        out.response.diagnostics
    );
    let boundary_ids: Vec<u32> = out
        .response
        .dag
        .async_boundaries
        .iter()
        .map(|b| b.boundary_id)
        .collect();
    assert_eq!(boundary_ids, vec![1, 2]);
    let dst = out
        .response
        .dag
        .atomic_bundles
        .iter()
        .find(|b| b.chain == Chain::Base)
        .unwrap();
    assert_eq!(dst.wave, 1);
    assert_eq!(dst.required_boundaries, vec![BoundaryId(1), BoundaryId(2)]);

    // Real full pipeline: compiled HCL IR -> real Multicall3 aggregate3 -> real Solidity targets +
    // HpmPostConditionGuard inside REVM 42 -> SimulationCertificate -> approval!
    let mut pre_lowering = out.clone();
    let sims = common::lower_and_simulate_program_bundles(&prog.ir, &mut out).unwrap();
    assert!(sims.iter().any(|s| {
        s.executed_targets.contains(&common::TEST_SWAP_ROUTER)
            && s.executed_targets.contains(&common::TEST_BRIDGE_SPOKE)
    }));
    assert!(
        sims.iter()
            .any(|s| s.executed_targets.contains(&ROUTER_BASE_ADDR))
    );
    let atts = common::attestations_for(&sims);
    let now = sims.iter().map(|s| s.valid_now_secs).min().unwrap();
    let expired = sims
        .iter()
        .map(|s| s.expires_at_unix_secs)
        .max()
        .unwrap()
        .saturating_add(1);

    // 1. Pre-lowering plan fails closed even with real lowered attestations.
    assert!(!recompute_plan_output_approval_eligibility(
        &mut pre_lowering,
        &atts,
        now
    ));
    // 2. Mutating 1 bit of LoweredBundle tx calldata keeps can_approve == false (FC-01/B2)!
    let tampered_bundle = common::clone_with_flipped_tx_byte(&sims.first().unwrap().sealed.bundle);
    let mut mutated_atts = atts.clone();
    if let Some(first) = mutated_atts.first_mut() {
        first.lowered_bundle = &tampered_bundle;
    }
    assert!(!recompute_plan_output_approval_eligibility(
        &mut out,
        &mutated_atts,
        now
    ));
    // 3. Wrong external expected_approval_digest and expired timestamp both keep can_approve == false!
    let mut bad_digest = atts.clone();
    if let Some(first) = bad_digest.first_mut() {
        first.expected_approval_digest = B256::repeat_byte(0xFE);
    }
    assert!(!recompute_plan_output_approval_eligibility(
        &mut out,
        &bad_digest,
        now
    ));
    assert!(!recompute_plan_output_approval_eligibility(
        &mut out, &atts, expired
    ));
    // 4. Real unmutated LoweredBundles + real REVM 42 certificates unlock approval!
    assert!(recompute_plan_output_approval_eligibility(
        &mut out, &atts, now
    ));
    assert!(out.response.can_approve);
}

#[test]
fn blocker2_approval_rejects_lowered_bundle_from_different_program_id() {
    let (prog, mut out) = compile_and_plan_e2e_bridge().unwrap();
    let wrong_program_id = hpm_domain::ProgramId(B256::repeat_byte(0xEE));
    assert_ne!(out.program_id, wrong_program_id);

    // Lower & simulate EVERY bundle cleanly in REVM 42, but stamped with a DIFFERENT ProgramId!
    let mut wrong_sims = Vec::with_capacity(out.response.dag.atomic_bundles.len());
    for bundle in &mut out.response.dag.atomic_bundles {
        let (calls, targets) =
            common::build_lowering_calls_from_program_ir(&prog.ir, bundle).unwrap();
        let sim = common::lower_and_simulate_bundle_in_revm(
            bundle,
            wrong_program_id,
            calls,
            &targets,
            None,
            None,
        )
        .unwrap();
        out.response.simulations.push(BundleSimulationRef {
            bundle_id: bundle.bundle_id,
            execution_id: sim.sealed.execution_id.0,
            passed: true,
        });
        wrong_sims.push(sim);
    }
    let atts = common::attestations_for(&wrong_sims);
    let now = wrong_sims.iter().map(|s| s.valid_now_secs).min().unwrap();
    // Even with valid REVM 42 certificates & matching execution_ids, wrong ProgramId MUST fail closed!
    assert!(!recompute_plan_output_approval_eligibility(
        &mut out, &atts, now
    ));
    assert!(!out.response.can_approve);
}

#[test]
fn blocker2_pass5_bridge_consolidation_remaps_consumer_boundary_ids_without_orphans() {
    let mut arena = FlowDagArena::new();
    let mut b1 = make_bridge_leg(
        "b1",
        Some("p1"),
        Chain::EthereumMainnet,
        Chain::Base,
        mainnet_weth(),
        base_weth(),
        1_500,
        1_490,
        IntermediateYieldRequirement::None,
    );
    b1.produced_boundary = Some(BoundaryId(1));
    let b1_idx = arena.push_vertex(b1).unwrap();

    let mut b2 = make_bridge_leg(
        "b2",
        Some("p2"),
        Chain::EthereumMainnet,
        Chain::Base,
        mainnet_weth(),
        base_weth(),
        2_000,
        1_980,
        IntermediateYieldRequirement::None,
    );
    b2.produced_boundary = Some(BoundaryId(2));
    let b2_idx = arena.push_vertex(b2).unwrap();

    let mut dest = make_vertex(
        "join_bridges",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("p_join"),
        FlowNodePayload::Generic,
    );
    dest.required_boundaries = smallvec![BoundaryId(1), BoundaryId(2)];
    dest.availability = Availability::AfterReceipt(BoundaryId(2));
    let dest_idx = arena.push_vertex(dest).unwrap();
    for from in [b1_idx, b2_idx] {
        arena
            .push_edge(FlowGraphEdge {
                from,
                to: dest_idx,
                kind: DependencyKind::TokenFlow,
                asset: Some(base_weth()),
                amount_raw: None,
                base_value_raw: None,
            })
            .unwrap();
    }

    let out = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    // Pass 5A-3 consolidates b2 (BoundaryId(2)) into b1 (BoundaryId(1)) AND remaps consumer!
    assert!(
        out.ready_for_simulation,
        "unexpected diagnostics: {:?}",
        out.response.diagnostics
    );
    assert_eq!(
        out.response.optimization_summary.eliminated_bridges_count,
        1
    );
    assert_eq!(
        out.response
            .dag
            .async_boundaries
            .iter()
            .map(|b| b.boundary_id)
            .collect::<Vec<_>>(),
        vec![1]
    );
    let dst_bundle = out
        .response
        .dag
        .atomic_bundles
        .iter()
        .find(|b| b.chain == Chain::Base)
        .unwrap();
    assert_eq!(dst_bundle.required_boundaries, vec![BoundaryId(1)]);
}

fn build_symbolic_borrow_cap_arena(
    usdc: AssetId,
    cap: u64,
) -> Result<(FlowDagArena, GraphIdx), String> {
    let mut graph = ActionGraph::new();
    let mut cap_bytes = vec![2u8];
    cap_bytes.extend_from_slice(&U256::from(cap).to_be_bytes::<32>());
    let cap_lit = graph
        .push_node(make_ir_node(
            "cap_const",
            Chain::Base,
            IrOp::ConstLiteral {
                canonical_bytes: cap_bytes,
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .map_err(|err| format!("{err:?}"))?;
    let cap_val = graph
        .push_value(
            cap_lit,
            IrType::Debt { asset: usdc },
            Stage::Const,
            Availability::Const,
        )
        .map_err(|err| format!("{err:?}"))?;
    let assert_id = graph
        .push_node(make_ir_node(
            "assert_borrow_cap_usdc",
            Chain::Base,
            IrOp::CheckedMath {
                builtin: "assert_borrow_cap".to_owned(),
            },
            smallvec![cap_val],
            Stage::Transaction,
            AvailabilityProvenance::in_tx(BatchId(1)),
            Some(ExecutionTarget::Multicall3),
            Some(BatchId(1)),
        ))
        .map_err(|err| format!("{err:?}"))?;
    let arena = FlowDagArena::from_action_graph(
        &graph,
        ExecutionTarget::Multicall3,
        OWNER,
        common::MC3_STUB_ADDR,
    )
    .map_err(|err| format!("{err:?}"))?;
    Ok((arena, GraphIdx(assert_id.0)))
}

#[test]
fn major_m7_symbolic_borrow_cap_lifts_to_assert_and_rejects_invalid_guard_proofs() {
    let usdc = base_usdc();
    let (mut arena, assert_idx) = build_symbolic_borrow_cap_arena(usdc, 50_000).unwrap();
    assert_eq!(
        arena.get(assert_idx).map(|v| v.kind),
        Some(FlowNodeKind::Assert)
    );
    let blocked = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(arena.clone(), Vec::new())
        .unwrap();
    assert!(!blocked.ready_for_simulation && !blocked.response.can_approve);
    assert!(
        blocked
            .response
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E5002)
    );

    let usdc_addr = address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    let (valid_cd, valid_commit) = encode_debt_cap_guard(usdc_addr, OWNER, U256::from(50_000u64));
    let mut bad_digest_commit = valid_commit.clone();
    bad_digest_commit.checks_digest = B256::repeat_byte(0xEE);
    let wrong_sel_cd = test_guard_abi::assertDeadlineCall {
        deadline: U256::from(1_795_000_300u64),
    }
    .abi_encode();
    let wrong_sel_commit = PostConditionCommitment {
        checks_digest: PostConditionCommitment::compute_checks_digest(&wrong_sel_cd),
        ..valid_commit
    };
    let (wrong_tok_cd, wrong_tok_commit) =
        encode_debt_cap_guard(ROUTER, OWNER, U256::from(50_000u64));
    let (wrong_acct_cd, wrong_acct_commit) =
        encode_debt_cap_guard(usdc_addr, OTHER_OWNER, U256::from(50_000u64));
    let (vacuous_cd, vacuous_commit) = encode_debt_cap_guard(usdc_addr, OWNER, U256::MAX);
    let (over_cap_cd, over_cap_commit) =
        encode_debt_cap_guard(usdc_addr, OWNER, U256::from(50_001u64));

    for (cd, commit) in [
        (&valid_cd, &bad_digest_commit),
        (&wrong_sel_cd, &wrong_sel_commit),
        (&wrong_tok_cd, &wrong_tok_commit),
        (&wrong_acct_cd, &wrong_acct_commit),
        (&vacuous_cd, &vacuous_commit),
        (&over_cap_cd, &over_cap_commit),
    ] {
        assert!(matches!(
            mark_borrow_cap_enforced_by_guard(&mut arena, assert_idx, usdc_addr, OWNER, commit, cd),
            Err(FlowGraphError::BorrowCapGuardVerificationFailed { .. })
        ));
    }
}

#[test]
fn major_m7_enforced_borrow_cap_requires_matching_lowered_guard_digest_at_approval() {
    let debt_token_addr = address!("4000000000000000000000000000000000000004");
    let debt_asset = AssetId::erc20(Chain::Base, debt_token_addr);
    let (mut arena, assert_idx) = build_symbolic_borrow_cap_arena(debt_asset, 50_000).unwrap();

    let hdr = common::snapshot_header_for(Chain::Base);
    let pc_bundle = hpm_lowering::PostConditionBundle {
        deadline: U256::from(hdr.timestamp.saturating_add(60)),
        debtTokenCaps: vec![hpm_lowering::DebtTokenCapCheck {
            debtToken: debt_token_addr,
            account: OWNER,
            maxDebtBalance: U256::from(50_000u64),
        }],
        ..hpm_lowering::PostConditionBundle::default()
    };
    let guard_spec = hpm_lowering::build_post_condition_guard_spec(common::GUARD_ADDR, &pc_bundle);
    let guard_cd = hpm_lowering::assertPostConditionsCall { bundle: pc_bundle }.abi_encode();
    let pc_commit = PostConditionCommitment {
        guard_address: common::GUARD_ADDR,
        mandatory_guard_call_index: 0,
        checks_digest: PostConditionCommitment::compute_checks_digest(&guard_cd),
        min_output_check_count: 0,
        codehash_pin_count: 0,
        health_check_count: 1,
    };
    mark_borrow_cap_enforced_by_guard(
        &mut arena,
        assert_idx,
        debt_token_addr,
        OWNER,
        &pc_commit,
        &guard_cd,
    )
    .unwrap();
    assert!(matches!(
        arena.get(assert_idx).map(|v| &v.payload),
        Some(FlowNodePayload::BorrowCapAssertion {
            enforcement: BorrowCapEnforcement::EnforcedByGuard {
                guard_address,
                checks_digest,
                debt_token,
                account,
                max_debt_raw: 50_000,
            },
            ..
        }) if *guard_address == common::GUARD_ADDR
            && *checks_digest == pc_commit.checks_digest
            && *debt_token == debt_token_addr
            && *account == OWNER
    ));

    let mut unblocked = FlowPlanner::new(FlowPlannerConfig::new(base_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    assert!(unblocked.ready_for_simulation && unblocked.required_bundle_guards.len() == 1);
    assert_eq!(
        unblocked
            .planned_bundles
            .first()
            .map(|p| p.required_guards.len()),
        Some(1)
    );

    // M7 negative test: swapping lowered bundle to a DIFFERENT checks_digest keeps can_approve == false!
    let mut swapped_plan = unblocked.clone();
    let swapped = common::lower_and_simulate_synthetic_plan_bundles(&mut swapped_plan).unwrap();
    let swapped_sim = swapped.first().unwrap();
    assert!(!recompute_plan_output_approval_eligibility(
        &mut swapped_plan,
        &[VerifiedBundleAttestation {
            lowered_bundle: &swapped_sim.sealed.bundle,
            expected_approval_digest: swapped_sim.expected_approval_digest,
            certificate: &swapped_sim.certificate,
        }],
        swapped_sim.valid_now_secs,
    ));

    // Matching lowered bundle carrying exact verified `DebtTokenCapCheck` unlocks approval in REVM 42!
    let (action_calls, action_targets) = common::default_action_calls();
    let matched_sim = common::lower_and_simulate_bundle_in_revm(
        unblocked.response.dag.atomic_bundles.first_mut().unwrap(),
        unblocked.program_id,
        action_calls,
        &action_targets,
        Some(guard_spec),
        Some((debt_token_addr, OWNER, U256::from(25_000u64))),
    )
    .unwrap();
    unblocked.response.simulations.push(BundleSimulationRef {
        bundle_id: 0,
        execution_id: matched_sim.sealed.execution_id.0,
        passed: true,
    });
    assert!(recompute_plan_output_approval_eligibility(
        &mut unblocked,
        &[VerifiedBundleAttestation {
            lowered_bundle: &matched_sim.sealed.bundle,
            expected_approval_digest: matched_sim.expected_approval_digest,
            certificate: &matched_sim.certificate,
        }],
        matched_sim.valid_now_secs,
    ));
}

#[test]
fn major_m9_fc06_rejects_unverified_checkpoint_node_and_insufficient_erc4626_rate() {
    let usdc = base_usdc();

    // 1. RewardCheckpointed referencing a non-existent gauge checkpoint node MUST NOT net!
    let mut bad_chk = FlowDagArena::new();
    let fake_proof = CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
        gauge: GAUGE,
        checkpoint_id: 9,
        checkpoint_node: GraphIdx(99),
    };
    for (name, kind, dir) in [
        ("s_chk", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("d_chk", FlowNodeKind::Deposit, FlowDirection::Demand),
    ] {
        let _ = bad_chk
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 10_000,
                    min_child_output: 10_000,
                    entitlement: EntitlementClass::RewardCheckpointed {
                        gauge: GAUGE,
                        checkpoint_id: 9,
                    },
                    checkpoint: CheckpointSensitivity::PreservedByWitness { proof: fake_proof },
                },
            ))
            .unwrap();
    }
    let out_chk = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(bad_chk, Vec::new())
        .unwrap();
    assert_eq!(out_chk.response.optimization_summary.netted_flows.len(), 0);

    // 2. VaultShare with ERC-4626 rate yielding fewer shares than min_child_output MUST NOT net!
    let mut bad_rate = FlowDagArena::new();
    let weak_rate = CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault: VAULT,
        snapshot_block_hash: B256::repeat_byte(0x22),
        total_assets: 2_000_000,
        total_shares: 1_000_000, // 0.5 shares/asset -> 10_000 assets yields only 5_000 shares < 9_900!
    };
    for (name, kind, dir) in [
        ("s_v", FlowNodeKind::Withdraw, FlowDirection::Supply),
        ("d_v", FlowNodeKind::Deposit, FlowDirection::Demand),
    ] {
        let _ = bad_rate
            .push_vertex(make_vertex(
                name,
                kind,
                Chain::Base,
                Some(name),
                FlowNodePayload::TokenObligation {
                    asset: usdc,
                    direction: dir,
                    amount: 10_000,
                    min_child_output: 9_900,
                    entitlement: EntitlementClass::VaultShare { vault: VAULT },
                    checkpoint: CheckpointSensitivity::PreservedByWitness { proof: weak_rate },
                },
            ))
            .unwrap();
    }
    let mut weak_cfg = FlowPlannerConfig::new(usdc);
    weak_cfg.pinned_vault_rates.insert(
        (Chain::Base, VAULT),
        PinnedVaultRate {
            snapshot_block_hash: B256::repeat_byte(0x22),
            total_assets: 2_000_000,
            total_shares: 1_000_000,
        },
    );
    let out_rate = FlowPlanner::new(weak_cfg)
        .plan(bad_rate, Vec::new())
        .unwrap();
    assert_eq!(out_rate.response.optimization_summary.netted_flows.len(), 0);
}

#[test]
fn major_m9_rejects_unpinned_mismatched_or_drifting_erc4626_vault_rate() {
    let usdc = base_usdc();
    let build_vault_arena = |proof: CheckpointInvarianceProof, amount: u128, min_out: u128| {
        let mut arena = FlowDagArena::new();
        for (name, kind, dir) in [
            ("v_s", FlowNodeKind::Withdraw, FlowDirection::Supply),
            ("v_d", FlowNodeKind::Deposit, FlowDirection::Demand),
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
                        amount,
                        min_child_output: min_out,
                        entitlement: EntitlementClass::VaultShare { vault: VAULT },
                        checkpoint: CheckpointSensitivity::PreservedByWitness { proof },
                    },
                ))
                .unwrap();
        }
        arena
    };

    let exact_proof = CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault: VAULT,
        snapshot_block_hash: B256::repeat_byte(0x55),
        total_assets: 1_000_000,
        total_shares: 1_000_000,
    };
    // 1. Unpinned VaultShare rate (not present in FlowPlannerConfig::pinned_vault_rates) -> rejected!
    let unpinned_out = FlowPlanner::new(FlowPlannerConfig::new(usdc))
        .plan(build_vault_arena(exact_proof, 10_000, 9_900), Vec::new())
        .unwrap();
    assert_eq!(
        unpinned_out
            .response
            .optimization_summary
            .netted_flows
            .len(),
        0
    );

    // 2. Snapshot mismatch against pinned rate -> rejected!
    let mut mismatch_cfg = FlowPlannerConfig::new(usdc);
    mismatch_cfg.pinned_vault_rates.insert(
        (Chain::Base, VAULT),
        PinnedVaultRate {
            snapshot_block_hash: B256::repeat_byte(0x99),
            total_assets: 1_000_000,
            total_shares: 1_000_000,
        },
    );
    let mismatch_out = FlowPlanner::new(mismatch_cfg)
        .plan(build_vault_arena(exact_proof, 10_000, 9_900), Vec::new())
        .unwrap();
    assert_eq!(
        mismatch_out
            .response
            .optimization_summary
            .netted_flows
            .len(),
        0
    );

    // 3. Pinned non-integral share ratio with rounding drift (10*2/3 => floor 6 != ceil 7) -> rejected!
    let drift_proof = CheckpointInvarianceProof::Erc4626ExactShareRate {
        vault: VAULT,
        snapshot_block_hash: B256::repeat_byte(0x66),
        total_assets: 3,
        total_shares: 2,
    };
    let mut drift_cfg = FlowPlannerConfig::new(usdc);
    drift_cfg.pinned_vault_rates.insert(
        (Chain::Base, VAULT),
        PinnedVaultRate {
            snapshot_block_hash: B256::repeat_byte(0x66),
            total_assets: 3,
            total_shares: 2,
        },
    );
    let drift_out = FlowPlanner::new(drift_cfg)
        .plan(build_vault_arena(drift_proof, 10, 5), Vec::new())
        .unwrap();
    assert_eq!(
        drift_out.response.optimization_summary.netted_flows.len(),
        0
    );
}

#[test]
fn major_m9_rejects_parallel_downstream_wrong_account_or_non_executable_checkpoint_claim() {
    let usdc = base_usdc();
    let run_case = |claim_kind: FlowNodeKind, claim_owner: Address, edge_mode: u8| -> usize {
        let mut arena = FlowDagArena::new();
        let mut claim = make_vertex(
            "chk_claim",
            claim_kind,
            Chain::Base,
            Some("chk"),
            FlowNodePayload::GaugeClaim {
                protocol: ProtocolId::AerodromeV2,
                gauge: GAUGE,
                reward_asset: usdc,
            },
        );
        claim.stage = Stage::Transaction;
        claim.sender = claim_owner;
        claim.custody = Some(CustodyDomain {
            chain: Chain::Base,
            owner: claim_owner,
            scope_tag: "treasury".to_owned(),
        });
        let claim_idx = arena.push_vertex(claim).unwrap();
        let proof = CheckpointInvarianceProof::ScheduledOnchainCheckpoint {
            gauge: GAUGE,
            checkpoint_id: 7,
            checkpoint_node: claim_idx,
        };
        let mut ob_nodes = Vec::new();
        for (name, kind, dir) in [
            ("s", FlowNodeKind::Withdraw, FlowDirection::Supply),
            ("d", FlowNodeKind::Deposit, FlowDirection::Demand),
        ] {
            let idx = arena
                .push_vertex(make_vertex(
                    name,
                    kind,
                    Chain::Base,
                    Some(name),
                    FlowNodePayload::TokenObligation {
                        asset: usdc,
                        direction: dir,
                        amount: 10_000,
                        min_child_output: 10_000,
                        entitlement: EntitlementClass::RewardCheckpointed {
                            gauge: GAUGE,
                            checkpoint_id: 7,
                        },
                        checkpoint: CheckpointSensitivity::PreservedByWitness { proof },
                    },
                ))
                .unwrap();
            ob_nodes.push(idx);
        }
        for idx in ob_nodes {
            let edge = match edge_mode {
                1 => Some((idx, claim_idx)),
                2 => Some((claim_idx, idx)),
                _ => None,
            };
            if let Some((from, to)) = edge {
                arena
                    .push_edge(FlowGraphEdge {
                        from,
                        to,
                        kind: DependencyKind::ResourceOrder,
                        asset: None,
                        amount_raw: None,
                        base_value_raw: None,
                    })
                    .unwrap();
            }
        }
        FlowPlanner::new(FlowPlannerConfig::new(usdc))
            .plan(arena, Vec::new())
            .unwrap()
            .response
            .optimization_summary
            .netted_flows
            .len()
    };

    // 1. Parallel/unordered claim -> rejected!
    assert_eq!(run_case(FlowNodeKind::Claim, OWNER, 0), 0);
    // 2. Downstream claim -> rejected!
    assert_eq!(run_case(FlowNodeKind::Claim, OWNER, 1), 0);
    // 3. Upstream claim under different custody account -> rejected!
    assert_eq!(run_case(FlowNodeKind::Claim, OTHER_OWNER, 2), 0);
    // 4. Non-executable OffchainRead or Assert carrying GaugeClaim payload -> rejected (M9)!
    assert_eq!(run_case(FlowNodeKind::OffchainRead, OWNER, 2), 0);
    assert_eq!(run_case(FlowNodeKind::Assert, OWNER, 2), 0);
}

#[test]
fn major_m10_simulated_conservative_estimate_blocks_simulation_with_e6001() {
    let usdc = base_usdc();
    let weth = base_weth();
    let mut arena = FlowDagArena::new();
    for idx in 0..2 {
        let _ = arena
            .push_vertex(make_vertex(
                &format!("est_swap_{idx}"),
                FlowNodeKind::ConvexSwap,
                Chain::Base,
                Some(&format!("p_{idx}")),
                FlowNodePayload::SwapLeg {
                    asset_in: usdc,
                    asset_out: weth,
                    amount_in: 1_000,
                    expected_out: 500,
                    min_amount_out: 495,
                    exact_min_amount_out: None,
                    max_slippage_bps: 50,
                    isolated_gas_units: 140_000,
                },
            ))
            .unwrap();
    }
    let mut cfg = FlowPlannerConfig::new(usdc);
    cfg.swap_merge_policy = SwapMergePolicy::SimulatedConservativeEstimate;
    let out = FlowPlanner::new(cfg).plan(arena, Vec::new()).unwrap();
    assert_eq!(out.response.optimization_summary.merged_swap_groups, 1);
    assert_eq!(
        out.swap_consolidations.first().map(|c| c.quote_provenance),
        Some(SwapQuoteProvenance::DryRunIsolatedEstimateOnly)
    );
    assert!(!out.ready_for_simulation);
    assert!(!out.response.can_approve);
    assert!(
        out.response
            .diagnostics
            .diagnostics
            .iter()
            .any(|d| d.code == DiagCode::E6001)
    );
}

#[test]
fn major_m12_bridge_cancellation_blocks_entitlements_and_admission_verifies_gas_and_safety() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();

    // 1. Bidirectional bridges carrying non-empty receipt entitlements MUST NOT cancel!
    let mut ent_arena = FlowDagArena::new();
    let mut f_ent = make_bridge_leg(
        "f_ent",
        Some("p1"),
        Chain::EthereumMainnet,
        Chain::Base,
        usdc_eth,
        usdc_base,
        1_000,
        990,
        IntermediateYieldRequirement::None,
    );
    f_ent.entitlements.push(EntitlementEffect::Acquire {
        custody_root: B256::repeat_byte(0xAA),
        asset: usdc_base,
        standard: ReceiptStandard::Erc20Fungible,
    });
    let _ = ent_arena.push_vertex(f_ent).unwrap();
    let _ = ent_arena
        .push_vertex(make_bridge_leg(
            "r_ent",
            Some("p2"),
            Chain::Base,
            Chain::EthereumMainnet,
            usdc_base,
            usdc_eth,
            1_000,
            990,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let ent_out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(ent_arena, Vec::new())
        .unwrap();
    assert_eq!(
        ent_out
            .response
            .optimization_summary
            .eliminated_bridges_count,
        0
    );

    // 2. ParallelPreAsync refuses unverified gas AND structurally unsafe Borrow even when ALL_FIVE_PRECONDITIONS is set!
    let mut adm = FlowDagArena::new();
    let _ = adm
        .push_vertex(make_bridge_leg(
            "br",
            Some("p_br"),
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            5_000,
            4_950,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let mut no_gas_dep = make_vertex(
        "no_gas_dep",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("p_nogas"),
        FlowNodePayload::Generic,
    );
    no_gas_dep.sender = OTHER_OWNER;
    no_gas_dep.pre_async_safety =
        PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let no_gas_idx = adm.push_vertex(no_gas_dep).unwrap();

    let mut borrow_with_gas = make_vertex(
        "borrow_unsafe",
        FlowNodeKind::Borrow,
        Chain::Base,
        Some("p_borrow"),
        FlowNodePayload::Generic,
    );
    borrow_with_gas.sender = ROUTER;
    borrow_with_gas.pre_async_safety =
        PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let borrow_idx = adm.push_vertex(borrow_with_gas).unwrap();

    let mut cfg = FlowPlannerConfig::new(usdc_base);
    cfg.reserved_native_gas_wei
        .insert((Chain::Base, ROUTER), DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI);
    cfg.observed_balances.insert(
        (Chain::Base, ROUTER, AssetId::native(Chain::Base)),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(2),
    );
    let adm_out = FlowPlanner::new(cfg).plan(adm, Vec::new()).unwrap();
    assert_eq!(adm_out.arena.get(no_gas_idx).map(|v| v.wave), Some(1));
    assert!(adm_out.pre_async_decisions.iter().any(|d| {
        d.node == no_gas_idx
            && (d.missing_preconditions_mask & PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS) != 0
    }));
    assert_eq!(adm_out.arena.get(borrow_idx).map(|v| v.wave), Some(1));
    assert!(adm_out.pre_async_decisions.iter().any(|d| {
        d.node == borrow_idx
            && (d.missing_preconditions_mask & PreAsyncSafetyFlags::SAFE_IF_SOURCE_FAILS) != 0
    }));
}

fn push_pre_async_candidate(
    arena: &mut FlowDagArena,
    label: &str,
    kind: FlowNodeKind,
    sender: Address,
    risk_lock: Option<ResourceKey>,
) -> Result<GraphIdx, FlowGraphError> {
    let mut v = make_vertex(
        label,
        kind,
        Chain::Base,
        Some(label),
        FlowNodePayload::Generic,
    );
    v.sender = sender;
    v.pre_async_safety = PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    if let Some(key) = risk_lock {
        v.resources.push(ResourceAccess {
            key,
            mode: AccessMode::Write,
        });
    }
    arena.push_vertex(v)
}

#[test]
fn major_m12_enforces_explicit_gas_reservation_balance_cover_and_fixed_point_conflicts() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();
    let base_native = AssetId::native(Chain::Base);
    let shared_risk = ResourceKey::ProtocolRiskAccount {
        chain: Chain::Base,
        owner: OWNER,
        protocol: ProtocolId::AaveV3,
        market: B256::repeat_byte(0x07),
    };

    let mut arena = FlowDagArena::new();
    let _ = arena
        .push_vertex(make_bridge_leg(
            "br",
            Some("p_br"),
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            5_000,
            4_950,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();

    let low_sender = address!("7777777777777777777777777777777777777777");
    let mut gas_fail_nodes = Vec::new();
    for (lbl, sender) in [
        ("raw_bal_only", OTHER_OWNER),
        ("uncovered_reserve", GAUGE),
        ("below_floor", low_sender),
    ] {
        gas_fail_nodes.push(
            push_pre_async_candidate(&mut arena, lbl, FlowNodeKind::Deposit, sender, None).unwrap(),
        );
    }
    let bad_idx = push_pre_async_candidate(
        &mut arena,
        "indep_deferred_borrow",
        FlowNodeKind::Borrow,
        VAULT,
        Some(shared_risk),
    )
    .unwrap();
    let good_idx = push_pre_async_candidate(
        &mut arena,
        "indep_conflicting_deposit",
        FlowNodeKind::Deposit,
        ROUTER,
        Some(shared_risk),
    )
    .unwrap();

    let mut cfg = FlowPlannerConfig::new(usdc_base);
    cfg.observed_balances.insert(
        (Chain::Base, OTHER_OWNER, base_native),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(10),
    );
    cfg.reserved_native_gas_wei
        .insert((Chain::Base, GAUGE), DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI);
    cfg.reserved_native_gas_wei.insert(
        (Chain::Base, low_sender),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_sub(1),
    );
    cfg.observed_balances.insert(
        (Chain::Base, low_sender, base_native),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(5),
    );
    for sender in [VAULT, ROUTER] {
        cfg.reserved_native_gas_wei
            .insert((Chain::Base, sender), DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI);
        cfg.observed_balances.insert(
            (Chain::Base, sender, base_native),
            DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI.saturating_mul(5),
        );
    }

    let out = FlowPlanner::new(cfg).plan(arena, Vec::new()).unwrap();
    for idx in gas_fail_nodes {
        assert_eq!(out.arena.get(idx).map(|v| v.wave), Some(1));
        assert!(out.pre_async_decisions.iter().any(|d| {
            d.node == idx
                && (d.missing_preconditions_mask & PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS)
                    != 0
        }));
    }
    assert_eq!(out.arena.get(bad_idx).map(|v| v.wave), Some(1));
    assert_eq!(out.arena.get(good_idx).map(|v| v.wave), Some(1));
    assert!(out.pre_async_decisions.iter().any(|d| {
        d.node == good_idx
            && (d.missing_preconditions_mask
                & PreAsyncSafetyFlags::DISJOINT_NONCE_ALLOWANCE_COOLDOWN)
                != 0
    }));
}

#[test]
fn major_m12_defers_wave0_when_observed_native_leaves_zero_for_wave0_tx_gas_fees() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();
    let base_native = AssetId::native(Chain::Base);
    let zero_fee_sender = address!("8888888888888888888888888888888888888888");
    let spend_wei = 2_000_000_000_000_000u128;

    let mut arena = FlowDagArena::new();
    let _ = arena
        .push_vertex(make_bridge_leg(
            "br",
            Some("p_br"),
            Chain::EthereumMainnet,
            Chain::Base,
            usdc_eth,
            usdc_base,
            5_000,
            4_950,
            IntermediateYieldRequirement::None,
        ))
        .unwrap();
    let mut node = make_vertex(
        "zero_wave0_fee_headroom",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("p_zerofee"),
        FlowNodePayload::LendingAction {
            protocol: ProtocolId::AaveV3,
            market: B256::repeat_byte(0x09),
            asset: base_native,
            amount: spend_wei,
        },
    );
    node.sender = zero_fee_sender;
    node.custody = Some(CustodyDomain {
        chain: Chain::Base,
        owner: zero_fee_sender,
        scope_tag: "treasury".to_owned(),
    });
    node.pre_async_safety = PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let idx = arena.push_vertex(node).unwrap();

    // Case 1: observed == pre_async_native_spend + reserved_native_gas_wei (0 wei left for Wave 0
    // tx gas fees!) -> MUST defer to Wave 1 with HAS_RESERVED_NATIVE_GAS missing!
    let mut exact_cfg = FlowPlannerConfig::new(usdc_base);
    exact_cfg.reserved_native_gas_wei.insert(
        (Chain::Base, zero_fee_sender),
        DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI,
    );
    exact_cfg.observed_balances.insert(
        (Chain::Base, zero_fee_sender, base_native),
        spend_wei.saturating_add(DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI),
    );
    let deferred = FlowPlanner::new(exact_cfg.clone())
        .plan(arena.clone(), Vec::new())
        .unwrap();
    assert_eq!(deferred.arena.get(idx).map(|v| v.wave), Some(1));
    assert!(deferred.pre_async_decisions.iter().any(|d| {
        d.node == idx
            && (d.missing_preconditions_mask & PreAsyncSafetyFlags::HAS_RESERVED_NATIVE_GAS) != 0
    }));

    // Case 2: observed covers spend + wave0_tx_gas_fee_wei + reserved_native_gas_wei -> Wave 0!
    let mut sufficient_cfg = exact_cfg;
    sufficient_cfg.observed_balances.insert(
        (Chain::Base, zero_fee_sender, base_native),
        spend_wei
            .saturating_add(hpm_flow::DEFAULT_WAVE0_TX_GAS_FEE_PER_NODE_WEI)
            .saturating_add(DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI),
    );
    let admitted = FlowPlanner::new(sufficient_cfg)
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(admitted.arena.get(idx).map(|v| v.wave), Some(0));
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

#[expect(
    clippy::too_many_lines,
    reason = "regression fixture constructing distinct OffchainRead and ERC-20 Deposit/Withdraw IR graphs"
)]
#[test]
fn from_action_graph_encodes_offchain_read_args_and_resolves_erc20_deposit_withdraw_asset() {
    let usdc_base = base_usdc();
    let snap = SnapshotId(B256::repeat_byte(0x11));
    let mut graph = ActionGraph::new();

    // Two OffchainRead calls to the same (target, selector) with distinct constant address args.
    let addr_a = graph
        .push_node(make_ir_node(
            "arg_a",
            Chain::Base,
            IrOp::ConstLiteral {
                canonical_bytes: vec![0xAA; 20],
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .unwrap();
    let val_a = graph
        .push_value(addr_a, IrType::Address, Stage::Const, Availability::Const)
        .unwrap();

    let addr_b = graph
        .push_node(make_ir_node(
            "arg_b",
            Chain::Base,
            IrOp::ConstLiteral {
                canonical_bytes: vec![0xBB; 20],
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .unwrap();
    let val_b = graph
        .push_value(addr_b, IrType::Address, Stage::Const, Availability::Const)
        .unwrap();

    let target = Address::repeat_byte(0xCC);
    let sel = [0x70, 0xA0, 0x82, 0x31]; // balanceOf(address)
    let read_a = graph
        .push_node(make_ir_node(
            "read_balance_a",
            Chain::Base,
            IrOp::OffchainRead {
                target,
                selector: sel,
                max_staleness_blocks: 0,
            },
            smallvec![val_a],
            Stage::Snapshot,
            AvailabilityProvenance::snapshot(snap),
            None,
            None,
        ))
        .unwrap();
    let read_b = graph
        .push_node(make_ir_node(
            "read_balance_b",
            Chain::Base,
            IrOp::OffchainRead {
                target,
                selector: sel,
                max_staleness_blocks: 0,
            },
            smallvec![val_b],
            Stage::Snapshot,
            AvailabilityProvenance::snapshot(snap),
            None,
            None,
        ))
        .unwrap();

    // ERC-20 USDC Deposit + Withdraw MUST carry `usdc_base`, NOT `AssetId::native(Chain::Base)`.
    let mut amt_bytes = vec![2u8];
    amt_bytes.extend_from_slice(&U256::from(1_000_000u64).to_be_bytes::<32>());
    let amt_node = graph
        .push_node(make_ir_node(
            "amt_usdc",
            Chain::Base,
            IrOp::ConstLiteral {
                canonical_bytes: amt_bytes,
            },
            SmallVec::new(),
            Stage::Const,
            AvailabilityProvenance::const_empty(),
            None,
            None,
        ))
        .unwrap();
    let amt_val = graph
        .push_value(
            amt_node,
            IrType::Quantity { asset: usdc_base },
            Stage::Const,
            Availability::Const,
        )
        .unwrap();
    let dep_node = graph
        .push_node(make_ir_node(
            "dep_usdc",
            Chain::Base,
            IrOp::Deposit {
                protocol: ProtocolId::AaveV3,
                target,
                pool_id: None,
            },
            smallvec![amt_val],
            Stage::Transaction,
            AvailabilityProvenance::in_tx(BatchId(1)),
            None,
            Some(BatchId(1)),
        ))
        .unwrap();
    let wd_node = graph
        .push_node(make_ir_node(
            "wd_usdc",
            Chain::Base,
            IrOp::Withdraw {
                protocol: ProtocolId::AaveV3,
                target,
            },
            smallvec![amt_val],
            Stage::Transaction,
            AvailabilityProvenance::in_tx(BatchId(1)),
            None,
            Some(BatchId(1)),
        ))
        .unwrap();
    graph
        .push_edge(dep_node, wd_node, DependencyKind::TokenFlow)
        .unwrap();

    let arena =
        FlowDagArena::from_action_graph(&graph, ExecutionTarget::Multicall3, OWNER, EXECUTOR)
            .unwrap();

    // Check resolved assets on Deposit & Withdraw.
    for idx in [GraphIdx(dep_node.0), GraphIdx(wd_node.0)] {
        let v = arena.get(idx).unwrap();
        assert!(
            matches!(v.payload, FlowNodePayload::LendingAction { asset, .. } if asset == usdc_base),
            "Deposit/Withdraw MUST resolve ERC-20 input asset instead of native ETH"
        );
    }

    // Run full FlowPlanner: distinct reads MUST NOT be aliased by Pass 1!
    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(
        out.response.optimization_summary.pooled_reads_count, 0,
        "distinct OffchainRead inputs MUST NOT be aliased by Pass 1"
    );
    assert!(out.arena.get(GraphIdx(read_a.0)).unwrap().is_active());
    assert!(out.arena.get(GraphIdx(read_b.0)).unwrap().is_active());
}

#[expect(
    clippy::too_many_lines,
    reason = "regression fixture verifying cumulative Wave 0 ERC-20 spend tracking across two parallel pre-async actions"
)]
#[test]
fn parallel_pre_async_tracks_cumulative_wave0_erc20_spend_preventing_double_spend() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();
    let weth_base = base_weth();

    let mut arena = FlowDagArena::new();
    // Source bridge Mainnet -> Base so Base is an inbound destination chain.
    let mut br = make_vertex(
        "bridge_eth_base",
        FlowNodeKind::Bridge,
        Chain::EthereumMainnet,
        None,
        FlowNodePayload::BridgeLeg {
            protocol: ProtocolId::AcrossV3,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            asset_family: "usdc".to_owned(),
            asset_in: usdc_eth,
            asset_out: usdc_base,
            amount: 500_000_000,
            amount_resolution: AmountResolution::Resolved,
            min_dest_amount: 499_000_000,
            expected_p50_secs: 30,
            expected_p95_secs: 120,
            intermediate_yield: IntermediateYieldRequirement::None,
        },
    );
    br.produced_boundary = Some(BoundaryId(1));
    let br_idx = arena.push_vertex(br).unwrap();

    // Two independent Base Wave-0 swap candidates, EACH spending 1,000 USDC.
    let mut s1 = make_vertex(
        "dest_swap_1",
        FlowNodeKind::ConvexSwap,
        Chain::Base,
        None,
        FlowNodePayload::SwapLeg {
            asset_in: usdc_base,
            asset_out: weth_base,
            amount_in: 1_000_000_000,
            expected_out: 300_000_000_000_000_000,
            min_amount_out: 295_000_000_000_000_000,
            exact_min_amount_out: None,
            max_slippage_bps: 50,
            isolated_gas_units: 140_000,
        },
    );
    s1.pre_async_safety = PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let s1_idx = arena.push_vertex(s1).unwrap();

    let mut s2 = make_vertex(
        "dest_swap_2",
        FlowNodeKind::ConvexSwap,
        Chain::Base,
        None,
        FlowNodePayload::SwapLeg {
            asset_in: usdc_base,
            asset_out: weth_base,
            amount_in: 1_000_000_000,
            expected_out: 300_000_000_000_000_000,
            min_amount_out: 295_000_000_000_000_000,
            exact_min_amount_out: None,
            max_slippage_bps: 50,
            isolated_gas_units: 140_000,
        },
    );
    s2.pre_async_safety = PreAsyncSafetyFlags::new(PreAsyncSafetyFlags::ALL_FIVE_PRECONDITIONS);
    let s2_idx = arena.push_vertex(s2).unwrap();

    // Post-async dependent node on Base with a disjoint sender so sender lane does not block Wave 0.
    let mut post = make_vertex(
        "post_async_deposit",
        FlowNodeKind::Deposit,
        Chain::Base,
        None,
        FlowNodePayload::LendingAction {
            protocol: ProtocolId::AaveV3,
            asset: usdc_base,
            amount: 500_000_000,
            market: B256::ZERO,
        },
    );
    post.sender = Address::repeat_byte(0x99);
    post.availability = Availability::AfterReceipt(BoundaryId(1));
    post.required_boundaries.push(BoundaryId(1));
    let post_idx = arena.push_vertex(post).unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: br_idx,
            to: post_idx,
            kind: DependencyKind::AsyncBridgeArrival,
            asset: Some(usdc_base),
            amount_raw: Some(500_000_000),
            base_value_raw: None,
        })
        .unwrap();

    // Only 1,000 USDC observed on Base: BOTH swaps together need 2,000 USDC -> MUST NOT both enter Wave 0!
    let mut cfg_short = FlowPlannerConfig::new(usdc_base);
    cfg_short
        .observed_balances
        .insert((Chain::Base, OWNER, usdc_base), 1_000_000_000);
    cfg_short.observed_balances.insert(
        (Chain::Base, OWNER, AssetId::native(Chain::Base)),
        1_000_000_000_000_000_000,
    );
    cfg_short
        .reserved_native_gas_wei
        .insert((Chain::Base, OWNER), DEFAULT_MIN_PRE_ASYNC_GAS_RESERVE_WEI);
    let out_short = FlowPlanner::new(cfg_short.clone())
        .plan(arena.clone(), Vec::new())
        .unwrap();
    let w1 = out_short.arena.get(s1_idx).unwrap().wave;
    let w2 = out_short.arena.get(s2_idx).unwrap().wave;
    assert!(
        !(w1 == 0 && w2 == 0),
        "two Wave-0 swaps spending 1000 USDC each MUST NOT both enter Wave 0 against 1000 USDC observed"
    );

    // With 2,000 USDC observed on Base: BOTH swaps fit cumulatively and enter Wave 0 cleanly!
    let mut cfg_enough = cfg_short;
    cfg_enough
        .observed_balances
        .insert((Chain::Base, OWNER, usdc_base), 2_000_000_000);
    let out_enough = FlowPlanner::new(cfg_enough)
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(out_enough.arena.get(s1_idx).unwrap().wave, 0);
    assert_eq!(out_enough.arena.get(s2_idx).unwrap().wave, 0);
}

#[test]
fn consolidate_same_direction_bridges_prevents_candidate_to_candidate_cycles() {
    let usdc_eth = eth_usdc();
    let usdc_base = base_usdc();

    let mut arena = FlowDagArena::new();
    let mk_bridge = |label: &str, amt: u128, bid: u32| {
        let mut v = make_vertex(
            label,
            FlowNodeKind::Bridge,
            Chain::EthereumMainnet,
            None,
            FlowNodePayload::BridgeLeg {
                protocol: ProtocolId::AcrossV3,
                source_chain: Chain::EthereumMainnet,
                dest_chain: Chain::Base,
                asset_family: "usdc".to_owned(),
                asset_in: usdc_eth,
                asset_out: usdc_base,
                amount: amt,
                amount_resolution: AmountResolution::Resolved,
                min_dest_amount: amt - 10,
                expected_p50_secs: 30,
                expected_p95_secs: 120,
                intermediate_yield: IntermediateYieldRequirement::None,
            },
        );
        v.produced_boundary = Some(BoundaryId(bid));
        v
    };

    // rep (independent), cand1 -> X -> cand2:
    // Naive consolidation merges cand1 AND cand2 into rep, creating cycle rep -> X -> rep!
    let _rep = arena.push_vertex(mk_bridge("b_rep", 1_000, 1)).unwrap();
    let cand1 = arena.push_vertex(mk_bridge("b_cand1", 2_000, 2)).unwrap();
    let mid_x = arena
        .push_vertex(make_vertex(
            "mid_x",
            FlowNodeKind::Update,
            Chain::EthereumMainnet,
            None,
            FlowNodePayload::Generic,
        ))
        .unwrap();
    let cand2 = arena.push_vertex(mk_bridge("b_cand2", 3_000, 3)).unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: cand1,
            to: mid_x,
            kind: DependencyKind::TokenFlow,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: mid_x,
            to: cand2,
            kind: DependencyKind::TokenFlow,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena, Vec::new())
        .expect("acyclic bridge DAG with cand1 -> X -> cand2 MUST NOT trigger CycleDetected");
    assert_eq!(
        out.response.optimization_summary.eliminated_bridges_count,
        1
    );
    assert!(out.arena.get(cand2).unwrap().is_active());
}

#[test]
fn pooling_sets_requires_zero_reset_on_unmerged_usdt_approvals() {
    let usdt_addr = MAINNET_USDT_ADDRESS;
    let spender = Address::repeat_byte(0x55);
    let usdt_asset = AssetId::erc20(Chain::EthereumMainnet, usdt_addr);

    let mut arena = FlowDagArena::new();
    let a1 = arena
        .push_vertex(make_vertex(
            "usdt_approve_1",
            FlowNodeKind::Update,
            Chain::EthereumMainnet,
            None,
            FlowNodePayload::Approval {
                token: usdt_addr,
                spender,
                amount: 1_000_000,
                requires_zero_reset: false,
            },
        ))
        .unwrap();
    let swap = arena
        .push_vertex(make_vertex(
            "intervening_swap",
            FlowNodeKind::ConvexSwap,
            Chain::EthereumMainnet,
            None,
            FlowNodePayload::SwapLeg {
                asset_in: usdt_asset,
                asset_out: mainnet_weth(),
                amount_in: 1_000_000,
                expected_out: 1_000,
                min_amount_out: 900,
                exact_min_amount_out: None,
                max_slippage_bps: 50,
                isolated_gas_units: 140_000,
            },
        ))
        .unwrap();
    let a2 = arena
        .push_vertex(make_vertex(
            "usdt_approve_2",
            FlowNodeKind::Update,
            Chain::EthereumMainnet,
            None,
            FlowNodePayload::Approval {
                token: usdt_addr,
                spender,
                amount: 2_000_000,
                requires_zero_reset: false,
            },
        ))
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: a1,
            to: swap,
            kind: DependencyKind::TokenFlow,
            asset: Some(usdt_asset),
            amount_raw: Some(1_000_000),
            base_value_raw: None,
        })
        .unwrap();
    arena
        .push_edge(FlowGraphEdge {
            from: swap,
            to: a2,
            kind: DependencyKind::ResourceOrder,
            asset: None,
            amount_raw: None,
            base_value_raw: None,
        })
        .unwrap();

    let out = FlowPlanner::new(FlowPlannerConfig::new(eth_usdc()))
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(
        out.response.optimization_summary.coalesced_approvals_count,
        0
    );
    for idx in [a1, a2] {
        let v = out.arena.get(idx).unwrap();
        assert!(v.is_active());
        assert!(
            matches!(
                v.payload,
                FlowNodePayload::Approval {
                    requires_zero_reset: true,
                    ..
                }
            ),
            "every unmerged Mainnet USDT approval vertex MUST have requires_zero_reset == true"
        );
    }
}

#[test]
fn netting_prices_heterogeneous_assets_into_base_currency_or_reports_zero_when_unpriced() {
    let usdc_base = base_usdc();
    let weth_base = base_weth();

    let mut arena = FlowDagArena::new();
    let sup = make_vertex(
        "sup_weth",
        FlowNodeKind::Withdraw,
        Chain::Base,
        Some("pos_a"),
        FlowNodePayload::TokenObligation {
            asset: weth_base,
            direction: FlowDirection::Supply,
            amount: 1_000_000_000_000_000_000, // 1 WETH (18 dec)
            min_child_output: 0,
            entitlement: EntitlementClass::FungibleWallet,
            checkpoint: CheckpointSensitivity::Insensitive,
        },
    );
    arena.push_vertex(sup).unwrap();

    let dem = make_vertex(
        "dem_weth",
        FlowNodeKind::Deposit,
        Chain::Base,
        Some("pos_b"),
        FlowNodePayload::TokenObligation {
            asset: weth_base,
            direction: FlowDirection::Demand,
            amount: 1_000_000_000_000_000_000, // 1 WETH (18 dec)
            min_child_output: 0,
            entitlement: EntitlementClass::FungibleWallet,
            checkpoint: CheckpointSensitivity::Insensitive,
        },
    );
    arena.push_vertex(dem).unwrap();

    // 1. Unpriced non-base asset (WETH netted under USDC base_currency): MUST report 0, NEVER raw wei!
    let out_unpriced = FlowPlanner::new(FlowPlannerConfig::new(usdc_base))
        .plan(arena.clone(), Vec::new())
        .unwrap();
    assert_eq!(
        out_unpriced
            .response
            .optimization_summary
            .netted_flows
            .len(),
        1
    );
    assert_eq!(
        out_unpriced
            .response
            .optimization_summary
            .estimated_slippage_saved_base_raw,
        "0",
        "unpriced heterogeneous netted token MUST NOT add raw 1e18 wei into USDC base savings"
    );

    // 2. Explicitly priced (1 WETH = 3,000 USDC = 3_000_000_000 raw USDC units, 30 bps = 9_000_000 raw USDC = $9):
    let mut cfg_priced = FlowPlannerConfig::new(usdc_base);
    cfg_priced.asset_base_prices.insert(
        weth_base,
        (3_000_000_000u128, 1_000_000_000_000_000_000u128),
    );
    let out_priced = FlowPlanner::new(cfg_priced)
        .plan(arena, Vec::new())
        .unwrap();
    assert_eq!(
        out_priced
            .response
            .optimization_summary
            .estimated_slippage_saved_base_raw,
        "9000000"
    );
}

fn plan_single_ir_op(op: IrOp) -> Result<hpm_flow::FlowPlanOutput, String> {
    let mut graph = ActionGraph::new();
    let _ = graph
        .push_node(make_ir_node(
            "op_node",
            Chain::EthereumMainnet,
            op,
            SmallVec::new(),
            Stage::Transaction,
            AvailabilityProvenance::in_tx(BatchId(0)),
            Some(ExecutionTarget::Weiroll),
            Some(BatchId(0)),
        ))
        .map_err(|e| format!("{e:?}"))?;
    let ir = hpm_execution_ir::ProgramIr::new(graph, B256::repeat_byte(0xAA));
    let arena = FlowDagArena::from_program_ir(&ir, ExecutionTarget::Weiroll, OWNER, EXECUTOR)
        .map_err(|e| format!("{e:?}"))?;
    FlowPlanner::new(FlowPlannerConfig::new(mainnet_weth()))
        .plan(arena, Vec::new())
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn mutating_pool_id_or_swap_min_amount_out_changes_plan_dag_json_and_plan_id() {
    let target = address!("bD216513d74C8cf14cf4747E6AaA6420FF64ee9e");
    let live_pid = B256::repeat_byte(0x59);

    // 1. Mutating Deposit pool_id preserves pool_id directly on vertex & FlowNode DTO.
    let dep_a = plan_single_ir_op(IrOp::Deposit {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(live_pid),
    })
    .unwrap();
    let dep_zero = plan_single_ir_op(IrOp::Deposit {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(B256::ZERO),
    })
    .unwrap();
    assert_eq!(
        dep_a.arena.vertices().first().and_then(|v| v.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        dep_a.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        dep_zero.arena.vertices().first().and_then(|v| v.pool_id),
        Some(B256::ZERO)
    );
    assert_eq!(
        dep_zero.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(B256::ZERO)
    );
    assert_ne!(dep_a.program_id, dep_zero.program_id);
    assert_ne!(dep_a.response.plan_id, dep_zero.response.plan_id);
    assert_ne!(
        serde_json::to_string(&dep_a.response.dag.nodes).unwrap(),
        serde_json::to_string(&dep_zero.response.dag.nodes).unwrap(),
    );

    // 2. Mutating Update pool_id preserves PositionUpdate payload & pool_id on vertex & DTO.
    let upd_a = plan_single_ir_op(IrOp::Update {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(live_pid),
    })
    .unwrap();
    let upd_zero = plan_single_ir_op(IrOp::Update {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(B256::ZERO),
    })
    .unwrap();
    assert_eq!(
        upd_a.arena.vertices().first().and_then(|v| v.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        upd_a.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        upd_a.arena.vertices().first().map(|v| &v.payload),
        Some(&FlowNodePayload::PositionUpdate {
            protocol: ProtocolId::UniswapV4,
            target,
            pool_id: Some(live_pid),
        })
    );
    assert_eq!(
        upd_zero.arena.vertices().first().and_then(|v| v.pool_id),
        Some(B256::ZERO)
    );
    assert_eq!(
        upd_zero.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(B256::ZERO)
    );
    assert_ne!(upd_a.program_id, upd_zero.program_id);
    assert_ne!(upd_a.response.plan_id, upd_zero.response.plan_id);
    assert_ne!(
        serde_json::to_string(&upd_a.response.dag.nodes).unwrap(),
        serde_json::to_string(&upd_zero.response.dag.nodes).unwrap(),
    );
}

#[test]
fn mutating_swap_min_amount_out_populates_dedicated_field_and_mutates_plan_id() {
    let weth = mainnet_weth();
    let usdc = base_usdc();

    // Mutating Swap min_amount_out populates dedicated FlowNode.min_amount_out (token_out empty!).
    let swap_5 = plan_single_ir_op(IrOp::Swap {
        asset_in: usdc,
        asset_out: weth,
        max_slippage_bps: 30,
        min_amount_out: Some(U256::from(5_000_000_000_000_000_000u128)),
    })
    .unwrap();
    let swap_6 = plan_single_ir_op(IrOp::Swap {
        asset_in: usdc,
        asset_out: weth,
        max_slippage_bps: 30,
        min_amount_out: Some(U256::from(6_000_000_000_000_000_000u128)),
    })
    .unwrap();
    assert_eq!(
        swap_5.response.dag.nodes.first().map(|n| n.token_out.len()),
        Some(0)
    );
    assert_eq!(
        swap_6.response.dag.nodes.first().map(|n| n.token_out.len()),
        Some(0)
    );
    assert_eq!(
        swap_5
            .response
            .dag
            .nodes
            .first()
            .and_then(|n| n.min_amount_out.as_ref())
            .map(|m| m.amount_raw.as_str()),
        Some("5000000000000000000"),
    );
    assert_eq!(
        swap_6
            .response
            .dag
            .nodes
            .first()
            .and_then(|n| n.min_amount_out.as_ref())
            .map(|m| m.amount_raw.as_str()),
        Some("6000000000000000000"),
    );
    assert_ne!(swap_5.program_id, swap_6.program_id);
    assert_ne!(swap_5.response.plan_id, swap_6.response.plan_id);
    assert_ne!(
        serde_json::to_string(&swap_5.response.dag.nodes).unwrap(),
        serde_json::to_string(&swap_6.response.dag.nodes).unwrap(),
    );
}

#[test]
fn from_action_graph_update_only_pool_id_mutation_changes_fallback_program_id_and_plan_id() {
    let weth = mainnet_weth();
    let target = address!("bD216513d74C8cf14cf4747E6AaA6420FF64ee9e");

    let plan_via_action_graph = |pool_id: Option<B256>| {
        let mut graph = ActionGraph::new();
        let _ = graph
            .push_node(make_ir_node(
                "update.set_univ4_ticks",
                Chain::EthereumMainnet,
                IrOp::Update {
                    protocol: ProtocolId::UniswapV4,
                    target,
                    pool_id,
                },
                SmallVec::new(),
                Stage::Transaction,
                AvailabilityProvenance::in_tx(BatchId(0)),
                Some(ExecutionTarget::Weiroll),
                Some(BatchId(0)),
            ))
            .unwrap();
        let arena =
            FlowDagArena::from_action_graph(&graph, ExecutionTarget::Weiroll, OWNER, EXECUTOR)
                .unwrap();
        assert!(
            arena.program_id().is_none(),
            "from_action_graph exercises fallback compute_arena_program_id"
        );
        FlowPlanner::new(FlowPlannerConfig::new(weth))
            .plan(arena, Vec::new())
            .unwrap()
    };

    let live_pid = B256::repeat_byte(0x59);
    let out_live = plan_via_action_graph(Some(live_pid));
    let out_zero = plan_via_action_graph(Some(B256::ZERO));
    let out_none = plan_via_action_graph(None);

    assert_eq!(
        out_live.arena.vertices().first().and_then(|v| v.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        out_live.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(live_pid)
    );
    assert_eq!(
        out_zero.arena.vertices().first().and_then(|v| v.pool_id),
        Some(B256::ZERO)
    );
    assert_eq!(
        out_zero.response.dag.nodes.first().and_then(|n| n.pool_id),
        Some(B256::ZERO)
    );
    assert_eq!(
        out_none.response.dag.nodes.first().and_then(|n| n.pool_id),
        None
    );

    assert_ne!(out_live.program_id, out_zero.program_id);
    assert_ne!(out_live.program_id, out_none.program_id);
    assert_ne!(out_zero.program_id, out_none.program_id);
    assert_ne!(out_live.response.plan_id, out_zero.response.plan_id);
    assert_ne!(out_live.response.plan_id, out_none.response.plan_id);
    assert_ne!(out_zero.response.plan_id, out_none.response.plan_id);
}

#[test]
fn wide_u256_swap_min_amount_out_is_preserved_verbatim_and_distinct_from_u128_max() {
    let weth = mainnet_weth();
    let usdc = base_usdc();
    let two_pow_128 = U256::from(1u128) << 128;
    let u128_max_u256 = U256::from(u128::MAX);

    let plan_swap_via_action_graph = |min_out: U256| {
        let mut graph = ActionGraph::new();
        let _ = graph
            .push_node(make_ir_node(
                "swap.wide_floor",
                Chain::EthereumMainnet,
                IrOp::Swap {
                    asset_in: usdc,
                    asset_out: weth,
                    max_slippage_bps: 30,
                    min_amount_out: Some(min_out),
                },
                SmallVec::new(),
                Stage::Transaction,
                AvailabilityProvenance::in_tx(BatchId(0)),
                Some(ExecutionTarget::Weiroll),
                Some(BatchId(0)),
            ))
            .unwrap();
        let arena =
            FlowDagArena::from_action_graph(&graph, ExecutionTarget::Weiroll, OWNER, EXECUTOR)
                .unwrap();
        FlowPlanner::new(FlowPlannerConfig::new(weth))
            .plan(arena, Vec::new())
            .unwrap()
    };

    let out_wide = plan_swap_via_action_graph(two_pow_128);
    let out_u128_max = plan_swap_via_action_graph(u128_max_u256);

    let node_wide = out_wide
        .response
        .dag
        .nodes
        .first()
        .expect("wide swap node must exist");
    assert_eq!(node_wide.token_out.len(), 0);
    let min_dto = node_wide
        .min_amount_out
        .as_ref()
        .expect("wide swap node must expose dedicated min_amount_out");
    assert_eq!(min_dto.asset, weth);
    assert_eq!(
        min_dto.amount_raw,
        "340282366920938463463374607431768211456"
    );
    assert_eq!(
        min_dto.display,
        "min_out 340282366920938463463374607431768211456"
    );
    assert!(matches!(
        out_wide.arena.vertices().first().map(|v| &v.payload),
        Some(FlowNodePayload::SwapLeg {
            min_amount_out: 0,
            exact_min_amount_out: Some(exact),
            ..
        }) if *exact == two_pow_128
    ));
    assert_ne!(out_wide.program_id, out_u128_max.program_id);
    assert_ne!(out_wide.response.plan_id, out_u128_max.response.plan_id);
}

#[test]
fn pass3_swap_merge_excludes_wide_u256_min_amount_out_legs() {
    let two_pow_128 = U256::from(1u128) << 128;
    let mut merge_arena = FlowDagArena::new();
    for idx in 0..2 {
        let mut v = make_vertex(
            &format!("wide_swap_{idx}"),
            FlowNodeKind::ConvexSwap,
            Chain::Base,
            Some(&format!("pos_{idx}")),
            FlowNodePayload::SwapLeg {
                asset_in: base_weth(),
                asset_out: base_usdc(),
                amount_in: 1_000,
                expected_out: 500,
                min_amount_out: 0,
                exact_min_amount_out: Some(two_pow_128),
                max_slippage_bps: 30,
                isolated_gas_units: 140_000,
            },
        );
        v.min_amount_out = Some(TokenAmountDto {
            asset: base_usdc(),
            amount_raw: format!("{two_pow_128}"),
            display: format!("min_out {two_pow_128}"),
        });
        merge_arena.push_vertex(v).unwrap();
    }
    let mut merge_cfg = FlowPlannerConfig::new(base_usdc());
    merge_cfg.swap_merge_policy = SwapMergePolicy::ExplicitQuotes(BTreeMap::from([(
        (Chain::Base, base_weth(), base_usdc(), 2_000u128),
        SwapGroupQuote {
            merged_expected_out: 1_100,
            merged_gas_units: 200_000,
            gas_price_out_num: 0,
            gas_price_out_den: 1,
        },
    )]));
    let merge_out = FlowPlanner::new(merge_cfg)
        .plan(merge_arena, Vec::new())
        .unwrap();
    assert_eq!(
        merge_out.response.optimization_summary.merged_swap_groups, 0,
        "swaps with U256 min_amount_out >= 2^128 MUST be excluded from u128-bounded Pass 3 swap_merge"
    );
}

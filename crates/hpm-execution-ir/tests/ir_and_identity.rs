//! Unit tests verifying `ActionGraph` acyclicity, `BackendCapFlags`, `ProgramId` span-invariance,
//! and `ExecutionId` byte-identity tamper resistance (`FC-01`).

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    AssetId, Availability, AvailabilityProvenance, BatchId, BlockRef, BoundaryId, CanonicalWriter,
    Chain, DependencyKind, EffectSet, ExecutionTarget, FileId, MakinaDialect, ProtocolId,
    ReceiptStandard, SnapshotId, SourceSpan, Stage,
};
use hpm_execution_ir::{
    AccessMode, ActionGraph, BackendCapFlags, CustodyDomain, EntitlementEffect, IrError, IrNode,
    IrOp, IrType, LoweredBundle, LoweredDispatch, LoweredPayload, MakinaAccountingDispatch,
    MakinaCaliberDispatch, MakinaCaliberEntrypoint, MakinaDispatchSwapOrder, Multicall3Call,
    NodeId, PostConditionCommitment, ProgramIr, ResourceAccess, ResourceKey, SealedCodePin,
    SealedDiamondFacetPin, SealedProxyExpectation, SealedTxEnvelope, backend_capabilities,
};
use smallvec::smallvec;

#[test]
fn backend_capabilities_match_spec_matrix() {
    let weiroll = backend_capabilities(ExecutionTarget::Weiroll);
    assert!(weiroll.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
    assert!(
        !weiroll
            .flags
            .contains(BackendCapFlags::SUPPORTS_DELEGATECALL)
    );
    assert!(
        weiroll
            .flags
            .contains(BackendCapFlags::RUNTIME_RETURN_WIRING)
    );
    assert!(
        !weiroll
            .flags
            .contains(BackendCapFlags::REQUIRES_MERKLE_PROOF)
    );
    assert_eq!(weiroll.max_state_slots, 127);

    let makina = backend_capabilities(ExecutionTarget::Makina {
        dialect: MakinaDialect::MakinaCoreV2,
    });
    assert!(
        makina
            .flags
            .contains(BackendCapFlags::RUNTIME_RETURN_WIRING)
    );
    assert!(
        makina
            .flags
            .contains(BackendCapFlags::REQUIRES_MERKLE_PROOF)
    );
    assert_eq!(makina.max_state_slots, 127);

    let mc3 = backend_capabilities(ExecutionTarget::Multicall3);
    assert!(mc3.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
    assert!(!mc3.flags.contains(BackendCapFlags::RUNTIME_RETURN_WIRING));
    assert_eq!(mc3.max_state_slots, 0);

    assert!(!mc3.flags.contains(BackendCapFlags::HOLDER_IS_MSG_SENDER));
    assert!(!mc3.flags.contains(BackendCapFlags::HOLDER_IS_TX_ORIGIN));

    let raw = backend_capabilities(ExecutionTarget::RawCalldata);
    assert!(!raw.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
    assert!(raw.flags.contains(BackendCapFlags::HOLDER_IS_MSG_SENDER));
    assert!(raw.flags.contains(BackendCapFlags::HOLDER_IS_TX_ORIGIN));
}

#[test]
fn action_graph_topo_order_and_cycle_rejection() {
    let mut graph = ActionGraph::new();
    let owner = address!("1111111111111111111111111111111111111111");
    let weth = AssetId::erc20(
        Chain::Base,
        address!("4200000000000000000000000000000000000006"),
    );
    let wsteth = AssetId::erc20(
        Chain::Base,
        address!("c1CBa3fCea344f92D9239c08C0568f6F2F0ee452"),
    );

    let n0 = graph
        .push_node(IrNode {
            id: NodeId(0),
            label: "swap_weth_wsteth".to_owned(),
            chain: Chain::Base,
            op: IrOp::Swap {
                asset_in: weth,
                asset_out: wsteth,
                max_slippage_bps: 15,
                min_amount_out: None,
            },
            inputs: smallvec![],
            outputs: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            provenance: AvailabilityProvenance::in_tx(BatchId(0)),
            execution_target: Some(ExecutionTarget::Weiroll),
            batch_id: Some(BatchId(0)),
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
            custody: Some(CustodyDomain {
                chain: Chain::Base,
                owner,
                scope_tag: "eoa".to_owned(),
            }),
            resources: smallvec![ResourceAccess {
                key: ResourceKey::WalletBalance {
                    chain: Chain::Base,
                    owner,
                    asset: weth,
                },
                mode: AccessMode::Write,
            }],
            entitlements: smallvec![EntitlementEffect::Acquire {
                custody_root: B256::repeat_byte(0x11),
                asset: wsteth,
                standard: ReceiptStandard::Erc20Fungible,
            }],
            source_span: Some(SourceSpan::new(FileId(0), 10, 40)),
        })
        .unwrap();

    let v0 = graph
        .push_value(
            n0,
            IrType::Quantity { asset: wsteth },
            Stage::Transaction,
            Availability::InTx(BatchId(0)),
        )
        .unwrap();

    let n1 = graph
        .push_node(IrNode {
            id: NodeId(0),
            label: "deposit_vault".to_owned(),
            chain: Chain::Base,
            op: IrOp::Deposit {
                protocol: ProtocolId::BeefyClm,
                target: address!("2222222222222222222222222222222222222222"),
                pool_id: None,
            },
            inputs: smallvec![v0],
            outputs: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            provenance: AvailabilityProvenance::in_tx(BatchId(0)),
            execution_target: Some(ExecutionTarget::Weiroll),
            batch_id: Some(BatchId(0)),
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
            custody: None,
            resources: smallvec![],
            entitlements: smallvec![],
            source_span: Some(SourceSpan::new(FileId(0), 50, 90)),
        })
        .unwrap();

    graph
        .push_edge(n0, n1, DependencyKind::RuntimeBinding)
        .unwrap();
    assert_eq!(graph.topo_order().unwrap(), vec![n0, n1]);

    // Introducing a back-edge triggers deterministic CycleDetected without panic.
    let mut cyclic = graph;
    cyclic.push_edge(n1, n0, DependencyKind::TokenFlow).unwrap();
    assert_eq!(cyclic.topo_order(), Err(IrError::CycleDetected(2)));
}

#[test]
fn action_graph_topo_order_breaks_ties_by_smallest_node_id() {
    let mut graph = ActionGraph::new();
    let make_deposit = |label: &str| IrNode {
        id: NodeId(0),
        label: label.to_owned(),
        chain: Chain::Base,
        op: IrOp::Deposit {
            protocol: ProtocolId::Weth,
            target: address!("4200000000000000000000000000000000000006"),
            pool_id: None,
        },
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Transaction,
        availability: Availability::InTx(BatchId(0)),
        provenance: AvailabilityProvenance::in_tx(BatchId(0)),
        execution_target: Some(ExecutionTarget::Weiroll),
        batch_id: Some(BatchId(0)),
        produced_boundary: None,
        effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
        custody: None,
        resources: smallvec![],
        entitlements: smallvec![],
        source_span: None,
    };

    let n0 = graph.push_node(make_deposit("step_0")).unwrap();
    let n1 = graph.push_node(make_deposit("step_1")).unwrap();
    let n2 = graph.push_node(make_deposit("step_2")).unwrap();
    graph.push_edge(n0, n1, DependencyKind::TokenFlow).unwrap();

    // After n0 completes, both n1 and n2 are ready -> min-heap MUST emit [0, 1, 2], NOT FIFO [0, 2, 1].
    assert_eq!(graph.topo_order().unwrap(), vec![n0, n1, n2]);
}

fn sample_sealed_bundle(program_id: hpm_domain::ProgramId) -> LoweredBundle {
    LoweredBundle {
        bundle_id: 1,
        program_id,
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Multicall3,
        sender: address!("1111111111111111111111111111111111111111"),
        executor: address!("cA11bde05977b3631167028862bE2a173976CA11"),
        target_address: address!("cA11bde05977b3631167028862bE2a173976CA11"),
        native_value: U256::from(1_000_000_000_000_000_000u128),
        nonce: 7,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        gas_limit: 250_000,
        block_ref: BlockRef {
            chain: Chain::EthereumMainnet,
            number: 26_514_793,
            hash: B256::repeat_byte(0x01),
            parent_hash: B256::repeat_byte(0x02),
            state_root: B256::repeat_byte(0x03),
            timestamp: 1_795_000_000,
        },
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: B256::repeat_byte(0xAA),
        expires_at_unix_secs: 1_795_000_600,
        transactions: vec![SealedTxEnvelope {
            to: address!("cA11bde05977b3631167028862bE2a173976CA11"),
            value: U256::from(1_000_000_000_000_000_000u128),
            nonce: 7,
            data: Bytes::from_static(&[0x17, 0x4d, 0xea, 0x71, 0xaa]),
        }],
        required_boundaries: Vec::new(),
        sealed_code_pins: vec![SealedCodePin {
            address: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            expected_runtime_codehash: B256::repeat_byte(0x44),
            invoked_selectors: vec![[0xd0, 0xe3, 0x0d, 0xb0]],
            proxy: SealedProxyExpectation::None,
        }],
        postcondition_commitment: Some(PostConditionCommitment {
            guard_address: address!("9999999999999999999999999999999999999999"),
            mandatory_guard_call_index: 1,
            checks_digest: B256::repeat_byte(0x55),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 1,
        }),
        payload: LoweredPayload::Multicall3 {
            calls: vec![
                Multicall3Call {
                    target: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
                    allow_failure: false,
                    value: U256::from(1_000_000_000_000_000_000u128),
                    call_data: Bytes::from_static(&[0xd0, 0xe3, 0x0d, 0xb0]),
                },
                Multicall3Call {
                    target: address!("9999999999999999999999999999999999999999"),
                    allow_failure: false,
                    value: U256::ZERO,
                    call_data: Bytes::from_static(&[0x12, 0x34, 0x56, 0x78]),
                },
            ],
        },
    }
}

#[test]
fn program_id_ignores_spans_and_execution_id_catches_single_byte_tampering() {
    let mut g1 = ActionGraph::new();
    let base_node = IrNode {
        id: NodeId(0),
        label: "wrap_weth".to_owned(),
        chain: Chain::EthereumMainnet,
        op: IrOp::Deposit {
            protocol: ProtocolId::Weth,
            target: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
            pool_id: None,
        },
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Transaction,
        availability: Availability::InTx(BatchId(0)),
        provenance: AvailabilityProvenance::in_tx(BatchId(0)),
        execution_target: Some(ExecutionTarget::Weiroll),
        batch_id: Some(BatchId(0)),
        produced_boundary: None,
        effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
        custody: None,
        resources: smallvec![],
        entitlements: smallvec![],
        source_span: Some(SourceSpan::new(FileId(0), 0, 25)),
    };
    g1.push_node(base_node.clone()).unwrap();

    let mut g2 = ActionGraph::new();
    let mut moved_span_node = base_node;
    moved_span_node.source_span = Some(SourceSpan::new(FileId(9), 500, 900));
    g2.push_node(moved_span_node).unwrap();

    let p1 = ProgramIr::new(g1, B256::repeat_byte(0xAA));
    let p2 = ProgramIr::new(g2, B256::repeat_byte(0xAA));
    let pid1 = p1.compute_program_id();
    let pid2 = p2.compute_program_id();
    assert_eq!(pid1, pid2);

    let bundle = sample_sealed_bundle(pid1);

    assert!(bundle.validate_sealed_invariants().is_ok());
    let approved = bundle.compute_execution_id();
    // ProgramId and ExecutionId MUST be distinct cryptographic commitments!
    assert_ne!(approved.0, pid1.0);
    assert!(bundle.verify_byte_identity(approved).is_ok());

    // FC-01: Mutating a SINGLE byte of SealedTxEnvelope.data MUST produce a different ExecutionId!
    let mut tampered_tx = bundle.clone();
    if let Some(first_tx) = tampered_tx.transactions.first_mut() {
        first_tx.data = Bytes::from_static(&[0x17, 0x4d, 0xea, 0x71, 0xab]);
    }
    assert_ne!(tampered_tx.compute_execution_id(), approved);
    assert!(matches!(
        tampered_tx.verify_byte_identity(approved),
        Err(IrError::ExecutionIdMismatch { .. })
    ));

    // Mutating required_boundaries, sealed_code_pins, or postcondition_commitment alters ExecutionId!
    let mut tampered_boundary = bundle.clone();
    tampered_boundary.required_boundaries.push(BoundaryId(42));
    assert_ne!(tampered_boundary.compute_execution_id(), approved);

    let mut tampered_pin = bundle.clone();
    if let Some(pin) = tampered_pin.sealed_code_pins.first_mut() {
        pin.proxy = SealedProxyExpectation::Eip2535Diamond {
            selector_facets: vec![SealedDiamondFacetPin {
                selector: [0xd0, 0xe3, 0x0d, 0xb0],
                expected_facet_address: address!("7777777777777777777777777777777777777777"),
                expected_facet_codehash: B256::repeat_byte(0x77),
            }],
        };
    }
    assert_ne!(tampered_pin.compute_execution_id(), approved);

    let mut tampered_guard = bundle.clone();
    tampered_guard.postcondition_commitment = None;
    assert_ne!(tampered_guard.compute_execution_id(), approved);

    // Wave > 0 without required_boundaries MUST fail validate_sealed_invariants!
    let mut wave1_no_boundary = bundle.clone();
    wave1_no_boundary.wave = 1;
    assert!(matches!(
        wave1_no_boundary.validate_sealed_invariants(),
        Err(IrError::InvalidSealedBundle(_))
    ));

    // Empty sealed transactions MUST fail validate_sealed_invariants!
    let mut empty_txs = bundle.clone();
    empty_txs.transactions.clear();
    assert_eq!(
        empty_txs.validate_sealed_invariants(),
        Err(IrError::EmptySealedTransactions)
    );

    // Any late mutation (e.g. changing native_value by 1 wei or changing nonce) MUST fail!
    let mut tampered = bundle.clone();
    tampered.native_value = U256::from(1_000_000_000_000_000_001u128);
    assert!(matches!(
        tampered.verify_byte_identity(approved),
        Err(IrError::ExecutionIdMismatch { .. })
    ));

    let mut tampered_impl = bundle.clone();
    tampered_impl.verified_impl_codehashes.insert(
        address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        B256::repeat_byte(0xFE),
    );
    assert!(matches!(
        tampered_impl.verify_byte_identity(approved),
        Err(IrError::ExecutionIdMismatch { .. })
    ));

    // Mutating block_ref.chain MUST also invalidate ExecutionId!
    let mut tampered_block_chain = bundle;
    tampered_block_chain.block_ref.chain = Chain::Base;
    assert!(matches!(
        tampered_block_chain.verify_byte_identity(approved),
        Err(IrError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn program_id_commits_execution_target_batch_id_and_order_independent_provenance() {
    let make_program =
        |target: ExecutionTarget, batch: BatchId, prov: AvailabilityProvenance| -> ProgramIr {
            let mut g = ActionGraph::new();
            let nid = g
                .push_node(IrNode {
                    id: NodeId(0),
                    label: "action".to_owned(),
                    chain: Chain::Base,
                    op: IrOp::Deposit {
                        protocol: ProtocolId::Weth,
                        target: address!("4200000000000000000000000000000000000006"),
                        pool_id: None,
                    },
                    inputs: smallvec![],
                    outputs: smallvec![],
                    stage: Stage::Transaction,
                    availability: prov.primary_availability(),
                    provenance: prov.clone(),
                    execution_target: Some(target),
                    batch_id: Some(batch),
                    produced_boundary: None,
                    effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                    custody: None,
                    resources: smallvec![],
                    entitlements: smallvec![],
                    source_span: None,
                })
                .unwrap();
            let _ = g
                .push_value_with_provenance(nid, IrType::Uint256, Stage::Transaction, prov)
                .unwrap();
            ProgramIr::new(g, B256::repeat_byte(0xCC))
        };

    let p_a = Availability::AfterReceipt(BoundaryId(2))
        .join_provenance(Availability::AfterReceipt(BoundaryId(5)))
        .unwrap()
        .with_snapshot(SnapshotId(B256::repeat_byte(0x33)));
    let p_b = Availability::AfterReceipt(BoundaryId(5))
        .join_provenance(Availability::AfterReceipt(BoundaryId(2)))
        .unwrap()
        .with_snapshot(SnapshotId(B256::repeat_byte(0x33)));

    // Opposite join order produces IDENTICAL ProgramId!
    let weiroll_a = make_program(ExecutionTarget::Weiroll, BatchId(0), p_a.clone());
    let weiroll_b = make_program(ExecutionTarget::Weiroll, BatchId(0), p_b);
    assert_eq!(
        weiroll_a.compute_program_id(),
        weiroll_b.compute_program_id()
    );

    // Changing Weiroll -> Multicall3 ALWAYS changes ProgramId!
    let mc3 = make_program(ExecutionTarget::Multicall3, BatchId(0), p_a.clone());
    assert_ne!(weiroll_a.compute_program_id(), mc3.compute_program_id());

    // Changing explicit batch_id ALWAYS changes ProgramId!
    let other_batch = make_program(ExecutionTarget::Weiroll, BatchId(1), p_a);
    assert_ne!(
        weiroll_a.compute_program_id(),
        other_batch.compute_program_id()
    );
}

#[test]
fn action_graph_multi_return_abi_allocates_one_value_id_per_slot_with_aliases() {
    let mut graph = ActionGraph::new();
    let nid = graph
        .push_node(IrNode {
            id: NodeId(0),
            label: "call_get_reserves".to_owned(),
            chain: Chain::EthereumMainnet,
            op: IrOp::ContractCall {
                target: address!("1111111111111111111111111111111111111111"),
                selector: Some([0x09, 0x02, 0xf1, 0xac]),
            },
            inputs: smallvec![],
            outputs: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
            provenance: AvailabilityProvenance::in_tx(BatchId(0)),
            execution_target: Some(ExecutionTarget::Weiroll),
            batch_id: Some(BatchId(0)),
            produced_boundary: None,
            effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
            custody: None,
            resources: smallvec![],
            entitlements: smallvec![],
            source_span: None,
        })
        .unwrap();

    let prov = AvailabilityProvenance::in_tx(BatchId(0));
    // returns (uint256 x, uint256 y) -> MUST allocate EXACTLY 2 ValueIds (slots 0 and 1)!
    let vx = graph
        .push_abi_output(
            nid,
            0,
            Some("x"),
            IrType::Uint256,
            Stage::Transaction,
            prov.clone(),
        )
        .unwrap();
    // Repeated registration of slot 0 for numeric/named handle reuses the SAME ValueId!
    let vx_again = graph
        .push_abi_output(
            nid,
            0,
            None,
            IrType::Uint256,
            Stage::Transaction,
            prov.clone(),
        )
        .unwrap();
    let vy = graph
        .push_abi_output(nid, 1, Some("y"), IrType::Uint256, Stage::Transaction, prov)
        .unwrap();

    assert_eq!(vx, vx_again);
    assert_eq!(graph.value_count(), 2);
    assert_eq!(graph.get_node(nid).unwrap().outputs.as_slice(), &[vx, vy]);
    assert_eq!(graph.get_value(vx).unwrap().output_index, 0);
    assert_eq!(graph.get_value(vy).unwrap().output_index, 1);
    assert_eq!(graph.resolve_output_alias(nid, "0"), Some(vx));
    assert_eq!(graph.resolve_output_alias(nid, "x"), Some(vx));
    assert_eq!(graph.resolve_output_alias(nid, "1"), Some(vy));
    assert_eq!(graph.resolve_output_alias(nid, "y"), Some(vy));

    // Conflicting alias binding to a different ValueId MUST fail closed!
    assert!(matches!(
        graph.alias_output(nid, "x", vy),
        Err(IrError::ConflictingOutputAlias { .. })
    ));
}

#[test]
fn produced_boundary_and_abi_type_commit_into_program_id() {
    let make_bridge_prog = |produced: Option<BoundaryId>, abi_ty: Option<&str>| -> ProgramIr {
        let mut g = ActionGraph::new();
        let nid = g
            .push_node(IrNode {
                id: NodeId(0),
                label: "bridge_weth".to_owned(),
                chain: Chain::EthereumMainnet,
                op: IrOp::ContractCall {
                    target: address!("1111111111111111111111111111111111111111"),
                    selector: Some([0xaa, 0xbb, 0xcc, 0xdd]),
                },
                inputs: smallvec![],
                outputs: smallvec![],
                stage: Stage::Transaction,
                availability: Availability::InTx(BatchId(0)),
                provenance: AvailabilityProvenance::in_tx(BatchId(0)),
                execution_target: Some(ExecutionTarget::Weiroll),
                batch_id: Some(BatchId(0)),
                produced_boundary: produced,
                effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
                custody: None,
                resources: smallvec![],
                entitlements: smallvec![],
                source_span: None,
            })
            .unwrap();
        let vid = g
            .push_abi_output_typed(
                nid,
                0,
                Some("small"),
                IrType::Uint256,
                abi_ty,
                Stage::Transaction,
                AvailabilityProvenance::in_tx(BatchId(0)),
            )
            .unwrap();
        assert_eq!(g.get_value(vid).unwrap().abi_type.as_deref(), abi_ty);
        ProgramIr::new(g, B256::repeat_byte(0xAA))
    };

    let p_none = make_bridge_prog(None, Some("uint8"));
    let p_b1 = make_bridge_prog(Some(BoundaryId(1)), Some("uint8"));
    let p_tuple = make_bridge_prog(Some(BoundaryId(1)), Some("(address,uint96)"));
    assert_ne!(p_none.compute_program_id(), p_b1.compute_program_id());
    assert_ne!(p_b1.compute_program_id(), p_tuple.compute_program_id());
}

#[test]
fn beacon_pins_and_checks_digest_commit_into_execution_id() {
    // 1. PostConditionCommitment::compute_checks_digest is deterministic and tamper-evident.
    let d1 = PostConditionCommitment::compute_checks_digest(&[0x01, 0x02, 0x03, 0x04]);
    let d2 = PostConditionCommitment::compute_checks_digest(&[0x01, 0x02, 0x03, 0x05]);
    assert_ne!(d1, B256::ZERO);
    assert_ne!(d1, d2);

    // 2. SealedProxyExpectation::Eip1967Beacon MUST pin BOTH beacon address and beacon codehash!
    let mut bundle = sample_sealed_bundle(hpm_domain::ProgramId(B256::repeat_byte(0x11)));
    bundle.sealed_code_pins = vec![SealedCodePin {
        address: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        expected_runtime_codehash: B256::repeat_byte(0x44),
        invoked_selectors: vec![],
        proxy: SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: None,
            expected_beacon_codehash: Some(B256::repeat_byte(0x66)),
            expected_impl_address: Some(address!("3333333333333333333333333333333333333333")),
            expected_impl_codehash: B256::repeat_byte(0x55),
        },
    }];
    assert!(matches!(
        bundle.validate_sealed_invariants(),
        Err(IrError::InvalidSealedBundle(_))
    ));

    bundle.sealed_code_pins = vec![SealedCodePin {
        address: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        expected_runtime_codehash: B256::repeat_byte(0x44),
        invoked_selectors: vec![],
        proxy: SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(address!("2222222222222222222222222222222222222222")),
            expected_beacon_codehash: None,
            expected_impl_address: Some(address!("3333333333333333333333333333333333333333")),
            expected_impl_codehash: B256::repeat_byte(0x55),
        },
    }];
    assert!(matches!(
        bundle.validate_sealed_invariants(),
        Err(IrError::InvalidSealedBundle(_))
    ));

    bundle.sealed_code_pins = vec![SealedCodePin {
        address: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
        expected_runtime_codehash: B256::repeat_byte(0x44),
        invoked_selectors: vec![],
        proxy: SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(address!("2222222222222222222222222222222222222222")),
            expected_beacon_codehash: Some(B256::repeat_byte(0x66)),
            expected_impl_address: Some(address!("3333333333333333333333333333333333333333")),
            expected_impl_codehash: B256::repeat_byte(0x55),
        },
    }];
    assert!(bundle.validate_sealed_invariants().is_ok());
    let exec_1 = bundle.compute_execution_id();
    if let Some(pin) = bundle.sealed_code_pins.first_mut() {
        pin.proxy = SealedProxyExpectation::Eip1967Beacon {
            expected_beacon_address: Some(address!("2222222222222222222222222222222222222222")),
            expected_beacon_codehash: Some(B256::repeat_byte(0x67)),
            expected_impl_address: Some(address!("3333333333333333333333333333333333333333")),
            expected_impl_codehash: B256::repeat_byte(0x55),
        };
    }
    assert_ne!(exec_1, bundle.compute_execution_id());
}

#[test]
fn zero_alloc_alias_lookup_handles_bounds_and_multiple_producers() {
    let mut g = ActionGraph::new();
    let make_node = |label: &str| IrNode {
        id: NodeId(0),
        label: label.to_owned(),
        chain: Chain::Base,
        op: IrOp::ConstLiteral {
            canonical_bytes: vec![1],
        },
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Const,
        availability: Availability::Const,
        provenance: AvailabilityProvenance::const_empty(),
        execution_target: None,
        batch_id: None,
        produced_boundary: None,
        effects: EffectSet::from_bits(EffectSet::PURE),
        custody: None,
        resources: smallvec![],
        entitlements: smallvec![],
        source_span: None,
    };
    let n0 = g.push_node(make_node("a")).unwrap();
    let n1 = g.push_node(make_node("b")).unwrap();
    let v0 = g
        .push_abi_output(
            n0,
            0,
            Some("mid"),
            IrType::Uint256,
            Stage::Const,
            AvailabilityProvenance::const_empty(),
        )
        .unwrap();
    let v1 = g
        .push_abi_output(
            n1,
            0,
            Some("mid"),
            IrType::Uint256,
            Stage::Const,
            AvailabilityProvenance::const_empty(),
        )
        .unwrap();
    assert_eq!(g.resolve_output_alias(n0, "0"), Some(v0));
    assert_eq!(g.resolve_output_alias(n0, "mid"), Some(v0));
    assert_eq!(g.resolve_output_alias(n0, "aaa"), None);
    assert_eq!(g.resolve_output_alias(n0, "zzz"), None);
    assert_eq!(g.resolve_output_alias(n1, "mid"), Some(v1));
    assert_eq!(g.resolve_output_alias(NodeId(99), "mid"), None);
}

#[test]
fn sorted_fast_path_matches_unsorted_canonical_execution_id() {
    let mut sorted = sample_sealed_bundle(hpm_domain::ProgramId(B256::repeat_byte(0x22)));
    let f1 = SealedDiamondFacetPin {
        selector: [0x11, 0x11, 0x11, 0x11],
        expected_facet_address: address!("1000000000000000000000000000000000000001"),
        expected_facet_codehash: B256::repeat_byte(0x31),
    };
    let f2 = SealedDiamondFacetPin {
        selector: [0x22, 0x22, 0x22, 0x22],
        expected_facet_address: address!("2000000000000000000000000000000000000002"),
        expected_facet_codehash: B256::repeat_byte(0x32),
    };
    let pin_a = SealedCodePin {
        address: address!("1000000000000000000000000000000000000001"),
        expected_runtime_codehash: B256::repeat_byte(0x41),
        invoked_selectors: vec![[0x11, 0x11, 0x11, 0x11], [0x22, 0x22, 0x22, 0x22]],
        proxy: SealedProxyExpectation::Eip2535Diamond {
            selector_facets: vec![f1, f2],
        },
    };
    let pin_b = SealedCodePin {
        address: address!("2000000000000000000000000000000000000002"),
        expected_runtime_codehash: B256::repeat_byte(0x42),
        invoked_selectors: vec![[0x33, 0x33, 0x33, 0x33]],
        proxy: SealedProxyExpectation::None,
    };
    sorted.required_boundaries = vec![BoundaryId(1), BoundaryId(3)];
    sorted.sealed_code_pins = vec![pin_a.clone(), pin_b.clone()];

    let mut unsorted = sorted.clone();
    unsorted.required_boundaries = vec![BoundaryId(3), BoundaryId(1), BoundaryId(3)];
    let mut pin_a_unsorted = pin_a;
    pin_a_unsorted.invoked_selectors = vec![
        [0x22, 0x22, 0x22, 0x22],
        [0x11, 0x11, 0x11, 0x11],
        [0x22, 0x22, 0x22, 0x22],
    ];
    pin_a_unsorted.proxy = SealedProxyExpectation::Eip2535Diamond {
        selector_facets: vec![f2, f1, f2],
    };
    unsorted.sealed_code_pins = vec![pin_b, pin_a_unsorted];

    assert_eq!(
        sorted.compute_execution_id(),
        unsorted.compute_execution_id()
    );
}

fn single_op_program(op: IrOp) -> Result<ProgramIr, String> {
    let mut g = ActionGraph::new();
    g.push_node(IrNode {
        id: NodeId(0),
        label: "op".to_owned(),
        chain: Chain::EthereumMainnet,
        op,
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Transaction,
        availability: Availability::InTx(BatchId(0)),
        provenance: AvailabilityProvenance::in_tx(BatchId(0)),
        execution_target: Some(ExecutionTarget::Weiroll),
        batch_id: Some(BatchId(0)),
        produced_boundary: None,
        effects: EffectSet::from_bits(EffectSet::ONCHAIN_WRITE),
        custody: None,
        resources: smallvec![],
        entitlements: smallvec![],
        source_span: None,
    })
    .map_err(|err| err.to_string())?;
    Ok(ProgramIr::new(g, B256::repeat_byte(0xAA)))
}

#[test]
fn pool_id_commits_into_program_id_and_serde() -> Result<(), String> {
    let target = address!("bD216513d74C8cf14cf4747E6AaA6420FF64ee9e");
    let pid_a = B256::repeat_byte(0x59);
    let pid_zero = B256::ZERO;

    let dep_none = single_op_program(IrOp::Deposit {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: None,
    })?;
    let dep_a = single_op_program(IrOp::Deposit {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(pid_a),
    })?;
    let dep_zero = single_op_program(IrOp::Deposit {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(pid_zero),
    })?;
    if dep_none.compute_program_id() == dep_a.compute_program_id()
        || dep_none.compute_program_id() == dep_zero.compute_program_id()
        || dep_a.compute_program_id() == dep_zero.compute_program_id()
    {
        return Err(String::from(
            "Deposit pool_id variants must produce distinct ProgramIds",
        ));
    }

    let upd_none = single_op_program(IrOp::Update {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: None,
    })?;
    let upd_a = single_op_program(IrOp::Update {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(pid_a),
    })?;
    let upd_zero = single_op_program(IrOp::Update {
        protocol: ProtocolId::UniswapV4,
        target,
        pool_id: Some(pid_zero),
    })?;
    if upd_none.compute_program_id() == upd_a.compute_program_id()
        || upd_none.compute_program_id() == upd_zero.compute_program_id()
        || upd_a.compute_program_id() == upd_zero.compute_program_id()
    {
        return Err(String::from(
            "Update pool_id variants must produce distinct ProgramIds",
        ));
    }

    let dep_none_op = &dep_none
        .graph
        .get_node(NodeId(0))
        .ok_or_else(|| String::from("missing deposit node"))?
        .op;
    let dep_none_json = serde_json::to_string(dep_none_op).map_err(|err| err.to_string())?;
    if dep_none_json.contains("pool_id") {
        return Err(format!(
            "expected None pool_id omitted, got {dep_none_json}"
        ));
    }
    let dep_a_op = &dep_a
        .graph
        .get_node(NodeId(0))
        .ok_or_else(|| String::from("missing deposit node"))?
        .op;
    let dep_a_json = serde_json::to_string(dep_a_op).map_err(|err| err.to_string())?;
    if !dep_a_json.contains("pool_id") {
        return Err(format!(
            "expected Some pool_id serialized, got {dep_a_json}"
        ));
    }
    let dep_a_rt: IrOp = serde_json::from_str(&dep_a_json).map_err(|err| err.to_string())?;
    if &dep_a_rt != dep_a_op {
        return Err(format!("pool_id serde roundtrip mismatch: {dep_a_rt:?}"));
    }
    Ok(())
}

#[test]
fn swap_min_amount_out_commits_into_program_id_and_serde() -> Result<(), String> {
    let wbtc = AssetId::erc20(
        Chain::EthereumMainnet,
        address!("2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599"),
    );
    let weth = AssetId::erc20(
        Chain::EthereumMainnet,
        address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
    );

    let swap_none = single_op_program(IrOp::Swap {
        asset_in: wbtc,
        asset_out: weth,
        max_slippage_bps: 30,
        min_amount_out: None,
    })?;
    let swap_zero = single_op_program(IrOp::Swap {
        asset_in: wbtc,
        asset_out: weth,
        max_slippage_bps: 30,
        min_amount_out: Some(U256::ZERO),
    })?;
    let swap_five = single_op_program(IrOp::Swap {
        asset_in: wbtc,
        asset_out: weth,
        max_slippage_bps: 30,
        min_amount_out: Some(U256::from(5_000_000_000_000_000_000u128)),
    })?;
    if swap_none.compute_program_id() == swap_zero.compute_program_id()
        || swap_none.compute_program_id() == swap_five.compute_program_id()
        || swap_zero.compute_program_id() == swap_five.compute_program_id()
    {
        return Err(String::from(
            "Swap min_amount_out variants must produce distinct ProgramIds",
        ));
    }

    let swap_none_op = &swap_none
        .graph
        .get_node(NodeId(0))
        .ok_or_else(|| String::from("missing swap node"))?
        .op;
    let swap_none_json = serde_json::to_string(swap_none_op).map_err(|err| err.to_string())?;
    if swap_none_json.contains("min_amount_out") {
        return Err(format!(
            "expected None min_amount_out omitted, got {swap_none_json}"
        ));
    }
    let swap_five_op = &swap_five
        .graph
        .get_node(NodeId(0))
        .ok_or_else(|| String::from("missing swap node"))?
        .op;
    let swap_five_json = serde_json::to_string(swap_five_op).map_err(|err| err.to_string())?;
    if !swap_five_json.contains("min_amount_out") {
        return Err(format!(
            "expected Some min_amount_out serialized, got {swap_five_json}"
        ));
    }
    let swap_five_rt: IrOp =
        serde_json::from_str(&swap_five_json).map_err(|err| err.to_string())?;
    if &swap_five_rt != swap_five_op {
        return Err(format!(
            "min_amount_out serde roundtrip mismatch: {swap_five_rt:?}"
        ));
    }
    Ok(())
}

#[test]
fn lowered_payload_exposes_dispatch_for_every_backend() {
    assert_eq!(
        LoweredPayload::Weiroll {
            commands: Vec::new(),
            state: Vec::new()
        }
        .dispatch(),
        LoweredDispatch::WeirollExecute,
    );
    assert_eq!(
        LoweredPayload::RawCalldata { txs: Vec::new() }.dispatch(),
        LoweredDispatch::RawCalldata,
    );
    let call = |value| Multicall3Call {
        target: address!("0000000000000000000000000000000000000001"),
        allow_failure: false,
        value,
        call_data: Bytes::new(),
    };
    assert_eq!(
        LoweredPayload::Multicall3 {
            calls: vec![call(U256::ZERO)]
        }
        .dispatch(),
        LoweredDispatch::Multicall3Aggregate3,
    );
    assert_eq!(
        LoweredPayload::Multicall3 {
            calls: vec![call(U256::ONE)]
        }
        .dispatch(),
        LoweredDispatch::Multicall3Aggregate3Value,
    );
    let medici = LoweredPayload::Makina {
        dialect: MakinaDialect::MediciV1,
        commands: vec![B256::ZERO],
        state: Vec::new(),
        checked_bitmap: 0,
        merkle_leaf: B256::ZERO,
        merkle_proof: Vec::new(),
        expected_root: B256::ZERO,
        dispatch: None,
    };
    assert_eq!(medici.dispatch(), LoweredDispatch::MediciV1);
}

#[test]
fn legacy_makina_payload_keeps_its_wire_format_and_commitment() {
    let legacy = serde_json::json!({
        "backend": "makina",
        "dialect": MakinaDialect::MakinaCoreV2,
        "commands": [],
        "state": [],
        "checked_bitmap": 123,
        "merkle_leaf": B256::ZERO,
        "merkle_proof": [B256::repeat_byte(0x44)],
        "expected_root": B256::repeat_byte(0x55)
    });
    let payload: LoweredPayload = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(serde_json::to_value(&payload).unwrap(), legacy);
    assert_eq!(
        payload.dispatch(),
        LoweredDispatch::MakinaCaliber {
            dialect: MakinaDialect::MakinaCoreV2,
            dispatch: None
        },
    );
    let mut canonical = CanonicalWriter::new("hpm.dev/v1/lowered-payload");
    canonical
        .write_u8(1)
        .write_u8(1)
        .write_u32(0)
        .write_u32(0)
        .write_u128(123)
        .write_b256(B256::ZERO)
        .write_b256(B256::repeat_byte(0x55))
        .write_u32(1)
        .write_b256(B256::repeat_byte(0x44));
    assert_eq!(payload.calldata_hash(), canonical.finalize());

    let wide = legacy.to_string().replace(
        "\"checked_bitmap\":123",
        &format!("\"checked_bitmap\":{}", u128::MAX),
    );
    let wide_payload: LoweredPayload = serde_json::from_str(&wide).unwrap();
    assert!(matches!(
        wide_payload,
        LoweredPayload::Makina {
            checked_bitmap: u128::MAX,
            ..
        }
    ));
}

#[test]
fn caliber_and_makinax_dispatch_round_trip_and_bind_secondary_calldata_arguments() {
    let token = address!("0000000000000000000000000000000000000001");
    for dialect in [MakinaDialect::MakinaCoreV2, MakinaDialect::MakinaX] {
        let make_bundle = |entrypoint| {
            let mut bundle = sample_sealed_bundle(hpm_domain::ProgramId(B256::repeat_byte(0x11)));
            bundle.target = ExecutionTarget::Makina { dialect };
            bundle.payload = LoweredPayload::Makina {
                dialect,
                commands: vec![B256::repeat_byte(0x12)],
                state: vec![Bytes::from_static(b"primary")],
                checked_bitmap: 1 << 127,
                merkle_leaf: B256::repeat_byte(0x14),
                merkle_proof: vec![B256::repeat_byte(0x15)],
                expected_root: B256::repeat_byte(0x16),
                dispatch: Some(Box::new(MakinaCaliberDispatch {
                    position_id: U256::from(11),
                    is_debt: true,
                    group_id: U256::from(12),
                    affected_tokens: vec![token],
                    position_tokens: vec![token],
                    entrypoint,
                })),
            };
            bundle
        };

        let with_accounting = |state| {
            make_bundle(MakinaCaliberEntrypoint::ManagePosition {
                paired_accounting: Some(Box::new(MakinaAccountingDispatch {
                    group_id: U256::from(13),
                    affected_tokens: vec![token],
                    position_tokens: vec![],
                    commands: vec![B256::repeat_byte(0x23)],
                    state: vec![Bytes::from_static(state)],
                    state_bitmap: 1 << 127,
                    merkle_proof: vec![B256::repeat_byte(0x24)],
                })),
            })
        };
        let harvest = |min_output_amount| {
            make_bundle(MakinaCaliberEntrypoint::Harvest {
                swap_orders: vec![MakinaDispatchSwapOrder {
                    swapper_id: 7,
                    data: Bytes::from_static(b"swap"),
                    input_token: token,
                    output_token: token,
                    input_amount: U256::from(42),
                    min_output_amount,
                }],
            })
        };
        let account = make_bundle(MakinaCaliberEntrypoint::AccountForPosition);
        for (bundle, instruction_type) in [
            (with_accounting(b"one"), 0),
            (account, 1),
            (harvest(U256::ONE), 2),
        ] {
            let restored: LoweredPayload =
                serde_json::from_str(&serde_json::to_string(&bundle.payload).unwrap()).unwrap();
            assert_eq!(restored, bundle.payload);
            let observed = match restored.dispatch() {
                LoweredDispatch::MakinaCaliber {
                    dialect,
                    dispatch: Some(dispatch),
                } => Some((dialect, dispatch.entrypoint.instruction_type())),
                _ => None,
            };
            assert_eq!(observed, Some((dialect, instruction_type)));
        }
        assert_ne!(
            with_accounting(b"one").compute_execution_id(),
            with_accounting(b"two").compute_execution_id(),
        );
        assert_ne!(
            harvest(U256::ONE).payload.calldata_hash(),
            harvest(U256::ZERO).payload.calldata_hash(),
        );
    }
}

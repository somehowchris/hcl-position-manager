//! Unit tests verifying `ActionGraph` acyclicity, `BackendCapFlags`, `ProgramId` span-invariance,
//! and `ExecutionId` byte-identity tamper resistance (`FC-01`).

use std::collections::BTreeMap;

use alloy_primitives::{B256, U256, address};
use bytes::Bytes;
use hpm_domain::{
    AssetId, Availability, BatchId, BlockRef, Chain, DependencyKind, EffectSet, ExecutionTarget,
    FileId, MakinaDialect, ProtocolId, ReceiptStandard, SourceSpan, Stage,
};
use hpm_execution_ir::{
    AccessMode, ActionGraph, BackendCapFlags, CustodyDomain, EntitlementEffect, IrError, IrNode,
    IrOp, IrType, LoweredBundle, LoweredPayload, Multicall3Call, NodeId, ProgramIr, ResourceAccess,
    ResourceKey, backend_capabilities,
};
use smallvec::smallvec;

#[test]
fn backend_capabilities_match_spec_matrix() {
    let weiroll = backend_capabilities(ExecutionTarget::Weiroll);
    assert!(weiroll.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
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

    let raw = backend_capabilities(ExecutionTarget::RawCalldata);
    assert!(!raw.flags.contains(BackendCapFlags::ATOMIC_MULTI_CALL));
    assert!(
        raw.flags
            .contains(BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER)
    );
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
            },
            inputs: smallvec![],
            outputs: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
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
            },
            inputs: smallvec![v0],
            outputs: smallvec![],
            stage: Stage::Transaction,
            availability: Availability::InTx(BatchId(0)),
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
        },
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Transaction,
        availability: Availability::InTx(BatchId(0)),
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
        },
        inputs: smallvec![],
        outputs: smallvec![],
        stage: Stage::Transaction,
        availability: Availability::InTx(BatchId(0)),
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

    let bundle = LoweredBundle {
        bundle_id: 1,
        program_id: pid1,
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
        payload: LoweredPayload::Multicall3 {
            calls: vec![Multicall3Call {
                target: address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"),
                allow_failure: false,
                value: U256::from(1_000_000_000_000_000_000u128),
                call_data: Bytes::from_static(&[0xd0, 0xe3, 0x0d, 0xb0]),
            }],
        },
    };

    let approved = bundle.compute_execution_id();
    // ProgramId and ExecutionId MUST be distinct cryptographic commitments!
    assert_ne!(approved.0, pid1.0);
    assert!(bundle.verify_byte_identity(approved).is_ok());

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

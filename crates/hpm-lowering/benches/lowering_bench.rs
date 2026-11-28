//! Reproducible 2-vCPU Criterion benchmarks for `hpm-lowering`:
//! Weiroll, Makina Caliber (`MakinaCoreV2` double-hashed leaf + MSB-first bitmap + Merkle proof),
//! Multicall3 (`aggregate3Value`), and canonical BLAKE3 `ExecutionId` sealing.

use std::collections::BTreeMap;
use std::hint::black_box;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use criterion::{Criterion, criterion_group, criterion_main};
use hpm_domain::{BlockRef, Chain, ExecutionTarget, MakinaDialect, ProgramId};
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, DebtPositionKind, ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_SELECTOR,
    LoweringCall, LoweringPolicy, LoweringRequest, MULTICALL3_ADDRESS, MakinaContext,
    MakinaInstructionMetadata, MakinaMerkleTree, MerkleOddPadding, ReturnCaptureMode,
    ReturnDataShape, compute_makina_core_v2_leaf, compute_slot_index_bitmap,
    encode_weiroll_program, lower_bundle, verify_execution_id_byte_identity,
};

const SENDER: Address = address!("1111111111111111111111111111111111111111");
const EXECUTOR: Address = address!("2222222222222222222222222222222222222222");
const RECIPIENT: Address = address!("5555555555555555555555555555555555555555");
const SPENDER: Address = address!("6666666666666666666666666666666666666666");
const CALIBER: Address = address!("D1A2d9DF5db842DA2Ee81075Fa441602B2352915");
const WETH_ETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");

const fn bench_block_ref() -> BlockRef {
    BlockRef {
        chain: Chain::EthereumMainnet,
        number: 26_514_793,
        hash: B256::repeat_byte(0x01),
        parent_hash: B256::repeat_byte(0x02),
        state_root: B256::repeat_byte(0x03),
        timestamp: 1_795_000_000,
    }
}

fn build_weiroll_calls() -> Vec<LoweringCall> {
    vec![
        LoweringCall {
            target: WETH_ETH,
            selector: Some(ERC20_APPROVE_SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::pinned_address(SPENDER, CallArgRole::Spender),
                CallArg::u256(
                    U256::from(1_000_000u64),
                    CallArgRole::BoundedAmount,
                    ArgMutability::MutableBounded,
                ),
            ],
            return_mode: ReturnCaptureMode::FixedWord,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
        LoweringCall {
            target: WETH_ETH,
            selector: Some(ERC20_TRANSFER_SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::pinned_address(RECIPIENT, CallArgRole::Recipient),
                CallArg::RuntimeReturn {
                    from_call_index: 0,
                    role: CallArgRole::BoundedAmount,
                    shape: ReturnDataShape::Fixed32,
                },
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
    ]
}

fn build_multicall_calls() -> Vec<LoweringCall> {
    (0u64..8)
        .map(|i| LoweringCall {
            target: WETH_ETH,
            selector: Some(ERC20_TRANSFER_SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::pinned_address(RECIPIENT, CallArgRole::Recipient),
                CallArg::u256(
                    U256::from(10_000u64.saturating_add(i)),
                    CallArgRole::BoundedAmount,
                    ArgMutability::Pinned,
                ),
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        })
        .collect()
}

fn bench_lowering_backends(c: &mut Criterion) {
    let policy = LoweringPolicy::default();
    let weiroll_calls = build_weiroll_calls();

    let weiroll_req = LoweringRequest {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0xAA)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target: ExecutionTarget::Weiroll,
        sender: SENDER,
        executor: EXECUTOR,
        target_address: EXECUTOR,
        native_value: U256::ZERO,
        nonce: 7,
        max_fee_per_gas: 25_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        gas_limit: 300_000,
        block_ref: bench_block_ref(),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: B256::repeat_byte(0xBB),
        expires_at_unix_secs: 1_795_000_300,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls: weiroll_calls.clone(),
        makina: None,
    };

    // Pre-build a 16-leaf Makina Caliber Merkle tree matching `weiroll_calls`.
    let encoded_for_tree = encode_weiroll_program(&weiroll_calls, &policy).ok();
    let mut makina_req = weiroll_req.clone();
    makina_req.target = ExecutionTarget::Makina {
        dialect: MakinaDialect::MakinaCoreV2,
    };
    makina_req.executor = CALIBER;
    makina_req.target_address = CALIBER;

    if let Some(enc) = encoded_for_tree
        && let Ok(bitmap) = compute_slot_index_bitmap(&enc.commitments, enc.state.len())
        && let Ok(leaf) = compute_makina_core_v2_leaf(
            U256::from(1u64),
            DebtPositionKind::Asset,
            U256::from(1u64),
            1,
            &[WETH_ETH],
            &[WETH_ETH],
            &enc.commands,
            &enc.state,
            bitmap,
        )
    {
        let mut leaves = vec![leaf];
        for i in 1u8..16 {
            leaves.push(keccak256([i; 32]));
        }
        if let Ok(tree) = MakinaMerkleTree::build(&leaves, MerkleOddPadding::PromoteOdd)
            && let Ok(proof) = tree.proof(0)
        {
            makina_req.makina = Some(MakinaContext {
                metadata: MakinaInstructionMetadata::MakinaCoreV2 {
                    position_id: U256::from(1u64),
                    is_debt: false,
                    group_id: U256::from(1u64),
                    instruction_type: 1,
                    affected_tokens: vec![WETH_ETH],
                    position_tokens: vec![WETH_ETH],
                },
                merkle_proof: proof,
                expected_root: tree.root(),
            });
        }
    }

    let multicall_req = LoweringRequest {
        target: ExecutionTarget::Multicall3,
        executor: MULTICALL3_ADDRESS,
        target_address: MULTICALL3_ADDRESS,
        calls: build_multicall_calls(),
        makina: None,
        ..weiroll_req.clone()
    };

    let mut group = c.benchmark_group("hpm_lowering/backends");
    group.bench_function("weiroll_lower_and_seal", |b| {
        b.iter(|| lower_bundle(black_box(&weiroll_req), black_box(&policy)));
    });
    group.bench_function("makina_caliber_v2_lower_verify_and_seal", |b| {
        b.iter(|| lower_bundle(black_box(&makina_req), black_box(&policy)));
    });
    group.bench_function("multicall3_8_calls_lower_and_seal", |b| {
        b.iter(|| lower_bundle(black_box(&multicall_req), black_box(&policy)));
    });

    if let Ok(sealed) = lower_bundle(&makina_req, &policy) {
        group.bench_function("execution_id_byte_identity_verify", |b| {
            b.iter(|| {
                verify_execution_id_byte_identity(
                    black_box(&sealed.bundle),
                    black_box(sealed.execution_id),
                )
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_lowering_backends);
criterion_main!(benches);

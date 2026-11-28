//! Comprehensive unit, golden-vector (`MediciV1`, `MakinaCoreV2` Caliber, `MakinaX`, Enso
//! Weiroll, Multicall3), security (`FC-01`, `FC-03`), registry pinning, and property tests for
//! `hpm-lowering`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use alloy_primitives::{Address, B256, U256, address, keccak256};
use alloy_sol_types::SolValue;
use bytes::Bytes;
use hpm_domain::{
    BlockRef, BoundaryId, Chain, DiagCode, ExecutionTarget, MakinaDialect, ProgramId,
    RawCalldataPolicy,
};
use hpm_execution_ir::LoweredPayload;
use hpm_lowering::{
    ArgMutability, AtomicityRequirement, BroadcastReceiptStatus, CallArg, CallArgRole,
    CallFailureMode, CallKind, CallerContextRequirement, DebtPositionKind, ERC20_APPROVE_SELECTOR,
    ERC20_TRANSFER_SELECTOR, LoweringCall, LoweringError, LoweringPolicy, LoweringRequest,
    LoweringWarning, MAINNET_USDT_ADDRESS, MEDICI_V1_ODD_SENTINEL, MULTICALL3_ADDRESS,
    MakinaContext, MakinaInstructionMetadata, MakinaMerkleTree, MerkleOddPadding,
    OptionalClaimPolicy, ReturnCaptureMode, ReturnDataShape, SafeErc20ReturnPolicy, SlotCommitment,
    WEIROLL_ALLOWED_FLAGS_MASK, WEIROLL_END_OF_ARGS, WEIROLL_FLAG_EXTENDED_COMMAND,
    WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK, WEIROLL_NO_OUTPUT, compute_commands_hash,
    compute_makina_core_v2_leaf, compute_makina_x_leaf, compute_masked_state_hash,
    compute_medici_v1_leaf, compute_slot_index_bitmap, decode_weiroll_command_word,
    encode_caliber_account_for_position_calldata, encode_caliber_manage_position_calldata,
    encode_medici_v1_calldata, encode_weiroll_command_word, encode_weiroll_program, lower_bundle,
    pin_registry_codehashes, validate_weiroll_command_word, verify_execution_id_byte_identity,
    verify_merkle_proof, verify_multicall3_erc20_return_data, verify_sealed_bundle_for_broadcast,
};
use proptest::prelude::{ProptestConfig, any, proptest};

const SENDER: Address = address!("1111111111111111111111111111111111111111");
const EXECUTOR: Address = address!("2222222222222222222222222222222222222222");
const TARGET_A: Address = address!("3333333333333333333333333333333333333333");
const TARGET_B: Address = address!("4444444444444444444444444444444444444444");
const RECIPIENT: Address = address!("5555555555555555555555555555555555555555");
const ATTACKER: Address = address!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
const SPENDER: Address = address!("6666666666666666666666666666666666666666");
const MATH_LIB: Address = address!("7777777777777777777777777777777777777777");
const CALIBER: Address = address!("D1A2d9DF5db842DA2Ee81075Fa441602B2352915");
const WETH_ETH: Address = address!("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");

const fn sample_block_ref(chain: Chain) -> BlockRef {
    BlockRef {
        chain,
        number: 26_514_793,
        hash: B256::repeat_byte(0x01),
        parent_hash: B256::repeat_byte(0x02),
        state_root: B256::repeat_byte(0x03),
        timestamp: 1_795_000_000,
    }
}

const fn base_request(target: ExecutionTarget, calls: Vec<LoweringCall>) -> LoweringRequest {
    let target_address = match target {
        ExecutionTarget::Multicall3 => MULTICALL3_ADDRESS,
        ExecutionTarget::Makina { .. } => CALIBER,
        _ => EXECUTOR,
    };
    LoweringRequest {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0xAB)),
        wave: 0,
        chain: Chain::EthereumMainnet,
        target,
        sender: SENDER,
        executor: target_address,
        target_address,
        native_value: U256::ZERO,
        nonce: 42,
        max_fee_per_gas: 25_000_000_000,
        max_priority_fee_per_gas: 1_500_000_000,
        gas_limit: 400_000,
        block_ref: sample_block_ref(Chain::EthereumMainnet),
        verified_codehashes: BTreeMap::new(),
        verified_impl_codehashes: BTreeMap::new(),
        mandate_hash: B256::repeat_byte(0xCC),
        expires_at_unix_secs: 1_795_000_300,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls,
        makina: None,
    }
}

fn sample_transfer_call(amount: u64, mutability: ArgMutability) -> LoweringCall {
    LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_TRANSFER_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::pinned_address(RECIPIENT, CallArgRole::Recipient),
            CallArg::u256(U256::from(amount), CallArgRole::BoundedAmount, mutability),
        ],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

#[test]
fn weiroll_golden_word_layout_runtime_wiring_extended_command_and_slot_10_hex_regression() {
    let sel = [0xde, 0xad, 0xbe, 0xef];
    let word = encode_weiroll_command_word(
        sel,
        0x01,
        [0x00, 0x01, 0x82, 0xFF, 0xFF, 0xFF],
        0x0a,
        TARGET_A,
    )
    .unwrap();
    let decoded = decode_weiroll_command_word(word);
    assert_eq!(decoded.selector, sel);
    assert_eq!(decoded.flags, 0x01);
    assert_eq!(decoded.call_kind, CallKind::Call);
    assert_eq!(decoded.input_slots, [0x00, 0x01, 0x82, 0xFF, 0xFF, 0xFF]);
    assert_eq!(decoded.output_slot, 0x0a);
    assert_eq!(decoded.target, TARGET_A);

    let args0: Vec<CallArg> = (1u64..=8)
        .map(|i| {
            CallArg::u256(
                U256::from(i),
                CallArgRole::BoundedAmount,
                ArgMutability::MutableBounded,
            )
        })
        .collect();
    let calls = vec![
        LoweringCall {
            target: TARGET_A,
            selector: Some([0x11, 0x22, 0x33, 0x44]),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: args0,
            return_mode: ReturnCaptureMode::FixedWord,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
        LoweringCall {
            target: TARGET_B,
            selector: Some([0xaa, 0xbb, 0xcc, 0xdd]),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::RuntimeReturn {
                    from_call_index: 0,
                    role: CallArgRole::BoundedAmount,
                    shape: ReturnDataShape::Fixed32,
                },
                CallArg::pinned_address(RECIPIENT, CallArgRole::Recipient),
                CallArg::u256(
                    U256::from(99u64),
                    CallArgRole::MinOutput,
                    ArgMutability::MutableBounded,
                ),
            ],
            return_mode: ReturnCaptureMode::FixedWord,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
    ];

    let req = base_request(ExecutionTarget::Weiroll, calls);
    let sealed = lower_bundle(&req, &LoweringPolicy::default()).unwrap();
    let LoweredPayload::Weiroll { commands, state } = &sealed.bundle.payload else {
        assert!(
            matches!(sealed.bundle.payload, LoweredPayload::Weiroll { .. }),
            "expected Weiroll"
        );
        return;
    };
    assert_eq!(commands.len(), 3);
    assert_eq!(state.len(), 12);

    let cmd0 = decode_weiroll_command_word(*commands.first().unwrap());
    assert!(cmd0.is_extended());
    assert_eq!(
        cmd0.flags & WEIROLL_FLAG_EXTENDED_COMMAND,
        WEIROLL_FLAG_EXTENDED_COMMAND
    );
    assert_eq!(cmd0.output_slot, 8);
    assert_eq!(
        commands.get(1).and_then(|w| w.0.get(0..8)),
        Some([0, 1, 2, 3, 4, 5, 6, 7].as_slice())
    );
    assert_eq!(
        commands.get(1).and_then(|w| w.0.get(8)),
        Some(&WEIROLL_END_OF_ARGS)
    );
    let cmd1 = decode_weiroll_command_word(*commands.get(2).unwrap());
    assert_eq!(cmd1.input_slots.first().copied(), Some(8));
    assert_eq!(cmd1.output_slot, 11);
}

#[test]
fn fc03_weiroll_forbids_unpinned_raw_data_bits_and_raw_override() {
    let policy = LoweringPolicy::default();
    for bad_bit in [0x04u8, 0x08u8, 0x10u8, 0x20u8, 0x3Cu8] {
        assert!(matches!(
            encode_weiroll_command_word(
                ERC20_TRANSFER_SELECTOR,
                0x01 | bad_bit,
                [WEIROLL_END_OF_ARGS; 6],
                WEIROLL_NO_OUTPUT,
                TARGET_A,
            ),
            Err(LoweringError::ForbiddenUnpinnedCommand {
                code: DiagCode::E5005,
                ..
            })
        ));
        let mut raw = [0u8; 32];
        if let Some(s) = raw.get_mut(0..4) {
            s.copy_from_slice(&ERC20_TRANSFER_SELECTOR);
        }
        if let Some(f) = raw.get_mut(4) {
            *f = 0x01 | bad_bit;
        }
        if let Some(i) = raw.get_mut(5..12) {
            i.fill(0xFF);
        }
        if let Some(t) = raw.get_mut(12..32) {
            t.copy_from_slice(TARGET_A.as_slice());
        }
        assert!(matches!(
            validate_weiroll_command_word(B256::from(raw), 0, &policy),
            Err(LoweringError::ForbiddenUnpinnedCommand {
                code: DiagCode::E5005,
                ..
            })
        ));
    }

    let raw_call = LoweringCall {
        target: TARGET_A,
        selector: Some(ERC20_TRANSFER_SELECTOR),
        raw_calldata_override: Some(Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef])),
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![raw_call]),
            &policy
        ),
        Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            ..
        })
    ));
}

#[test]
fn fc03_weiroll_enforces_delegatecall_and_recipient_allowlists() {
    let policy = LoweringPolicy::default();
    let del_call = LoweringCall {
        target: MATH_LIB,
        selector: Some([0x12, 0x34, 0x56, 0x78]),
        raw_calldata_override: None,
        call_kind: CallKind::DelegateCall,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let del_req = base_request(ExecutionTarget::Weiroll, vec![del_call]);
    assert!(matches!(
        lower_bundle(&del_req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
    let allow_policy = LoweringPolicy {
        delegatecall_allowlist: BTreeSet::from([MATH_LIB]),
        ..LoweringPolicy::default()
    };
    assert!(lower_bundle(&del_req, &allow_policy).is_ok());

    let strict_policy = LoweringPolicy {
        allowed_recipients: Some(BTreeSet::from([RECIPIENT])),
        allowed_spenders: Some(BTreeSet::from([SPENDER])),
        ..LoweringPolicy::default()
    };
    let bad_recip = LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_TRANSFER_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::pinned_address(ATTACKER, CallArgRole::Recipient),
            CallArg::u256(
                U256::from(100u64),
                CallArgRole::BoundedAmount,
                ArgMutability::Pinned,
            ),
        ],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![bad_recip]),
            &strict_policy
        ),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
}

#[test]
fn fc03_weiroll_rejects_after_receipt_and_127_slot_overflow() {
    let policy = LoweringPolicy::default();
    let after_rcpt = LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_TRANSFER_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![CallArg::AfterReceiptRef {
            boundary_id: BoundaryId(0),
        }],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![after_rcpt]),
            &policy
        ),
        Err(LoweringError::InvalidAvailability {
            code: DiagCode::E4007,
            ..
        })
    ));

    let many_calls: Vec<LoweringCall> = (0..22)
        .map(|_| LoweringCall {
            target: TARGET_A,
            selector: Some([0x11, 0x22, 0x33, 0x44]),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::u256(
                    U256::from(1u64),
                    CallArgRole::BoundedAmount,
                    ArgMutability::Pinned
                );
                6
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        })
        .collect();
    assert!(matches!(
        lower_bundle(&base_request(ExecutionTarget::Weiroll, many_calls), &policy),
        Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            ..
        })
    ));
}

#[test]
fn makina_slot_index_bitmap_regression_and_medici_v1_golden_vector() {
    let policy = LoweringPolicy::default();
    let commitments = vec![
        SlotCommitment {
            slot_index: 0,
            mutability: ArgMutability::Pinned,
            role: CallArgRole::Recipient,
            shape: ReturnDataShape::Fixed32,
        },
        SlotCommitment {
            slot_index: 1,
            mutability: ArgMutability::MutableBounded,
            role: CallArgRole::BoundedAmount,
            shape: ReturnDataShape::Fixed32,
        },
    ];
    assert_eq!(
        compute_slot_index_bitmap(&commitments, 2).unwrap(),
        1u128 << 127
    );
    let zero_state = vec![Bytes::from_static(&[0u8; 32]); 2];
    assert_eq!(
        compute_masked_state_hash(&zero_state, 0).unwrap(),
        B256::ZERO
    );

    let bad = vec![SlotCommitment {
        slot_index: 0,
        mutability: ArgMutability::MutableBounded,
        role: CallArgRole::Recipient,
        shape: ReturnDataShape::Fixed32,
    }];
    assert!(matches!(
        compute_slot_index_bitmap(&bad, 1),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    let call = sample_transfer_call(1_000_000, ArgMutability::MutableBounded);
    let encoded = encode_weiroll_program(std::slice::from_ref(&call), &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    assert_eq!(bitmap, 1u128 << 127);

    let medici_leaf = compute_medici_v1_leaf(&encoded.commands, &encoded.state, bitmap).unwrap();
    let cmd_hash = compute_commands_hash(&encoded.commands);
    let st_hash = keccak256(encoded.state.first().unwrap());
    let mut preimage = [0u8; 96];
    if let Some(p) = preimage.get_mut(0..32) {
        p.copy_from_slice(cmd_hash.as_slice());
    }
    if let Some(p) = preimage.get_mut(32..64) {
        p.copy_from_slice(st_hash.as_slice());
    }
    if let Some(p) = preimage.get_mut(80..96) {
        p.copy_from_slice(&bitmap.to_be_bytes());
    }
    assert_eq!(medici_leaf, keccak256(preimage));

    let tree = MakinaMerkleTree::build(
        &[medici_leaf, keccak256(b"other_1"), keccak256(b"other_2")],
        MerkleOddPadding::PadWithSentinel(MEDICI_V1_ODD_SENTINEL),
    )
    .unwrap();
    let proof = tree.proof(0).unwrap();
    assert!(verify_merkle_proof(medici_leaf, &proof, tree.root()));

    // Runtime change to unchecked amount slot keeps identical leaf and passes root check!
    let mut req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        },
        vec![sample_transfer_call(
            9_999_999,
            ArgMutability::MutableBounded,
        )],
    );
    req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MediciV1,
        merkle_proof: proof.clone(),
        expected_root: tree.root(),
    });
    let sealed = lower_bundle(&req, &policy).unwrap();
    assert!(matches!(
        &sealed.bundle.payload,
        LoweredPayload::Makina {
            dialect: MakinaDialect::MediciV1,
            checked_bitmap,
            merkle_leaf,
            ..
        } if *checked_bitmap == (1u128 << 127) && *merkle_leaf == medici_leaf
    ));

    let expected_sel =
        keccak256(b"executeAndReturnData11818653(bytes32[],bytes[],uint128,bytes32[])");
    let raw_cd = encode_medici_v1_calldata(&encoded.commands, &encoded.state, bitmap, &proof);
    assert_eq!(raw_cd.get(0..4), expected_sel.0.get(0..4));
}

#[test]
fn makina_core_v2_caliber_double_hashed_golden_vector() {
    let policy = LoweringPolicy::default();
    let call = sample_transfer_call(1_000_000, ArgMutability::MutableBounded);
    let encoded = encode_weiroll_program(std::slice::from_ref(&call), &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let cmd_hash = compute_commands_hash(&encoded.commands);
    let st_hash = keccak256(encoded.state.first().unwrap());

    let (pos_id, group_id, instr_type) = (U256::from(7u64), U256::from(1u64), 1u8);
    let affected = vec![WETH_ETH];
    let pos_tokens = vec![WETH_ETH];
    let caliber_leaf = compute_makina_core_v2_leaf(
        pos_id,
        DebtPositionKind::Asset,
        group_id,
        instr_type,
        &affected,
        &pos_tokens,
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let inner_abi = (
        pos_id,
        false,
        group_id,
        U256::from(instr_type),
        affected.clone(),
        pos_tokens.clone(),
        cmd_hash,
        st_hash,
        bitmap,
    )
        .abi_encode_params();
    assert_eq!(caliber_leaf, keccak256(keccak256(&inner_abi).abi_encode()));

    let tree = MakinaMerkleTree::build(
        &[caliber_leaf, keccak256(b"caliber_other")],
        MerkleOddPadding::PromoteOdd,
    )
    .unwrap();
    let proof = tree.proof(0).unwrap();
    let mut req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        vec![call],
    );
    req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: pos_id,
            is_debt: false,
            group_id,
            instruction_type: instr_type,
            affected_tokens: affected.clone(),
            position_tokens: pos_tokens.clone(),
        },
        merkle_proof: proof.clone(),
        expected_root: tree.root(),
    });
    let sealed = lower_bundle(&req, &policy).unwrap();
    let expected_acct_sel = keccak256(
        b"accountForPosition((uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]))",
    );
    assert_eq!(
        sealed.encoded_envelope.get(0..4),
        expected_acct_sel.0.get(0..4)
    );

    let instr = hpm_lowering::CaliberInstruction {
        positionId: pos_id,
        isDebt: false,
        groupId: group_id,
        instructionType: instr_type,
        affectedTokens: affected,
        positionTokens: pos_tokens,
        commands: encoded.commands,
        state: encoded
            .state
            .into_iter()
            .map(alloy_primitives::Bytes::from)
            .collect(),
        stateBitmap: bitmap,
        merkleProof: proof,
    };
    assert_eq!(
        encode_caliber_account_for_position_calldata(instr.clone()),
        sealed.encoded_envelope
    );
    let mgmt_cd = encode_caliber_manage_position_calldata(instr.clone(), instr);
    let expected_mgmt_sel = keccak256(
        b"managePosition((uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]),(uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]))",
    );
    assert_eq!(mgmt_cd.get(0..4), expected_mgmt_sel.0.get(0..4));
}

#[test]
fn makina_rejects_tampered_pinned_recipient_and_domain_separates_dialects() {
    let policy = LoweringPolicy::default();
    let call = sample_transfer_call(1_000_000, ArgMutability::MutableBounded);
    let encoded = encode_weiroll_program(std::slice::from_ref(&call), &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let affected = vec![WETH_ETH];
    let caliber_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::from(1u64),
        1,
        &affected,
        &affected,
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let tree = MakinaMerkleTree::build(
        &[caliber_leaf, keccak256(b"caliber_other")],
        MerkleOddPadding::PromoteOdd,
    )
    .unwrap();
    let mut tampered = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        vec![call],
    );
    tampered.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: U256::from(7u64),
            is_debt: false,
            group_id: U256::from(1u64),
            instruction_type: 1,
            affected_tokens: affected.clone(),
            position_tokens: affected,
        },
        merkle_proof: tree.proof(0).unwrap(),
        expected_root: tree.root(),
    });
    if let Some(c0) = tampered.calls.first_mut()
        && let Some(a0) = c0.args.first_mut()
    {
        *a0 = CallArg::pinned_address(ATTACKER, CallArgRole::Recipient);
    }
    assert!(matches!(
        lower_bundle(&tampered, &policy),
        Err(LoweringError::MerkleRootMismatch {
            code: DiagCode::E5015,
            ..
        })
    ));

    let medici_leaf = compute_medici_v1_leaf(&encoded.commands, &encoded.state, bitmap).unwrap();
    let makina_x_leaf = compute_makina_x_leaf(
        SENDER,
        EXECUTOR,
        0,
        1,
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    assert_ne!(medici_leaf, caliber_leaf);
    assert_ne!(caliber_leaf, makina_x_leaf);
    assert_ne!(medici_leaf, makina_x_leaf);
}

fn sample_usdt_approve_call() -> LoweringCall {
    LoweringCall {
        target: MAINNET_USDT_ADDRESS,
        selector: Some(ERC20_APPROVE_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::pinned_address(SPENDER, CallArgRole::Spender),
            CallArg::u256(
                U256::from(500_000u64),
                CallArgRole::BoundedAmount,
                ArgMutability::Pinned,
            ),
        ],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

#[test]
fn multicall3_encodes_aggregate3_and_value_and_enforces_caller_context() {
    let policy = LoweringPolicy::default();
    let req0 = base_request(
        ExecutionTarget::Multicall3,
        vec![sample_usdt_approve_call()],
    );
    let sealed0 = lower_bundle(&req0, &policy).unwrap();
    assert_eq!(
        sealed0.encoded_envelope.get(0..4),
        Some([0x82, 0xad, 0x56, 0xcb].as_slice())
    );
    assert!(
        sealed0
            .warnings
            .iter()
            .any(|w| matches!(w, LoweringWarning::Multicall3CallerContext { .. }))
    );
    assert!(sealed0.warnings.iter().any(|w| matches!(
        w,
        LoweringWarning::Multicall3Erc20ReturnCheckRequired { .. }
    )));
    assert!(
        sealed0
            .warnings
            .iter()
            .any(|w| matches!(w, LoweringWarning::ZeroFirstApprovalResetRequired { .. }))
    );

    let wrap_eth = LoweringCall {
        target: WETH_ETH,
        selector: Some([0xd0, 0xe3, 0x0d, 0xb0]),
        raw_calldata_override: None,
        call_kind: CallKind::CallWithValue,
        native_value: U256::from(1_000_000_000_000_000_000u128),
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let mut req_val = base_request(ExecutionTarget::Multicall3, vec![wrap_eth.clone()]);
    req_val.native_value = U256::from(1_000_000_000_000_000_000u128);
    let sealed_val = lower_bundle(&req_val, &policy).unwrap();
    assert_eq!(
        sealed_val.encoded_envelope.get(0..4),
        Some([0x17, 0x4d, 0xea, 0x71].as_slice())
    );
    req_val.native_value = U256::from(2_000_000_000_000_000_000u128);
    assert!(matches!(
        lower_bundle(&req_val, &policy),
        Err(LoweringError::NativeValueMismatch { .. })
    ));

    let mut eoa_bound = wrap_eth;
    eoa_bound.native_value = U256::ZERO;
    eoa_bound.caller_context = CallerContextRequirement::RequiresOriginMsgSender;
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Multicall3, vec![eoa_bound]),
            &policy
        ),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "PRESERVES_ORIGIN_MSG_SENDER",
            ..
        })
    ));
}

#[test]
fn multicall3_enforces_allow_failure_and_erc20_false_return_checks() {
    let policy = LoweringPolicy::default();
    let req0 = base_request(
        ExecutionTarget::Multicall3,
        vec![sample_usdt_approve_call()],
    );
    let mut opt_claim = sample_usdt_approve_call();
    opt_claim.failure_mode = CallFailureMode::OptionalClaimAllowFailure;
    let opt_req = base_request(ExecutionTarget::Multicall3, vec![opt_claim]);
    assert!(matches!(
        lower_bundle(&opt_req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
    let permit_opt = LoweringPolicy {
        optional_claim_policy: OptionalClaimPolicy::PermitExplicitOptionalClaims,
        ..LoweringPolicy::default()
    };
    assert!(
        lower_bundle(&opt_req, &permit_opt)
            .unwrap()
            .warnings
            .iter()
            .any(|w| matches!(w, LoweringWarning::Multicall3OptionalAllowFailure { .. }))
    );

    let strict_erc20 = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RequireWrapperOrExplicitCheck,
        ..LoweringPolicy::default()
    };
    assert!(matches!(
        lower_bundle(&req0, &strict_erc20),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    assert!(verify_multicall3_erc20_return_data(WETH_ETH, 0, ERC20_TRANSFER_SELECTOR, &[]).is_ok());
    let mut encoded_true = [0u8; 32];
    if let Some(last) = encoded_true.get_mut(31) {
        *last = 1;
    }
    assert!(
        verify_multicall3_erc20_return_data(WETH_ETH, 0, ERC20_TRANSFER_SELECTOR, &encoded_true)
            .is_ok()
    );
    assert!(matches!(
        verify_multicall3_erc20_return_data(WETH_ETH, 0, ERC20_TRANSFER_SELECTOR, &[0u8; 32]),
        Err(LoweringError::Erc20FalseReturn { .. })
    ));
}

#[test]
fn raw_calldata_enforces_atomicity_selector_policy_and_registry_codehash_pinning() {
    let policy = LoweringPolicy::default();
    let eoa_call = LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_APPROVE_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::pinned_address(SPENDER, CallArgRole::Spender),
            CallArg::u256(
                U256::from(100u64),
                CallArgRole::BoundedAmount,
                ArgMutability::Pinned,
            ),
        ],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::RequiresOriginMsgSender,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let req_atomic = base_request(
        ExecutionTarget::RawCalldata,
        vec![eoa_call.clone(), eoa_call],
    );
    assert!(matches!(
        lower_bundle(&req_atomic, &policy),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "ATOMIC_MULTI_CALL",
            ..
        })
    ));

    let mut req_seq = req_atomic;
    req_seq.atomicity = AtomicityRequirement::SequentialAllowed;
    let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let registry = hpm_registry::ContractRegistry::load_from_dir(&contracts_dir).unwrap();
    let pinned = pin_registry_codehashes(&mut req_seq, &registry);
    assert!(
        pinned >= 1,
        "WETH mainnet must bind from contracts/manifest.toml"
    );
    let sealed = lower_bundle(&req_seq, &policy).unwrap();
    assert!(
        matches!(&sealed.bundle.payload, LoweredPayload::RawCalldata { txs } if txs.len() == 2)
    );

    let raw_override = LoweringCall {
        target: TARGET_A,
        selector: None,
        raw_calldata_override: Some(Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd, 0x01])),
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::RequiresOriginMsgSender,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let req_raw = base_request(ExecutionTarget::RawCalldata, vec![raw_override]);
    assert!(matches!(
        lower_bundle(&req_raw, &policy),
        Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            ..
        })
    ));
    let allow_raw = LoweringPolicy {
        raw_calldata: RawCalldataPolicy::Allowed,
        ..LoweringPolicy::default()
    };
    assert!(lower_bundle(&req_raw, &allow_raw).is_ok());
}

#[test]
fn fc01_execution_id_byte_identity_catches_every_single_field_and_byte_mutation() {
    let policy = LoweringPolicy::default();
    let req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(5_000, ArgMutability::Pinned)],
    );
    let sealed = lower_bundle(&req, &policy).unwrap();
    let approved = sealed.execution_id;

    assert!(verify_execution_id_byte_identity(&sealed.bundle, approved).is_ok());
    assert!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            1_795_000_100,
            BroadcastReceiptStatus::NotRequired
        )
        .is_ok()
    );
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            1_795_000_301,
            BroadcastReceiptStatus::Settled
        ),
        Err(LoweringError::ApprovalExpired { .. })
    ));
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            1_795_000_100,
            BroadcastReceiptStatus::Pending
        ),
        Err(LoweringError::ReceiptBoundaryPending)
    ));

    let mutations: [fn(&mut hpm_execution_ir::LoweredBundle); 7] = [
        |b| b.nonce = 43,
        |b| b.native_value = U256::from(1u64),
        |b| b.sender = ATTACKER,
        |b| b.target_address = ATTACKER,
        |b| b.chain = Chain::Base,
        |b| b.expires_at_unix_secs = 1_795_000_999,
        |b| b.mandate_hash = B256::repeat_byte(0x01),
    ];
    for mutate in mutations {
        let mut tampered = sealed.bundle.clone();
        mutate(&mut tampered);
        assert!(matches!(
            verify_execution_id_byte_identity(&tampered, approved),
            Err(LoweringError::ExecutionIdMismatch { .. })
        ));
    }

    // Flip 1 bit inside Weiroll state slot 0 (recipient address)!
    let mut mut_payload = sealed.bundle;
    if let LoweredPayload::Weiroll { state, .. } = &mut mut_payload.payload
        && let Some(slot0) = state.first_mut()
    {
        let mut bytes = slot0.to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 0x01;
        }
        *slot0 = Bytes::from(bytes);
    }
    assert!(matches!(
        verify_execution_id_byte_identity(&mut_payload, approved),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn fc01_broadcast_rejects_encoded_envelope_and_policy_proof_tamper() {
    let policy = LoweringPolicy::default();
    let req = base_request(
        ExecutionTarget::Multicall3,
        vec![sample_transfer_call(5_000, ArgMutability::Pinned)],
    );
    let sealed = lower_bundle(&req, &policy).unwrap();
    let approved = sealed.execution_id;

    // 1-bit flip inside top-level `encoded_envelope` calldata MUST fail closed!
    let mut env_tampered = sealed.clone();
    let mut raw_env = env_tampered.encoded_envelope.to_vec();
    if let Some(last) = raw_env.last_mut() {
        *last ^= 0x01;
    }
    env_tampered.encoded_envelope = Bytes::from(raw_env);
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &env_tampered,
            approved,
            1_795_000_100,
            BroadcastReceiptStatus::NotRequired
        ),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));

    // Mutating `policy_proof_hash` also fails closed.
    let mut proof_tampered = sealed;
    proof_tampered.policy_proof_hash = B256::repeat_byte(0xEE);
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &proof_tampered,
            approved,
            1_795_000_100,
            BroadcastReceiptStatus::NotRequired
        ),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn makina_enforces_native_value_conservation_and_caller_context_guards() {
    let policy = LoweringPolicy::default();
    let base_call = sample_transfer_call(1_000, ArgMutability::Pinned);
    let encoded = encode_weiroll_program(std::slice::from_ref(&base_call), &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let caliber_leaf = compute_makina_core_v2_leaf(
        U256::from(1u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        1,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let caliber_tree =
        MakinaMerkleTree::build(&[caliber_leaf], MerkleOddPadding::PromoteOdd).unwrap();

    // 1. MakinaCoreV2 rejects request.native_value != sum(call.native_value).
    let mut v2_val_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        vec![base_call.clone()],
    );
    v2_val_req.native_value = U256::from(100u64);
    v2_val_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: U256::from(1u64),
            is_debt: false,
            group_id: U256::ZERO,
            instruction_type: 1,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
        },
        merkle_proof: caliber_tree.proof(0).unwrap(),
        expected_root: caliber_tree.root(),
    });
    assert!(matches!(
        lower_bundle(&v2_val_req, &policy),
        Err(LoweringError::NativeValueMismatch { .. })
    ));

    // 2. MakinaX rejects request.native_value != sum(call.native_value).
    let mut x_val_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        },
        vec![base_call.clone()],
    );
    x_val_req.native_value = U256::from(50u64);
    x_val_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaX {
            safe_account: SENDER,
            module_address: EXECUTOR,
            operation: 0,
            instruction_type: 1,
        },
        merkle_proof: Vec::new(),
        expected_root: B256::ZERO,
    });
    assert!(matches!(
        lower_bundle(&x_val_req, &policy),
        Err(LoweringError::NativeValueMismatch { .. })
    ));

    // 3. MakinaCoreV2 rejects RequiresOriginMsgSender with E4005.
    let mut eoa_call = base_call;
    eoa_call.caller_context = CallerContextRequirement::RequiresOriginMsgSender;
    let mut ctx_req = v2_val_req;
    ctx_req.native_value = U256::ZERO;
    ctx_req.calls = vec![eoa_call];
    assert!(matches!(
        lower_bundle(&ctx_req, &policy),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "PRESERVES_ORIGIN_MSG_SENDER",
            ..
        })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_weiroll_pack_unpack_roundtrip_and_fc03_bit_rejection(
        selector in any::<[u8; 4]>(),
        raw_flags in any::<u8>(),
        input_slots in any::<[u8; 6]>(),
        output_slot in any::<u8>(),
        target_bytes in any::<[u8; 20]>(),
    ) {
        let target = Address::from(target_bytes);
        let res = encode_weiroll_command_word(selector, raw_flags, input_slots, output_slot, target);
        if (raw_flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
            assert!(matches!(
                res,
                Err(LoweringError::ForbiddenUnpinnedCommand { code: DiagCode::E5005, .. })
            ));
        } else {
            assert_eq!(raw_flags & WEIROLL_ALLOWED_FLAGS_MASK, raw_flags);
            let word = res.unwrap();
            let dec = decode_weiroll_command_word(word);
            assert_eq!(dec.selector, selector);
            assert_eq!(dec.flags, raw_flags);
            assert_eq!(dec.input_slots, input_slots);
            assert_eq!(dec.output_slot, output_slot);
            assert_eq!(dec.target, target);
        }
    }

    #[test]
    fn prop_makina_merkle_tree_proofs_always_verify(
        leaf_count in 1usize..24usize,
        seed in any::<u64>(),
    ) {
        let leaves: Vec<B256> = (0..leaf_count)
            .map(|i| {
                let mut pre = [0u8; 16];
                if let Some(a) = pre.get_mut(0..8) {
                    a.copy_from_slice(&seed.to_le_bytes());
                }
                if let Some(b) = pre.get_mut(8..16) {
                    let i_u64 = u64::try_from(i).unwrap_or(0);
                    b.copy_from_slice(&i_u64.to_le_bytes());
                }
                keccak256(pre)
            })
            .collect();

        for padding in [
            MerkleOddPadding::PromoteOdd,
            MerkleOddPadding::PadWithSentinel(MEDICI_V1_ODD_SENTINEL),
        ] {
            let tree = MakinaMerkleTree::build(&leaves, padding).unwrap();
            let root = tree.root();
            for (idx, &leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(idx).unwrap();
                assert!(verify_merkle_proof(leaf, &proof, root));
                let mut bad_leaf = leaf.0;
                if let Some(b) = bad_leaf.first_mut() {
                    *b ^= 0x01;
                }
                assert!(!verify_merkle_proof(B256::from(bad_leaf), &proof, root));
            }
        }
    }
}

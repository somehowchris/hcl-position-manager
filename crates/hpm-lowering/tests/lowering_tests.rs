//! Comprehensive unit, Solidity-verified golden-vector (`MediciV1`, `MakinaCoreV2` Caliber,
//! `MakinaX`, Enso Weiroll, Multicall3), security (`FC-01`, `FC-03`, `FC-07`, `FC-10`), registry
//! pinning, and property tests for `hpm-lowering`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use alloy_primitives::{Address, B256, I256, U256, address, b256, keccak256};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{
    AccountCode, AccountStack, BlockRef, BoundaryId, Chain, DiagCode, EoaAccount, EoaCode,
    ExecutionTarget, MakinaDialect, ProgramId, RawCalldataPolicy, SafeAccount, SafePin,
    SafeVersion, SimulationCertificate,
};
use hpm_execution_ir::capabilities::holder_capabilities;
use hpm_execution_ir::{
    BackendCapFlags, LoweredPayload, PostConditionCommitment, SealedProxyExpectation,
};
use hpm_lowering::{
    AaveHealthCheck, ArgMutability, AtomicityRequirement, BalanceDeltaCheck, BalanceFloorCheck,
    BroadcastReceiptStatus, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, CodehashCheck, DebtPositionKind, DebtTokenCapCheck,
    ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_SELECTOR, GuardBoundTarget, LoweringCall, LoweringError,
    LoweringPolicy, LoweringRequest, LoweringWarning, MAINNET_USDT_ADDRESS, MEDICI_V1_ODD_SENTINEL,
    MULTICALL3_ADDRESS, MakinaContext, MakinaDispatchSpec, MakinaInstructionMetadata,
    MakinaInstructionType, MakinaMerkleTree, MakinaPairedAccounting, MakinaSwapOrderSpec,
    MaxSpendCheck, MerkleOddPadding, MutableSlotGuardBinding, OptionalClaimPolicy,
    PostConditionBundle, PostConditionGuardPolicy, PostConditionGuardSpec, ReturnCaptureMode,
    ReturnDataShape, SafeErc20ReturnPolicy, SlotCommitment, UnpinnedSlotPolicy,
    WEIROLL_ALLOWED_FLAGS_MASK, WEIROLL_END_OF_ARGS, WEIROLL_FLAG_EXTENDED_COMMAND,
    WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK, WEIROLL_NO_OUTPUT, WeirollDialect, assertCodehashesCall,
    assertPostConditionsCall, build_assert_deadline_guard_spec, build_post_condition_guard_spec,
    compile_weiroll_program_for_dialect, compute_caliber_masked_state_hash, compute_commands_hash,
    compute_makina_core_v2_leaf, compute_makina_x_leaf, compute_masked_state_hash,
    compute_medici_v1_leaf, compute_packed_address_array_hash, compute_slot_index_bitmap,
    decode_caliber_account_for_position_return, decode_makina_x_account_for_position_return,
    decode_weiroll_command_word, encode_caliber_account_for_position_calldata,
    encode_caliber_harvest_calldata, encode_caliber_manage_flash_loan_calldata,
    encode_caliber_manage_position_calldata, encode_makina_x_account_for_position_calldata,
    encode_medici_v1_calldata, encode_weiroll_command_word, encode_weiroll_program,
    extract_multicall3_call_manifest, lower_bundle, pin_registry_codehashes,
    validate_weiroll_command_word, verify_execution_id_byte_identity, verify_merkle_proof,
    verify_multicall3_batch_results_with_allowlist, verify_multicall3_erc20_return_data,
    verify_sealed_bundle_for_broadcast,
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
const GUARD_ADDR: Address = address!("8888888888888888888888888888888888888888");
const CALIBER: Address = address!("D1A2d9DF5db842DA2Ee81075Fa441602B2352915");
const SAFE: Address = address!("9999999999999999999999999999999999999999");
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

fn sample_guard_bundle() -> PostConditionBundle {
    PostConditionBundle {
        deadline: U256::from(1_795_000_300u64),
        codeChecks: vec![CodehashCheck {
            target: WETH_ETH,
            expectedHash: B256::repeat_byte(0xAA),
        }],
        balanceFloors: vec![BalanceFloorCheck {
            token: WETH_ETH,
            account: RECIPIENT,
            minPostBal: U256::from(1u64),
        }],
        maxSpends: vec![
            MaxSpendCheck {
                token: WETH_ETH,
                account: EXECUTOR,
                preBalance: U256::from(100_000_000u64),
                maxSpend: U256::from(10_000_000u64),
            },
            MaxSpendCheck {
                token: WETH_ETH,
                account: CALIBER,
                preBalance: U256::from(100_000_000u64),
                maxSpend: U256::from(10_000_000u64),
            },
        ],
        ..PostConditionBundle::default()
    }
}

fn sample_guard_spec() -> PostConditionGuardSpec {
    build_post_condition_guard_spec(GUARD_ADDR, &sample_guard_bundle())
}

fn base_request(target: ExecutionTarget, calls: Vec<LoweringCall>) -> LoweringRequest {
    let target_address = match target {
        ExecutionTarget::Multicall3 => MULTICALL3_ADDRESS,
        ExecutionTarget::Makina { .. } => CALIBER,
        _ => EXECUTOR,
    };
    let post_condition_guard = if target == ExecutionTarget::RawCalldata {
        None
    } else {
        Some(sample_guard_spec())
    };
    LoweringRequest {
        bundle_id: 1,
        program_id: ProgramId(B256::repeat_byte(0xAB)),
        wave: 0,
        required_boundaries: Vec::new(),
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
        sealed_code_pins: Vec::new(),
        mandate_hash: B256::repeat_byte(0xCC),
        expires_at_unix_secs: 1_795_000_300,
        atomicity: AtomicityRequirement::AtomicSingleTx,
        calls,
        post_condition_guard,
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

fn build_weiroll_extended_guard() -> PostConditionGuardSpec {
    let mut guard = build_post_condition_guard_spec(
        GUARD_ADDR,
        &PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: RECIPIENT,
                minPostBal: U256::from(1u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: WETH_ETH,
                account: EXECUTOR,
                preBalance: U256::from(100_000u64),
                maxSpend: U256::from(100u64),
            }],
            ..PostConditionBundle::default()
        },
    );
    for arg_index in 1usize..8 {
        guard.slot_bindings.push(MutableSlotGuardBinding {
            call_index: 0,
            arg_index,
            target: GuardBoundTarget::MaxSpend {
                token: WETH_ETH,
                account: EXECUTOR,
                max_bound: U256::from(100u64),
            },
        });
    }
    for arg_index in [1usize, 3usize] {
        guard.slot_bindings.push(MutableSlotGuardBinding {
            call_index: 1,
            arg_index,
            target: GuardBoundTarget::OutputFloorOrDelta {
                token: WETH_ETH,
                account: RECIPIENT,
                min_bound: U256::from(1u64),
            },
        });
    }
    guard
}

#[test]
fn weiroll_golden_word_layout_runtime_wiring_extended_command_and_terminal_guard() {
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

    let mut args0 = vec![CallArg::pinned_address(WETH_ETH, CallArgRole::TokenAddress)];
    args0.extend((1u64..=7).map(|i| {
        CallArg::u256(
            U256::from(i),
            CallArgRole::BoundedAmount,
            ArgMutability::bounded_up_to(U256::from(100u64)),
        )
    }));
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
                CallArg::pinned_address(WETH_ETH, CallArgRole::TokenAddress),
                CallArg::RuntimeReturn {
                    from_call_index: 0,
                    role: CallArgRole::BoundedAmount,
                    shape: ReturnDataShape::Fixed32,
                },
                CallArg::pinned_address(RECIPIENT, CallArgRole::Recipient),
                CallArg::u256(
                    U256::from(99u64),
                    CallArgRole::MinOutput,
                    ArgMutability::bounded_up_to(U256::from(1_000u64)),
                ),
            ],
            return_mode: ReturnCaptureMode::FixedWord,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
    ];

    let mut req = base_request(ExecutionTarget::Weiroll, calls);
    req.post_condition_guard = Some(build_weiroll_extended_guard());
    let sealed = lower_bundle(&req, &LoweringPolicy::default()).unwrap();
    let LoweredPayload::Weiroll { commands, state } = &sealed.bundle.payload else {
        assert!(
            matches!(sealed.bundle.payload, LoweredPayload::Weiroll { .. }),
            "expected Weiroll"
        );
        return;
    };
    // 2 extended words for call 0 + 1 word for call 1 + 1 terminal STATICCALL guard word = 4.
    assert_eq!(commands.len(), 4);
    assert_eq!(state.len(), 14);

    let cmd0 = decode_weiroll_command_word(*commands.first().unwrap());
    assert!(cmd0.is_extended());
    assert_eq!(
        cmd0.flags & WEIROLL_FLAG_EXTENDED_COMMAND,
        WEIROLL_FLAG_EXTENDED_COMMAND
    );
    assert_eq!(cmd0.output_slot, 8);
    let cmd_guard = decode_weiroll_command_word(*commands.last().unwrap());
    assert_eq!(cmd_guard.call_kind, CallKind::StaticCall);
    assert_eq!(cmd_guard.target, GUARD_ADDR);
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
fn fc03_derives_abi_roles_blocks_runtime_spender_enforces_bounds_and_rejects_enso_delegatecall() {
    // 1. Pinned Enso VM ALWAYS rejects DELEGATECALL (even if allowlisted for Makina!).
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
    let allow_policy = LoweringPolicy {
        delegatecall_allowlist: BTreeSet::from([MATH_LIB]),
        ..LoweringPolicy::default()
    };
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![del_call.clone()]),
            &allow_policy
        ),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "SUPPORTS_DELEGATECALL",
            ..
        })
    ));
    // MakinaVerifiedVm still admits allowlisted library DELEGATECALL.
    assert!(
        compile_weiroll_program_for_dialect(
            &[del_call],
            WeirollDialect::MakinaVerifiedVm,
            &allow_policy
        )
        .is_ok()
    );

    // 2. Spoofing `approve` spender role as `GenericStaticWord` STILL gets caught by ABI derivation!
    let strict_policy = LoweringPolicy {
        allowed_spenders: Some(BTreeSet::from([SPENDER])),
        allowed_recipients: Some(BTreeSet::from([RECIPIENT])),
        ..LoweringPolicy::default()
    };
    let spoofed_approve = LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_APPROVE_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::pinned_address(ATTACKER, CallArgRole::GenericStaticWord),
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
            &base_request(ExecutionTarget::Weiroll, vec![spoofed_approve]),
            &strict_policy
        ),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
}

#[test]
fn fc03_blocks_runtime_return_spender_and_enforces_mutable_numeric_bounds() {
    let strict_policy = LoweringPolicy {
        allowed_spenders: Some(BTreeSet::from([SPENDER])),
        allowed_recipients: Some(BTreeSet::from([RECIPIENT])),
        ..LoweringPolicy::default()
    };

    // 3. Supplying `approve` spender through a `RuntimeReturn` is REJECTED fail-closed!
    let producer = LoweringCall {
        target: TARGET_A,
        selector: Some([0x11, 0x22, 0x33, 0x44]),
        raw_calldata_override: None,
        call_kind: CallKind::StaticCall,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::FixedWord,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let runtime_spender_approve = LoweringCall {
        target: WETH_ETH,
        selector: Some(ERC20_APPROVE_SELECTOR),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![
            CallArg::RuntimeReturn {
                from_call_index: 0,
                role: CallArgRole::GenericStaticWord,
                shape: ReturnDataShape::Fixed32,
            },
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
            &base_request(
                ExecutionTarget::Weiroll,
                vec![producer, runtime_spender_approve]
            ),
            &strict_policy
        ),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    // 4. MutableBounded enforces exact [min, max] numeric bounds!
    let out_of_bounds = sample_transfer_call(
        1_001,
        ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64)),
    );
    assert!(matches!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![out_of_bounds]),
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
    let bounded = ArgMutability::bounded_up_to(U256::from(10_000_000u64));
    let commitments = vec![
        SlotCommitment {
            slot_index: 0,
            mutability: ArgMutability::Pinned,
            role: CallArgRole::Recipient,
            shape: ReturnDataShape::Fixed32,
        },
        SlotCommitment {
            slot_index: 1,
            mutability: bounded,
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
    assert_eq!(
        compute_caliber_masked_state_hash(&zero_state, 0).unwrap(),
        B256::ZERO
    );

    let bad = vec![SlotCommitment {
        slot_index: 0,
        mutability: bounded,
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

    let guard = sample_guard_spec();
    let calls = vec![
        sample_transfer_call(1_000_000, bounded),
        guard.guard_call.clone(),
    ];
    let encoded = encode_weiroll_program(&calls, &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    assert_eq!(bitmap, (1u128 << 127) | (1u128 << 125));

    let medici_leaf = compute_medici_v1_leaf(&encoded.commands, &encoded.state, bitmap).unwrap();
    let tree = MakinaMerkleTree::build(
        &[medici_leaf, keccak256(b"other_1"), keccak256(b"other_2")],
        MerkleOddPadding::PadWithSentinel(MEDICI_V1_ODD_SENTINEL),
    )
    .unwrap();
    let proof = tree.proof(0).unwrap();
    assert!(verify_merkle_proof(medici_leaf, &proof, tree.root()));

    // Changing runtime bounded amount slot keeps identical Medici leaf and passes active root!
    let mut req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MediciV1,
        },
        vec![sample_transfer_call(9_999_999, bounded), guard.guard_call],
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
        } if *checked_bitmap == bitmap && *merkle_leaf == medici_leaf
    ));

    let expected_sel =
        keccak256(b"executeAndReturnData11818653(bytes32[],bytes[],uint128,bytes32[])");
    let raw_cd = encode_medici_v1_calldata(&encoded.commands, &encoded.state, bitmap, &proof);
    assert_eq!(raw_cd.get(0..4), expected_sel.0.get(0..4));
}

#[test]
fn makina_core_v2_caliber_solidity_chisel_verified_golden_vector() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded_up_to(U256::from(10_000_000u64));
    let call = sample_transfer_call(1_000_000, bounded);
    let encoded = encode_weiroll_program(std::slice::from_ref(&call), &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    assert_eq!(bitmap, 1u128 << 127);

    // Exact Caliber.sol L878-922 & WeirollComponent.sol L260-309 leaf verified via Foundry `chisel`!
    let chisel_golden = b256!("408f4612a3275f52068536efd29aaa7d26075c007f49222fd93fb677f576a65a");
    let caliber_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::from(1u64),
        MakinaInstructionType::Accounting,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    assert_eq!(caliber_leaf, chisel_golden);

    // MakinaX WeirollComponent.sol uses the exact same pinned verifier preimage!
    let makina_x_leaf = compute_makina_x_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::from(1u64),
        MakinaInstructionType::Accounting,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    assert_eq!(makina_x_leaf, chisel_golden);

    // Packed address[] hash must match Solidity 32-byte left-padded array elements!
    let mut padded_weth = [0u8; 32];
    padded_weth[12..32].copy_from_slice(WETH_ETH.as_slice());
    assert_eq!(
        compute_packed_address_array_hash(&[WETH_ETH]),
        keccak256(padded_weth)
    );
    // Per-slot hashed _getStateHash: keccak256(keccak256(state[0])) != keccak256(state[0])!
    let raw_s0 = encoded.state.first().unwrap();
    assert_eq!(
        compute_caliber_masked_state_hash(&encoded.state, bitmap).unwrap(),
        keccak256(keccak256(raw_s0))
    );
    assert_ne!(
        compute_caliber_masked_state_hash(&encoded.state, bitmap).unwrap(),
        compute_masked_state_hash(&encoded.state, bitmap).unwrap()
    );
    assert_ne!(
        compute_medici_v1_leaf(&encoded.commands, &encoded.state, bitmap).unwrap(),
        caliber_leaf
    );
    assert_eq!(
        compute_commands_hash(&encoded.commands),
        keccak256(encoded.commands.first().unwrap().as_slice())
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies Management, read-only paired Accounting, Harvest, FlashLoan, and MakinaX selectors end-to-end"
)]
#[test]
fn makina_dispatches_manage_position_harvest_flashloan_and_makinax_entrypoints() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded_up_to(U256::from(10_000_000u64));
    let guard = sample_guard_spec();
    let calls = vec![sample_transfer_call(1_000_000, bounded), guard.guard_call];
    let encoded = encode_weiroll_program(&calls, &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let acct_calls = vec![LoweringCall {
        target: WETH_ETH,
        selector: Some([0x70, 0xa0, 0x82, 0x31]), // ERC-20 balanceOf(address)
        call_kind: CallKind::StaticCall,
        native_value: U256::ZERO,
        args: vec![CallArg::pinned_address(
            Address::repeat_byte(0x11),
            CallArgRole::TargetAddress,
        )],
        raw_calldata_override: None,
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }];
    let acct_encoded = encode_weiroll_program(&acct_calls, &policy).unwrap();
    let acct_bitmap =
        compute_slot_index_bitmap(&acct_encoded.commitments, acct_encoded.state.len()).unwrap();

    // Build leaves for Management, Accounting (paired, strictly read-only StaticCall), Harvest, and FlashLoanManagement!
    let mgmt_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        MakinaInstructionType::Management,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let acct_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::from(1u64),
        MakinaInstructionType::Accounting,
        &[WETH_ETH],
        &[WETH_ETH],
        &acct_encoded.commands,
        &acct_encoded.state,
        acct_bitmap,
    )
    .unwrap();
    let harvest_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        MakinaInstructionType::Harvest,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let fl_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        MakinaInstructionType::FlashLoanManagement,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let tree = MakinaMerkleTree::build(
        &[mgmt_leaf, acct_leaf, harvest_leaf, fl_leaf],
        MerkleOddPadding::PromoteOdd,
    )
    .unwrap();

    // 1. Management -> managePosition(mgmt, acct) selector!
    let mut mgmt_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        calls.clone(),
    );
    mgmt_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: U256::from(7u64),
            is_debt: false,
            group_id: U256::ZERO,
            instruction_type: MakinaInstructionType::Management,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
            dispatch: MakinaDispatchSpec::ManagePosition {
                paired_accounting: Some(MakinaPairedAccounting {
                    group_id: U256::from(1u64),
                    affected_tokens: vec![WETH_ETH],
                    position_tokens: vec![WETH_ETH],
                    commands: acct_encoded.commands,
                    state: acct_encoded.state,
                    state_bitmap: acct_bitmap,
                    merkle_proof: tree.proof(1).unwrap(),
                }),
            },
        },
        merkle_proof: tree.proof(0).unwrap(),
        expected_root: tree.root(),
    });
    let mgmt_sealed = lower_bundle(&mgmt_req, &policy).unwrap();
    let expected_mgmt_sel = keccak256(
        b"managePosition((uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]),(uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]))",
    );
    assert_eq!(
        mgmt_sealed.encoded_envelope.get(0..4),
        expected_mgmt_sel.0.get(0..4)
    );

    // 2. MakinaX Harvest -> harvest(instruction, swapOrders) selector (NOT Medici selector!).
    assert_makinax_harvest_and_distinct_selectors(calls, &tree, &policy);
}

fn assert_makinax_harvest_and_distinct_selectors(
    calls: Vec<LoweringCall>,
    tree: &MakinaMerkleTree,
    policy: &LoweringPolicy,
) {
    let mut mx_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        },
        calls,
    );
    let swap_order = MakinaSwapOrderSpec {
        swapper_id: 1,
        data: Bytes::from_static(&[0xaa, 0xbb]),
        input_token: WETH_ETH,
        output_token: MAINNET_USDT_ADDRESS,
        input_amount: U256::from(500u64),
        min_output_amount: U256::from(495u64),
    };
    let Ok(proof_harvest) = tree.proof(2) else {
        return;
    };
    mx_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaX {
            safe_account: SENDER,
            module_address: EXECUTOR,
            position_id: U256::from(7u64),
            is_debt: false,
            group_id: U256::ZERO,
            instruction_type: MakinaInstructionType::Harvest,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
            dispatch: MakinaDispatchSpec::Harvest {
                swap_orders: vec![swap_order.clone()],
            },
        },
        merkle_proof: proof_harvest,
        expected_root: tree.root(),
    });
    let Ok(mx_sealed) = lower_bundle(&mx_req, policy) else {
        assert!(
            lower_bundle(&mx_req, policy).is_ok(),
            "MakinaX harvest bundle must lower cleanly"
        );
        return;
    };
    let expected_harvest_sel = keccak256(
        b"harvest((uint256,bool,uint256,uint8,address[],address[],bytes32[],bytes[],uint128,bytes32[]),(uint16,bytes,address,address,uint256,uint256)[])",
    );
    assert_eq!(
        mx_sealed.encoded_envelope.get(0..4),
        expected_harvest_sel.0.get(0..4),
        "MakinaX harvest calldata must start with harvest selector"
    );

    let instr = hpm_lowering::CaliberInstruction::default();
    let acct_sel = encode_caliber_account_for_position_calldata(instr.clone());
    let mgmt_sel = encode_caliber_manage_position_calldata(instr.clone(), instr.clone());
    let harv_sel = encode_caliber_harvest_calldata(instr.clone(), &[swap_order]);
    let fl_sel = encode_caliber_manage_flash_loan_calldata(instr, WETH_ETH, U256::from(100u64));
    assert_ne!(
        acct_sel.get(0..4),
        mgmt_sel.get(0..4),
        "accountForPosition and managePosition selectors must differ"
    );
    assert_ne!(
        mgmt_sel.get(0..4),
        harv_sel.get(0..4),
        "managePosition and harvest selectors must differ"
    );
    assert_ne!(
        harv_sel.get(0..4),
        fl_sel.get(0..4),
        "harvest and manageFlashLoan selectors must differ"
    );
}

#[test]
fn makina_enforces_root_check_native_value_and_caller_context_guards() {
    let policy = LoweringPolicy::default();
    let guard = sample_guard_spec();
    let base_call = sample_transfer_call(1_000, ArgMutability::Pinned);
    let calls = vec![base_call.clone(), guard.guard_call];
    let encoded = encode_weiroll_program(&calls, &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let caliber_leaf = compute_makina_core_v2_leaf(
        U256::from(1u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        MakinaInstructionType::Accounting,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let caliber_tree =
        MakinaMerkleTree::build(&[caliber_leaf], MerkleOddPadding::PromoteOdd).unwrap();

    let mut req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        calls,
    );
    req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: U256::from(1u64),
            is_debt: false,
            group_id: U256::ZERO,
            instruction_type: MakinaInstructionType::Accounting,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
            dispatch: MakinaDispatchSpec::AccountForPosition,
        },
        merkle_proof: caliber_tree.proof(0).unwrap(),
        expected_root: caliber_tree.root(),
    });
    assert!(lower_bundle(&req, &policy).is_ok());

    // Tampering pinned recipient triggers E5015 MerkleRootMismatch!
    let mut tampered = req.clone();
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

    // Native value mismatch rejected on MakinaCoreV2!
    let mut val_req = req.clone();
    val_req.native_value = U256::from(100u64);
    assert!(matches!(
        lower_bundle(&val_req, &policy),
        Err(LoweringError::NativeValueMismatch { .. })
    ));

    // Holder caller-context requirements rejected with E4005: the caliber executor calls targets.
    for (requirement, missing) in [
        (
            CallerContextRequirement::RequiresHolderMsgSender,
            "HOLDER_IS_MSG_SENDER",
        ),
        (
            CallerContextRequirement::RequiresTxOrigin,
            "HOLDER_IS_TX_ORIGIN",
        ),
    ] {
        let mut ctx_call = base_call.clone();
        ctx_call.caller_context = requirement;
        let mut ctx_req = req.clone();
        ctx_req.calls = vec![ctx_call];
        assert!(
            matches!(
                lower_bundle(&ctx_req, &policy),
                Err(LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    capability,
                    ..
                }) if capability == missing
            ),
            "{requirement:?}"
        );
    }
}

#[test]
fn multicall3_encodes_aggregate3_and_value_and_enforces_caller_and_default_erc20_guard() {
    let default_policy = LoweringPolicy::default();
    let req0 = base_request(
        ExecutionTarget::Multicall3,
        vec![sample_usdt_approve_call()],
    );
    // Default policy rejects unguarded direct ERC-20 approve inside Multicall3!
    assert!(matches!(
        lower_bundle(&req0, &default_policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    let manifest_policy = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };
    let sealed0 = lower_bundle(&req0, &manifest_policy).unwrap();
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
    let sealed_val = lower_bundle(&req_val, &default_policy).unwrap();
    assert_eq!(
        sealed_val.encoded_envelope.get(0..4),
        Some([0x17, 0x4d, 0xea, 0x71].as_slice())
    );
    req_val.native_value = U256::from(2_000_000_000_000_000_000u128);
    assert!(matches!(
        lower_bundle(&req_val, &default_policy),
        Err(LoweringError::NativeValueMismatch { .. })
    ));

    for (requirement, missing) in [
        (
            CallerContextRequirement::RequiresHolderMsgSender,
            "HOLDER_IS_MSG_SENDER",
        ),
        (
            CallerContextRequirement::RequiresTxOrigin,
            "HOLDER_IS_TX_ORIGIN",
        ),
    ] {
        let mut holder_bound = wrap_eth.clone();
        holder_bound.native_value = U256::ZERO;
        holder_bound.caller_context = requirement;
        let err = lower_bundle(
            &base_request(ExecutionTarget::Multicall3, vec![holder_bound]),
            &default_policy,
        )
        .expect_err("refused");
        assert!(
            matches!(
                &err,
                LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    capability,
                    ..
                } if *capability == missing
            ),
            "{requirement:?}: {err:?}"
        );
        let expected = match requirement {
            CallerContextRequirement::RequiresTxOrigin => {
                "requires tx.origin == holder; only an EOA sending its own transaction (RawCalldata) provides it, so Multicall3 (0xcA11bde05977b3631167028862bE2a173976CA11) is refused (fail closed)"
            }
            _ => {
                "requires msg.sender == holder, but Multicall3 (0xcA11bde05977b3631167028862bE2a173976CA11) calls it instead of the signing account; use RawCalldata"
            }
        };
        assert!(err.to_string().contains(expected), "{err}");
    }
}

#[test]
fn multicall3_forbids_eth_on_optional_calls_and_enforces_strict_erc20_void_allowlist() {
    let permit_opt = LoweringPolicy {
        optional_claim_policy: OptionalClaimPolicy::PermitExplicitOptionalClaims,
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };

    // Optional claim with native ETH value > 0 MUST fail closed (ETH stranded on optional revert!).
    let opt_with_eth = LoweringCall {
        target: TARGET_A,
        selector: Some([0xaa, 0xbb, 0xcc, 0xdd]),
        raw_calldata_override: None,
        call_kind: CallKind::CallWithValue,
        native_value: U256::from(1u64),
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::OptionalClaimAllowFailure,
    };
    let mut opt_eth_req = base_request(ExecutionTarget::Multicall3, vec![opt_with_eth]);
    opt_eth_req.native_value = U256::from(1u64);
    assert!(matches!(
        lower_bundle(&opt_eth_req, &permit_opt),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    // Zero-value optional claim passes under PermitExplicitOptionalClaims with warning.
    let mut opt_claim = sample_usdt_approve_call();
    opt_claim.failure_mode = CallFailureMode::OptionalClaimAllowFailure;
    let opt_req = base_request(ExecutionTarget::Multicall3, vec![opt_claim]);
    assert!(
        lower_bundle(&opt_req, &permit_opt)
            .unwrap()
            .warnings
            .iter()
            .any(|w| matches!(w, LoweringWarning::Multicall3OptionalAllowFailure { .. }))
    );

    // Strict empty-return allowlist: Mainnet USDT accepts [], standard WETH rejects []!
    assert!(
        verify_multicall3_erc20_return_data(MAINNET_USDT_ADDRESS, 0, ERC20_TRANSFER_SELECTOR, &[])
            .is_ok()
    );
    assert!(matches!(
        verify_multicall3_erc20_return_data(WETH_ETH, 0, ERC20_TRANSFER_SELECTOR, &[]),
        Err(LoweringError::Erc20FalseReturn { .. })
    ));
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
fn weiroll_refuses_holder_caller_context_requirements() {
    let policy = LoweringPolicy::default();
    for (requirement, missing) in [
        (
            CallerContextRequirement::RequiresHolderMsgSender,
            "HOLDER_IS_MSG_SENDER",
        ),
        (
            CallerContextRequirement::RequiresTxOrigin,
            "HOLDER_IS_TX_ORIGIN",
        ),
    ] {
        let call = LoweringCall {
            caller_context: requirement,
            ..sample_transfer_call(100, ArgMutability::Pinned)
        };
        assert!(
            matches!(
                lower_bundle(&base_request(ExecutionTarget::Weiroll, vec![call]), &policy),
                Err(LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    target: ExecutionTarget::Weiroll,
                    capability,
                    ..
                }) if capability == missing
            ),
            "{requirement:?}"
        );
    }
    let agnostic = sample_transfer_call(100, ArgMutability::Pinned);
    assert!(
        lower_bundle(
            &base_request(ExecutionTarget::Weiroll, vec![agnostic]),
            &policy
        )
        .is_ok()
    );
}

#[test]
fn holder_capabilities_meet_caller_context_requirements_per_account_stack() {
    let submitter = EoaAccount {
        address: SENDER,
        code: EoaCode::Empty,
    };
    let eoa = holder_capabilities(&AccountStack::Eoa(submitter));
    let pin = SafePin {
        address: SAFE,
        version: SafeVersion::V1_4_1,
        singleton: TARGET_A,
        singleton_codehash: B256::repeat_byte(0x51),
        proxy_codehash: B256::repeat_byte(0x52),
        owners: BTreeMap::from([(SENDER, AccountCode::Empty)]),
        threshold: 1,
        tx_guard: Address::ZERO,
        modules: BTreeSet::new(),
        fallback_handler: Address::ZERO,
        nonce: U256::ZERO,
    };
    let safe = holder_capabilities(&AccountStack::Safe(Box::new(
        SafeAccount::new(pin, submitter).expect("valid Safe account"),
    )));

    for requirement in [
        CallerContextRequirement::ContextAgnostic,
        CallerContextRequirement::RequiresHolderMsgSender,
        CallerContextRequirement::RequiresTxOrigin,
    ] {
        assert_eq!(
            requirement.missing_capability(eoa),
            None,
            "EOA meets {requirement}"
        );
    }
    assert_eq!(
        CallerContextRequirement::RequiresHolderMsgSender.missing_capability(safe),
        None,
        "a Safe is msg.sender of its batch"
    );
    assert_eq!(
        CallerContextRequirement::RequiresTxOrigin.missing_capability(safe),
        Some("HOLDER_IS_TX_ORIGIN"),
        "tx.origin is the submitter, never the Safe"
    );
    assert_eq!(
        CallerContextRequirement::ContextAgnostic.missing_capability(BackendCapFlags::new(0)),
        None
    );
    assert_eq!(
        CallerContextRequirement::RequiresHolderMsgSender.to_string(),
        "msg.sender == holder"
    );
    assert_eq!(
        CallerContextRequirement::RequiresTxOrigin.to_string(),
        "tx.origin == holder"
    );
}

#[test]
fn fc10_mandatory_postcondition_guard_blocks_unguarded_state_changes_and_raw_calldata() {
    let policy = LoweringPolicy::default();
    let mut unguarded = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(100, ArgMutability::Pinned)],
    );
    unguarded.post_condition_guard = None;
    assert!(matches!(
        lower_bundle(&unguarded, &policy),
        Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            ..
        })
    ));

    // State-changing RawCalldata rejected under MandatoryForStateChanges (no atomic guard!).
    let raw_req = base_request(
        ExecutionTarget::RawCalldata,
        vec![sample_transfer_call(100, ArgMutability::Pinned)],
    );
    assert!(matches!(
        lower_bundle(&raw_req, &policy),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "ATOMIC_POSTCONDITION_GUARD",
            ..
        })
    ));

    // Explicit sequential policy still enforces ATOMIC_MULTI_CALL + RawCalldataPolicy + registry pin.
    let seq_policy = LoweringPolicy {
        post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
        ..LoweringPolicy::default()
    };
    let sender_call = LoweringCall {
        caller_context: CallerContextRequirement::RequiresHolderMsgSender,
        ..sample_transfer_call(100, ArgMutability::Pinned)
    };
    let origin_call = LoweringCall {
        caller_context: CallerContextRequirement::RequiresTxOrigin,
        ..sample_transfer_call(100, ArgMutability::Pinned)
    };
    let mut req_seq = base_request(ExecutionTarget::RawCalldata, vec![sender_call, origin_call]);
    assert!(matches!(
        lower_bundle(&req_seq, &seq_policy),
        Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            capability: "ATOMIC_MULTI_CALL",
            ..
        })
    ));
    req_seq.atomicity = AtomicityRequirement::SequentialAllowed;
    let registry = load_weth_eth_test_registry().unwrap();
    assert!(pin_registry_codehashes(&mut req_seq, &registry) >= 1);
    assert!(lower_bundle(&req_seq, &seq_policy).is_ok());

    // Raw override still forbidden unless RawCalldataPolicy::Allowed.
    let raw_override = LoweringCall {
        target: TARGET_A,
        selector: None,
        raw_calldata_override: Some(Bytes::from_static(&[0xaa, 0xbb, 0xcc, 0xdd, 0x01])),
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::RequiresHolderMsgSender,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let req_raw = base_request(ExecutionTarget::RawCalldata, vec![raw_override]);
    assert!(matches!(
        lower_bundle(&req_raw, &seq_policy),
        Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            ..
        })
    ));
    let allow_raw = LoweringPolicy {
        raw_calldata: RawCalldataPolicy::Allowed,
        ..seq_policy
    };
    assert!(lower_bundle(&req_raw, &allow_raw).is_ok());
}

#[test]
fn fc01_and_fc07_broadcast_gate_catches_envelope_tamper_and_wave1_unsettled_boundaries() {
    let policy = LoweringPolicy::default();
    let mut req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(5_000, ArgMutability::Pinned)],
    );
    req.wave = 1;
    req.required_boundaries = vec![BoundaryId(3)];
    let sealed = lower_bundle(&req, &policy).unwrap();
    let approved = sealed.execution_id;
    let approved_digest = sealed.approval_digest;
    let cert = SimulationCertificate::new_authenticated(
        approved.0,
        sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
        B256::repeat_byte(0x77),
    );
    let cert_digest = cert.approval_digest;

    // FC-07: Wave-1 bundle MUST reject NotRequired and Missing boundary IDs!
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            approved_digest,
            &cert,
            cert_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::NotRequired
        ),
        Err(LoweringError::ReceiptBoundaryPending)
    ));
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            approved_digest,
            &cert,
            cert_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::settled_for([BoundaryId(9)])
        ),
        Err(LoweringError::UnsettledReceiptBoundaries { .. })
    ));
    assert!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            approved_digest,
            &cert,
            cert_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::settled_for([BoundaryId(3)])
        )
        .is_ok()
    );

    // FC-01: 1-bit flip in encoded_envelope OR forged self-stored approval_digest MUST fail closed!
    let mut env_tampered = sealed.clone();
    let mut raw_env = env_tampered.encoded_envelope.to_vec();
    if let Some(last) = raw_env.last_mut() {
        *last ^= 0x01;
    }
    env_tampered.encoded_envelope = Bytes::from(raw_env);
    env_tampered.approval_digest = hpm_lowering::compute_approval_digest(
        approved,
        env_tampered.calldata_hash,
        env_tampered.policy_proof_hash,
        &env_tampered.encoded_envelope,
        env_tampered.bundle.mandate_hash,
        env_tampered.bundle.expires_at_unix_secs,
    );
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &env_tampered,
            approved,
            approved_digest,
            &cert,
            cert_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::settled_for([BoundaryId(3)])
        ),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));

    // Deadline expiry & payload mutation checks.
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            approved_digest,
            &cert,
            cert_digest,
            1_795_000_301,
            &BroadcastReceiptStatus::settled_for([BoundaryId(3)])
        ),
        Err(LoweringError::ApprovalExpired { .. })
    ));
    let mut mutated_bundle = sealed.bundle;
    mutated_bundle.nonce = 43;
    assert!(matches!(
        verify_execution_id_byte_identity(&mutated_bundle, approved),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn blocker1_fc01_broadcast_gate_rejects_tampered_or_zero_outcome_certificate() {
    let policy = LoweringPolicy::default();
    let req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(5_000, ArgMutability::Pinned)],
    );
    let sealed = lower_bundle(&req, &policy).unwrap();
    let approved = sealed.execution_id;
    let cert = SimulationCertificate::new_authenticated(
        approved.0,
        sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
        B256::repeat_byte(0x77),
    );
    assert!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            sealed.approval_digest,
            &cert,
            cert.approval_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::NotRequired
        )
        .is_ok()
    );

    // Swapping execution_id across serialization boundary breaks authenticated BLAKE3 binding!
    let mut swapped_cert = cert.clone();
    swapped_cert.execution_id = B256::repeat_byte(0xFE);
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            sealed.approval_digest,
            &swapped_cert,
            cert.approval_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::NotRequired
        ),
        Err(LoweringError::SimulationCertificateInvalid { .. })
    ));

    // Zero simulation_outcome_digest MUST fail closed even with matching approval_digest!
    let zero_outcome = SimulationCertificate::new_authenticated(
        approved.0,
        sealed.bundle.block_ref,
        sealed.bundle.mandate_hash,
        sealed.bundle.expires_at_unix_secs,
        B256::ZERO,
    );
    assert!(matches!(
        verify_sealed_bundle_for_broadcast(
            &sealed,
            approved,
            sealed.approval_digest,
            &zero_outcome,
            zero_outcome.approval_digest,
            1_795_000_100,
            &BroadcastReceiptStatus::NotRequired
        ),
        Err(LoweringError::SimulationCertificateInvalid { .. })
    ));
}

#[test]
fn blocker1_blocker4_seals_tx_envelope_and_postcondition_commitment() {
    let policy = LoweringPolicy::default();
    let mut req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(5_000, ArgMutability::Pinned)],
    );
    req.wave = 1;
    req.required_boundaries = vec![BoundaryId(3)];
    let sealed = lower_bundle(&req, &policy).unwrap();
    let approved = sealed.execution_id;

    assert_eq!(sealed.bundle.transactions.len(), 1);
    assert_eq!(
        sealed.bundle.transactions.first().map(|tx| &tx.data),
        Some(&sealed.encoded_envelope)
    );
    assert_eq!(sealed.bundle.required_boundaries, vec![BoundaryId(3)]);
    let pc = sealed.bundle.postcondition_commitment.as_ref().unwrap();
    assert_eq!(pc.guard_address, GUARD_ADDR);
    assert_eq!(pc.mandatory_guard_call_index, 1);
    let expected_guard_cd = assertPostConditionsCall {
        bundle: sample_guard_bundle(),
    }
    .abi_encode();
    assert_eq!(
        pc.checks_digest,
        PostConditionCommitment::compute_checks_digest(&expected_guard_cd)
    );

    let mut tx_tampered = sealed.bundle;
    if let Some(tx0) = tx_tampered.transactions.first_mut() {
        let mut bytes = tx0.data.to_vec();
        if let Some(b) = bytes.last_mut() {
            *b ^= 0x01;
        }
        tx0.data = Bytes::from(bytes);
    }
    assert!(matches!(
        verify_execution_id_byte_identity(&tx_tampered, approved),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn blocker3_registry_pinning_seals_proxy_expectations_and_invoked_selectors() {
    let registry = load_weth_eth_test_registry().unwrap();
    let policy = LoweringPolicy::default();

    let mut req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(2_500, ArgMutability::Pinned)],
    );
    let bound = hpm_lowering::pin_registry_codehashes_strict(&mut req, &registry, &BTreeMap::new())
        .unwrap();
    assert!(bound >= 1);
    assert!(
        req.sealed_code_pins.iter().any(|pin| {
            pin.address == WETH_ETH
                && pin.invoked_selectors.contains(&ERC20_TRANSFER_SELECTOR)
                && !pin.expected_runtime_codehash.is_zero()
        }),
        "WETH manifest entry must populate SealedCodePin with invoked selector"
    );

    let sealed = lower_bundle(&req, &policy).unwrap();
    assert_ne!(sealed.bundle.sealed_code_pins.len(), 0);
    assert!(sealed.bundle.validate_sealed_invariants().is_ok());

    // Mutating any SealedCodePin invalidates ExecutionId (FC-01 / FC-02).
    let mut tampered = sealed.bundle;
    if let Some(first) = tampered.sealed_code_pins.first_mut() {
        first.expected_runtime_codehash = B256::repeat_byte(0xEE);
    }
    assert!(matches!(
        verify_execution_id_byte_identity(&tampered, sealed.execution_id),
        Err(LoweringError::ExecutionIdMismatch { .. })
    ));
}

#[test]
fn blocker3_fc10_guard_allowlist_counts_and_deadline_only_rejection() {
    let policy = LoweringPolicy::default();
    let call = sample_transfer_call(1_000, ArgMutability::Pinned);

    // 1. Arbitrary non-allowlisted guard selector MUST fail closed!
    let mut bad_sel_req = base_request(ExecutionTarget::Weiroll, vec![call.clone()]);
    bad_sel_req.post_condition_guard = Some(PostConditionGuardSpec {
        guard_address: GUARD_ADDR,
        guard_call: LoweringCall {
            target: GUARD_ADDR,
            selector: Some([0x99, 0x88, 0x77, 0x66]),
            raw_calldata_override: None,
            call_kind: CallKind::StaticCall,
            native_value: U256::ZERO,
            args: vec![CallArg::u256(
                U256::from(1_795_000_300u64),
                CallArgRole::Deadline,
                ArgMutability::Pinned,
            )],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
        min_output_check_count: 1,
        health_check_count: 0,
        codehash_pin_count: 1,
        slot_bindings: Vec::new(),
    });
    assert!(matches!(
        lower_bundle(&bad_sel_req, &policy),
        Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            ..
        })
    ));

    // 2. Real assertDeadline-only guard on a state-changing bundle MUST fail closed!
    let mut deadline_only_req = base_request(ExecutionTarget::Weiroll, vec![call.clone()]);
    deadline_only_req.post_condition_guard = Some(build_assert_deadline_guard_spec(
        GUARD_ADDR,
        U256::from(1_795_000_300u64),
    ));
    assert!(matches!(
        lower_bundle(&deadline_only_req, &policy),
        Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            ..
        })
    ));

    // 3. Declared vs ABI-decoded count mismatch MUST fail closed!
    let mut count_mismatch = base_request(ExecutionTarget::Weiroll, vec![call]);
    let mut mismatch_guard = sample_guard_spec();
    mismatch_guard.min_output_check_count = 9;
    count_mismatch.post_condition_guard = Some(mismatch_guard);
    assert!(matches!(
        lower_bundle(&count_mismatch, &policy),
        Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            ..
        })
    ));
}

fn load_weth_eth_test_manifest() -> Result<(std::path::PathBuf, hpm_registry::ManifestFile), String>
{
    let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    let raw_toml = std::fs::read_to_string(contracts_dir.join("manifest.toml"))
        .map_err(|e| format!("read manifest.toml: {e}"))?;
    let mut manifest = hpm_registry::ManifestFile::from_toml_str(&raw_toml)
        .map_err(|e| format!("parse manifest.toml: {e}"))?;
    // Only `weth_eth` is queried by registry-pinning tests in this suite.
    manifest.standards.clear();
    manifest.contracts.retain(|c| c.id == "weth_eth");
    Ok((contracts_dir, manifest))
}

fn load_weth_eth_test_registry() -> Result<hpm_registry::ContractRegistry, String> {
    let (contracts_dir, manifest) = load_weth_eth_test_manifest()?;
    hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest)
        .map_err(|e| format!("build weth_eth test registry: {e}"))
}

#[test]
fn major_fc02_beacon_proxy_pin_fails_closed_without_beacon_metadata_and_seals_with_it() {
    let (contracts_dir, mut manifest) = load_weth_eth_test_manifest().unwrap();
    let template = manifest
        .contracts
        .iter()
        .find(|c| c.id == "weth_eth")
        .unwrap()
        .clone();

    let beacon_proxy_addr = address!("9999999999999999999999999999999999999991");
    let beacon_addr = address!("9999999999999999999999999999999999999992");
    let impl_addr = address!("9999999999999999999999999999999999999993");
    let impl_hash = B256::repeat_byte(0x44);
    let beacon_hash = B256::repeat_byte(0x55);

    let mut unpinned_entry = template;
    unpinned_entry.id = "test_beacon_unpinned".to_owned();
    unpinned_entry.address = beacon_proxy_addr.to_checksum(None);
    unpinned_entry.proxy_kind = hpm_registry::ProxyKind::Eip1967Beacon;
    unpinned_entry.implementation = Some(impl_addr.to_checksum(None));
    unpinned_entry.implementation_codehash = Some(format!("{impl_hash:#x}"));
    unpinned_entry.beacon_address = None;
    unpinned_entry.beacon_codehash = None;
    manifest.contracts.push(unpinned_entry);

    let reg_unpinned =
        hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest).unwrap();
    let mut req = base_request(
        ExecutionTarget::Weiroll,
        vec![LoweringCall {
            target: beacon_proxy_addr,
            ..sample_transfer_call(100, ArgMutability::Pinned)
        }],
    );
    assert!(matches!(
        hpm_lowering::pin_registry_codehashes_strict(&mut req, &reg_unpinned, &BTreeMap::new()),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    if let Some(last) = manifest.contracts.last_mut() {
        last.beacon_address = Some(beacon_addr.to_checksum(None));
        last.beacon_codehash = Some(format!("{beacon_hash:#x}"));
    }
    let reg_pinned =
        hpm_registry::ContractRegistry::from_manifest(&contracts_dir, &manifest).unwrap();
    let bound =
        hpm_lowering::pin_registry_codehashes_strict(&mut req, &reg_pinned, &BTreeMap::new())
            .unwrap();
    assert!(bound >= 1);
    assert!(req.sealed_code_pins.iter().any(|p| {
        p.address == beacon_proxy_addr
            && p.proxy
                == SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address: Some(beacon_addr),
                    expected_beacon_codehash: Some(beacon_hash),
                    expected_impl_address: Some(impl_addr),
                    expected_impl_codehash: impl_hash,
                }
    }));
    let sealed = lower_bundle(&req, &LoweringPolicy::default()).unwrap();
    assert!(sealed.bundle.validate_sealed_invariants().is_ok());
}

#[test]
fn major_m1_makina_rejects_standalone_flash_loan_and_decodes_makinax_single_word() {
    let policy = LoweringPolicy::default();
    let guard = sample_guard_spec();
    let calls = vec![
        sample_transfer_call(1_000, ArgMutability::Pinned),
        guard.guard_call,
    ];
    let encoded = encode_weiroll_program(&calls, &policy).unwrap();
    let bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len()).unwrap();
    let fl_leaf = compute_makina_core_v2_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::ZERO,
        MakinaInstructionType::FlashLoanManagement,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let acct_leaf = compute_makina_x_leaf(
        U256::from(7u64),
        DebtPositionKind::Asset,
        U256::from(1u64),
        MakinaInstructionType::Accounting,
        &[WETH_ETH],
        &[WETH_ETH],
        &encoded.commands,
        &encoded.state,
        bitmap,
    )
    .unwrap();
    let tree =
        MakinaMerkleTree::build(&[fl_leaf, acct_leaf], MerkleOddPadding::PromoteOdd).unwrap();

    // 1. Standalone top-level ManageFlashLoan MUST fail closed!
    let mut fl_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaCoreV2,
        },
        calls.clone(),
    );
    fl_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaCoreV2 {
            position_id: U256::from(7u64),
            is_debt: false,
            group_id: U256::ZERO,
            instruction_type: MakinaInstructionType::FlashLoanManagement,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
            dispatch: MakinaDispatchSpec::ManageFlashLoan {
                token: WETH_ETH,
                amount: U256::from(5_000u64),
            },
        },
        merkle_proof: tree.proof(0).unwrap(),
        expected_root: tree.root(),
    });
    assert!(matches!(
        lower_bundle(&fl_req, &policy),
        Err(LoweringError::InvalidCallSpec(_))
    ));

    // 2. MakinaX accountForPosition encodes and decodes single 32-byte uint256 word (distinct from Caliber 64B).
    let mut mx_req = base_request(
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX,
        },
        calls,
    );
    mx_req.makina = Some(MakinaContext {
        metadata: MakinaInstructionMetadata::MakinaX {
            safe_account: SENDER,
            module_address: EXECUTOR,
            position_id: U256::from(7u64),
            is_debt: false,
            group_id: U256::from(1u64),
            instruction_type: MakinaInstructionType::Accounting,
            affected_tokens: vec![WETH_ETH],
            position_tokens: vec![WETH_ETH],
            dispatch: MakinaDispatchSpec::AccountForPosition,
        },
        merkle_proof: tree.proof(1).unwrap(),
        expected_root: tree.root(),
    });
    let mx_sealed = lower_bundle(&mx_req, &policy).unwrap();
    let instr = hpm_lowering::CaliberInstruction::default();
    assert_eq!(
        mx_sealed.encoded_envelope.get(0..4),
        encode_makina_x_account_for_position_calldata(instr).get(0..4)
    );

    let one_word = U256::from(42_000u64).to_be_bytes::<32>();
    assert_eq!(
        decode_makina_x_account_for_position_return(&one_word).unwrap(),
        U256::from(42_000u64)
    );
    let mut two_words = Vec::with_capacity(64);
    two_words.extend_from_slice(&U256::from(99u64).to_be_bytes::<32>());
    two_words.extend_from_slice(&I256::try_from(-5i64).unwrap().to_be_bytes::<32>());
    assert!(decode_makina_x_account_for_position_return(&two_words).is_err());
    assert_eq!(
        decode_caliber_account_for_position_return(&two_words).unwrap(),
        (U256::from(99u64), I256::try_from(-5i64).unwrap())
    );
}

#[test]
fn major_m2_unpinned_slots_require_economic_guard_and_pin_all_slots_policy_pins_bitmap() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded_up_to(U256::from(10_000u64));
    let codehash_only_guard = PostConditionGuardSpec {
        guard_address: GUARD_ADDR,
        guard_call: LoweringCall {
            target: GUARD_ADDR,
            selector: Some(assertCodehashesCall::SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::StaticCall,
            native_value: U256::ZERO,
            args: vec![
                CallArg::AbiEncodedDynamicTail {
                    data: Bytes::from(
                        alloy_sol_types::SolValue::abi_encode(&vec![CodehashCheck {
                            target: WETH_ETH,
                            expectedHash: B256::repeat_byte(0xAA),
                        }])
                        .get(32..)
                        .unwrap()
                        .to_vec(),
                    ),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::AbiEncodedDynamicTail {
                    data: Bytes::from_static(&[0u8; 32]),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::AbiEncodedDynamicTail {
                    data: Bytes::from_static(&[0u8; 32]),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        },
        min_output_check_count: 0,
        health_check_count: 0,
        codehash_pin_count: 1,
        slot_bindings: Vec::new(),
    };

    // 1. MutableBounded slot with codehash-only guard (0 economic bounds) MUST fail closed!
    let mut req = base_request(
        ExecutionTarget::Weiroll,
        vec![sample_transfer_call(500, bounded)],
    );
    req.post_condition_guard = Some(codehash_only_guard);
    assert!(matches!(
        lower_bundle(&req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    // 2. PinAllSlotsInBitmap rejects MutableBounded outright and pins every slot when Pinned!
    let pin_all_policy = LoweringPolicy {
        unpinned_slot_policy: UnpinnedSlotPolicy::PinAllSlotsInBitmap,
        ..LoweringPolicy::default()
    };
    assert!(matches!(
        encode_weiroll_program(&[sample_transfer_call(500, bounded)], &pin_all_policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
    let enc = encode_weiroll_program(
        &[sample_transfer_call(500, ArgMutability::Pinned)],
        &pin_all_policy,
    )
    .unwrap();
    let bm = compute_slot_index_bitmap(&enc.commitments, enc.state.len()).unwrap();
    assert_eq!(bm, (1u128 << 127) | (1u128 << 126));
}

#[test]
fn major_m2_rejects_all_vacuous_guard_check_bounds() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64));
    let transfer_call = sample_transfer_call(500, bounded);

    let vacuous_bundles = [
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: RECIPIENT,
                minPostBal: U256::ZERO,
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            maxSpends: vec![MaxSpendCheck {
                token: WETH_ETH,
                account: EXECUTOR,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::MAX,
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceDeltas: vec![BalanceDeltaCheck {
                token: WETH_ETH,
                account: RECIPIENT,
                preBalance: U256::ZERO,
                minIncrease: U256::ZERO,
                maxDecrease: U256::MAX,
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            aaveHealthChecks: vec![AaveHealthCheck {
                pool: TARGET_A,
                account: EXECUTOR,
                minHealthFactor: U256::ZERO,
                maxTotalDebtBase: U256::MAX,
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            debtTokenCaps: vec![DebtTokenCapCheck {
                debtToken: TARGET_A,
                account: EXECUTOR,
                maxDebtBalance: U256::MAX,
            }],
            ..PostConditionBundle::default()
        },
    ];
    for vac in &vacuous_bundles {
        let mut req = base_request(ExecutionTarget::Weiroll, vec![transfer_call.clone()]);
        req.post_condition_guard = Some(build_post_condition_guard_spec(GUARD_ADDR, vac));
        assert!(matches!(
            lower_bundle(&req, &policy),
            Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                ..
            })
        ));
    }
}

#[test]
fn major_m2_rejects_unrelated_token_account_or_weakened_slot_binding() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64));
    let transfer_call = sample_transfer_call(500, bounded);

    // 1. Unrelated token, 2. Unrelated account, 3. Weakened MaxSpend (2_000 > max 1_000).
    let invalid_bundles = [
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: MAINNET_USDT_ADDRESS,
                account: RECIPIENT,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: MAINNET_USDT_ADDRESS,
                account: EXECUTOR,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(1_000u64),
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: ATTACKER,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: WETH_ETH,
                account: ATTACKER,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(1_000u64),
            }],
            ..PostConditionBundle::default()
        },
        PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: RECIPIENT,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: WETH_ETH,
                account: EXECUTOR,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(2_000u64),
            }],
            ..PostConditionBundle::default()
        },
    ];
    for bad in &invalid_bundles {
        let mut req = base_request(ExecutionTarget::Weiroll, vec![transfer_call.clone()]);
        req.post_condition_guard = Some(build_post_condition_guard_spec(GUARD_ADDR, bad));
        assert!(matches!(
            lower_bundle(&req, &policy),
            Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                ..
            })
        ));
    }
}

#[test]
fn major_m2_rejects_caller_binding_token_b_or_account_b() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64));
    let transfer_a = sample_transfer_call(500, bounded);

    // 1. Call operates on Token A (WETH_ETH) / RECIPIENT; caller binds Token B / ATTACKER -> E5005!
    let mut wrong_token_req = base_request(ExecutionTarget::Weiroll, vec![transfer_a.clone()]);
    let mut guard_b = build_post_condition_guard_spec(
        GUARD_ADDR,
        &PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: MAINNET_USDT_ADDRESS,
                account: ATTACKER,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: vec![MaxSpendCheck {
                token: MAINNET_USDT_ADDRESS,
                account: ATTACKER,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(1_000u64),
            }],
            ..PostConditionBundle::default()
        },
    );
    guard_b.slot_bindings.push(MutableSlotGuardBinding {
        call_index: 0,
        arg_index: 1,
        target: GuardBoundTarget::MaxSpend {
            token: MAINNET_USDT_ADDRESS,
            account: ATTACKER,
            max_bound: U256::from(1_000u64),
        },
    });
    wrong_token_req.post_condition_guard = Some(guard_b);
    assert!(matches!(
        lower_bundle(&wrong_token_req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));

    // 2. Same Token A (WETH_ETH); caller binds Account B (ATTACKER != RECIPIENT) -> E5005!
    let mut wrong_acct_req = base_request(ExecutionTarget::Weiroll, vec![transfer_a]);
    let mut guard_wrong_acct = build_post_condition_guard_spec(
        GUARD_ADDR,
        &PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: ATTACKER,
                minPostBal: U256::from(100u64),
            }],
            ..PostConditionBundle::default()
        },
    );
    guard_wrong_acct
        .slot_bindings
        .push(MutableSlotGuardBinding {
            call_index: 0,
            arg_index: 1,
            target: GuardBoundTarget::OutputFloorOrDelta {
                token: WETH_ETH,
                account: ATTACKER,
                min_bound: U256::from(100u64),
            },
        });
    wrong_acct_req.post_condition_guard = Some(guard_wrong_acct);
    assert!(matches!(
        lower_bundle(&wrong_acct_req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
}

#[test]
fn major_m2_rejects_underivable_opaque_call_even_with_explicit_slot_binding() {
    let policy = LoweringPolicy::default();
    let bounded = ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64));
    let opaque_call = LoweringCall {
        target: TARGET_A,
        selector: Some([0xde, 0xad, 0xbe, 0xef]),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![CallArg::u256(
            U256::from(500u64),
            CallArgRole::BoundedAmount,
            bounded,
        )],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    };
    let mut opaque_req = base_request(ExecutionTarget::Weiroll, vec![opaque_call]);
    let mut opaque_guard = build_post_condition_guard_spec(
        GUARD_ADDR,
        &PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            maxSpends: vec![MaxSpendCheck {
                token: WETH_ETH,
                account: EXECUTOR,
                preBalance: U256::from(10_000u64),
                maxSpend: U256::from(1_000u64),
            }],
            ..PostConditionBundle::default()
        },
    );
    opaque_guard.slot_bindings.push(MutableSlotGuardBinding {
        call_index: 0,
        arg_index: 0,
        target: GuardBoundTarget::MaxSpend {
            token: WETH_ETH,
            account: EXECUTOR,
            max_bound: U256::from(1_000u64),
        },
    });
    opaque_req.post_condition_guard = Some(opaque_guard);
    assert!(matches!(
        lower_bundle(&opaque_req, &policy),
        Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            ..
        })
    ));
}

fn make_erc20_transfer_m2_guard(spend_acct: Option<Address>) -> PostConditionGuardSpec {
    build_post_condition_guard_spec(
        GUARD_ADDR,
        &PostConditionBundle {
            deadline: U256::from(1_795_000_300u64),
            balanceFloors: vec![BalanceFloorCheck {
                token: WETH_ETH,
                account: RECIPIENT,
                minPostBal: U256::from(100u64),
            }],
            maxSpends: spend_acct
                .map(|account| MaxSpendCheck {
                    token: WETH_ETH,
                    account,
                    preBalance: U256::from(10_000u64),
                    maxSpend: U256::from(1_000u64),
                })
                .into_iter()
                .collect(),
            ..PostConditionBundle::default()
        },
    )
}

fn make_explicit_max_spend_guard(account: Address) -> PostConditionGuardSpec {
    let mut g = make_erc20_transfer_m2_guard(Some(account));
    g.slot_bindings.push(MutableSlotGuardBinding {
        call_index: 0,
        arg_index: 1,
        target: GuardBoundTarget::MaxSpend {
            token: WETH_ETH,
            account,
            max_bound: U256::from(1_000u64),
        },
    });
    g
}

#[test]
fn major_m2_enforces_target_address_spender_across_weiroll_and_multicall3() {
    let transfer_call = sample_transfer_call(
        500,
        ArgMutability::bounded(U256::from(100u64), U256::from(1_000u64)),
    );
    // Three distinct addresses: SENDER != EXECUTOR != TARGET_A (`tx.to`).
    let vm_target = TARGET_A;
    assert!(SENDER != EXECUTOR && EXECUTOR != vm_target && SENDER != vm_target);

    let mc3_policy = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };
    let targets_and_policies = [
        (ExecutionTarget::Weiroll, LoweringPolicy::default()),
        (ExecutionTarget::Multicall3, mc3_policy),
    ];

    for (target, policy) in targets_and_policies {
        let mut floor_only = make_erc20_transfer_m2_guard(None);
        floor_only.slot_bindings.push(MutableSlotGuardBinding {
            call_index: 0,
            arg_index: 1,
            target: GuardBoundTarget::OutputFloorOrDelta {
                token: WETH_ETH,
                account: RECIPIENT,
                min_bound: U256::from(100u64),
            },
        });

        // 1. Both MaxSpend(SENDER) and MaxSpend(EXECUTOR) (implicit or explicit) and floor-only
        // MUST fail closed with E5005 because actual tx.to == vm_target!
        for bad_guard in [
            make_erc20_transfer_m2_guard(Some(SENDER)),
            make_explicit_max_spend_guard(SENDER),
            make_erc20_transfer_m2_guard(Some(EXECUTOR)),
            make_explicit_max_spend_guard(EXECUTOR),
            floor_only,
        ] {
            let mut req = base_request(target, vec![transfer_call.clone()]);
            req.sender = SENDER;
            req.executor = EXECUTOR;
            req.target_address = vm_target;
            req.post_condition_guard = Some(bad_guard);
            assert!(matches!(
                lower_bundle(&req, &policy),
                Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    ..
                })
            ));
        }

        // 2. Zero target_address MUST fail closed with E5005 even with an otherwise valid guard!
        let mut zero_target_req = base_request(target, vec![transfer_call.clone()]);
        zero_target_req.sender = SENDER;
        zero_target_req.executor = EXECUTOR;
        zero_target_req.target_address = Address::ZERO;
        zero_target_req.post_condition_guard = Some(make_erc20_transfer_m2_guard(Some(vm_target)));
        assert!(matches!(
            lower_bundle(&zero_target_req, &policy),
            Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                ..
            })
        ));

        // 3. ONLY MaxSpend(target_address) matching sealed `tx.to` passes!
        let mut ok_req = base_request(target, vec![transfer_call.clone()]);
        ok_req.sender = SENDER;
        ok_req.executor = EXECUTOR;
        ok_req.target_address = vm_target;
        ok_req.post_condition_guard = Some(make_erc20_transfer_m2_guard(Some(vm_target)));
        let sealed = lower_bundle(&ok_req, &policy).unwrap();
        assert_eq!(
            sealed.bundle.transactions.first().map(|tx| tx.to),
            Some(vm_target)
        );
    }
}

#[test]
fn minor_multicall3_manifest_retains_allow_failure_and_blocks_mandatory_and_erc20_false() {
    let permit_opt = LoweringPolicy {
        optional_claim_policy: OptionalClaimPolicy::PermitExplicitOptionalClaims,
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        ..LoweringPolicy::default()
    };
    let mandatory_transfer = sample_transfer_call(500, ArgMutability::Pinned);
    let optional_claim = LoweringCall {
        target: TARGET_A,
        selector: Some([0x12, 0x34, 0x56, 0x78]),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args: vec![],
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::OptionalClaimAllowFailure,
    };
    let req = base_request(
        ExecutionTarget::Multicall3,
        vec![mandatory_transfer, optional_claim],
    );
    let sealed = lower_bundle(&req, &permit_opt).unwrap();
    let LoweredPayload::Multicall3 { calls } = &sealed.bundle.payload else {
        assert!(matches!(
            sealed.bundle.payload,
            LoweredPayload::Multicall3 { .. }
        ));
        return;
    };

    let manifest = extract_multicall3_call_manifest(calls);
    assert_eq!(manifest.len(), 3);
    assert_eq!(
        manifest.iter().map(|m| m.allow_failure).collect::<Vec<_>>(),
        vec![false, true, false]
    );

    let mut true_word = [0u8; 32];
    if let Some(last) = true_word.get_mut(31) {
        *last = 1;
    }
    let encode_results = |entries: &[(bool, &[u8])]| -> Vec<u8> {
        let tuples: Vec<(bool, alloy_primitives::Bytes)> = entries
            .iter()
            .map(|&(ok, data)| (ok, alloy_primitives::Bytes::copy_from_slice(data)))
            .collect();
        alloy_sol_types::SolValue::abi_encode(&tuples)
    };

    let empty_void = BTreeSet::new();
    // Optional call #1 fails -> allowed and reported!
    let ok_with_opt_fail = encode_results(&[(true, &true_word), (false, &[]), (true, &[])]);
    assert_eq!(
        verify_multicall3_batch_results_with_allowlist(
            Chain::EthereumMainnet,
            calls,
            &ok_with_opt_fail,
            &empty_void
        )
        .unwrap(),
        vec![1usize]
    );

    // Mandatory call #0 returns ERC-20 `false` -> blocked!
    let erc20_false = encode_results(&[(true, &[0u8; 32]), (true, &[]), (true, &[])]);
    assert!(matches!(
        verify_multicall3_batch_results_with_allowlist(
            Chain::EthereumMainnet,
            calls,
            &erc20_false,
            &empty_void
        ),
        Err(LoweringError::Erc20FalseReturn { call_index: 0, .. })
    ));

    // Mandatory guard call #2 reverts (`success = false`) -> blocked!
    let guard_failed = encode_results(&[(true, &true_word), (true, &[]), (false, &[])]);
    assert!(matches!(
        verify_multicall3_batch_results_with_allowlist(
            Chain::EthereumMainnet,
            calls,
            &guard_failed,
            &empty_void
        ),
        Err(LoweringError::InvalidCallSpec(_))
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
                pre[0..8].copy_from_slice(&seed.to_be_bytes());
                pre[8..16].copy_from_slice(&u64::try_from(i).unwrap_or(0).to_be_bytes());
                keccak256(pre)
            })
            .collect();
        for padding in [
            MerkleOddPadding::PromoteOdd,
            MerkleOddPadding::PadWithSentinel(MEDICI_V1_ODD_SENTINEL),
        ] {
            let tree = MakinaMerkleTree::build(&leaves, padding).unwrap();
            for (idx, &leaf) in leaves.iter().enumerate() {
                let proof = tree.proof(idx).unwrap();
                assert!(verify_merkle_proof(leaf, &proof, tree.root()));
            }
        }
    }
}

/// A schema 1.x lowering request as the pre-ADR-029 code wrote it: its first call still spells
/// the caller context `requires_origin_msg_sender`.
const SCHEMA_V1_LOWERING_REQUEST: &str = include_str!("fixtures/schema_v1_lowering_request.json");

#[test]
fn schema_v1_lowering_request_with_the_old_caller_context_spelling_still_deserialises() {
    let legacy: LoweringRequest =
        serde_json::from_str(SCHEMA_V1_LOWERING_REQUEST).expect("schema 1.x request");
    let holder_bound = LoweringCall {
        caller_context: CallerContextRequirement::RequiresHolderMsgSender,
        ..sample_transfer_call(100, ArgMutability::Pinned)
    };
    let mut expected = base_request(
        ExecutionTarget::RawCalldata,
        vec![holder_bound, sample_transfer_call(7, ArgMutability::Pinned)],
    );
    expected.atomicity = AtomicityRequirement::SequentialAllowed;
    assert_eq!(
        legacy, expected,
        "the old spelling is the holder requirement"
    );

    let written = serde_json::to_string(&legacy).expect("serialises");
    assert!(
        written.contains("\"requires_holder_msg_sender\"")
            && !written.contains("requires_origin_msg_sender"),
        "new requests are written with the new spelling"
    );
    assert_eq!(
        serde_json::from_str::<CallerContextRequirement>("\"requires_origin_msg_sender\"").ok(),
        serde_json::from_str::<CallerContextRequirement>("\"requires_holder_msg_sender\"").ok(),
        "both spellings name one requirement"
    );
}

#[test]
fn contract_coded_eoa_layers_never_reach_holder_capabilities() {
    let contract_code = serde_json::json!({ "contract": B256::repeat_byte(0xcc) });
    let holder = serde_json::json!({ "kind": "eoa", "address": SENDER, "code": contract_code });
    assert!(
        serde_json::from_value::<AccountStack>(holder).is_err(),
        "an EOA holder with contract code would get HOLDER_IS_TX_ORIGIN"
    );
    let submitter = serde_json::json!({ "address": SENDER, "code": contract_code });
    assert!(
        serde_json::from_value::<EoaAccount>(submitter).is_err(),
        "a Safe submitter must be an EOA"
    );

    for code in [
        AccountCode::Empty,
        AccountCode::Delegated7702(TARGET_B),
        AccountCode::Contract(B256::repeat_byte(0xcc)),
    ] {
        let tx_origin = EoaAccount::observed(SENDER, code).map(|eoa| {
            CallerContextRequirement::RequiresTxOrigin
                .missing_capability(holder_capabilities(&AccountStack::Eoa(eoa)))
        });
        let expected = match code {
            AccountCode::Contract(_) => Err(DiagCode::E1208),
            AccountCode::Empty | AccountCode::Delegated7702(_) => Ok(None),
        };
        assert_eq!(
            tx_origin.map_err(|err| err.diag_code()),
            expected,
            "RequiresTxOrigin is met only by an account that has no contract code ({code:?})"
        );
    }
}

//! Exhaustive differential oracle tests verifying bit-exact parity between the zero-allocation
//! Permit2 ABI validators in `approval.rs` and `alloy_sol_types::SolCall::abi_decode_validate`
//! across all five packed-recipient Permit2 selectors and adversarial/edge-case payloads.

use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256, Uint, address};
use alloy_sol_types::SolCall;
use bytes::Bytes;
use hpm_domain::{AccountStack, BlockRef, Chain, EoaAccount, EoaCode};
use hpm_execution_ir::model::{BoundCall, CodeIdentity, IntentIndex, YieldClassMap};
use hpm_lowering::swap_batch::{CANONICAL_PERMIT2_ADDRESS, encode_lowering_call_calldata};
use hpm_lowering::v2::{RoundLoweringRequest, lower_round};
use hpm_lowering::weiroll::{WeirollDialect, compile_weiroll_program_for_dialect};
use hpm_lowering::{
    ArgMutability, CallArg, CallArgRole, CallFailureMode, CallKind, CallerContextRequirement,
    LoweringCall, LoweringPolicy, MULTICALL3_ADDRESS, PostConditionGuardPolicy, ReturnCaptureMode,
    SafeErc20ReturnPolicy,
};

mod permit2_abi {
    use alloy_sol_types::sol;

    sol! {
        struct TokenPermissions {
            address token;
            uint256 amount;
        }
        struct PermitTransferFrom {
            TokenPermissions permitted;
            uint256 nonce;
            uint256 deadline;
        }
        struct PermitBatchTransferFrom {
            TokenPermissions[] permitted;
            uint256 nonce;
            uint256 deadline;
        }
        struct SignatureTransferDetails {
            address to;
            uint256 requestedAmount;
        }
        struct Permit2AllowanceTransfer {
            address from;
            address to;
            uint160 amount;
            address token;
        }
        interface IPermit2Move {
            function transferFrom(Permit2AllowanceTransfer[] transfers);
        }
        function permitTransferFrom(PermitTransferFrom permit, SignatureTransferDetails transferDetails, address owner, bytes signature);
        function permitTransferFrom(PermitBatchTransferFrom permit, SignatureTransferDetails[] transferDetails, address owner, bytes signature);
        function permitWitnessTransferFrom(PermitTransferFrom permit, SignatureTransferDetails transferDetails, address owner, bytes32 witness, string witnessTypeString, bytes signature);
        function permitWitnessTransferFrom(PermitBatchTransferFrom permit, SignatureTransferDetails[] transferDetails, address owner, bytes32 witness, string witnessTypeString, bytes signature);
    }
}

use permit2_abi::{
    IPermit2Move, Permit2AllowanceTransfer, PermitBatchTransferFrom, PermitTransferFrom,
    SignatureTransferDetails, TokenPermissions, permitTransferFrom_0Call, permitTransferFrom_1Call,
    permitWitnessTransferFrom_0Call, permitWitnessTransferFrom_1Call,
};

const OWNER: Address = address!("1111111111111111111111111111111111111111");
const TOKEN: Address = address!("2222222222222222222222222222222222222222");
const RECIPIENT: Address = address!("3333333333333333333333333333333333333333");
const DEADLINE: u64 = 1_900_000_000;

fn oracle_is_unsafe(data: &[u8]) -> bool {
    let Some((&selector, _)) = data.split_first_chunk::<4>() else {
        return false;
    };
    match selector {
        IPermit2Move::transferFromCall::SELECTOR => {
            IPermit2Move::transferFromCall::abi_decode_validate(data).map_or(true, |call| {
                call.transfers.iter().any(|t| t.to == MULTICALL3_ADDRESS)
            })
        }
        permitTransferFrom_0Call::SELECTOR => permitTransferFrom_0Call::abi_decode_validate(data)
            .map_or(true, |call| call.transferDetails.to == MULTICALL3_ADDRESS),
        permitTransferFrom_1Call::SELECTOR => permitTransferFrom_1Call::abi_decode_validate(data)
            .map_or(true, |call| {
                call.transferDetails
                    .iter()
                    .any(|d| d.to == MULTICALL3_ADDRESS)
            }),
        permitWitnessTransferFrom_0Call::SELECTOR => {
            permitWitnessTransferFrom_0Call::abi_decode_validate(data)
                .map_or(true, |call| call.transferDetails.to == MULTICALL3_ADDRESS)
        }
        permitWitnessTransferFrom_1Call::SELECTOR => {
            permitWitnessTransferFrom_1Call::abi_decode_validate(data).map_or(true, |call| {
                call.transferDetails
                    .iter()
                    .any(|d| d.to == MULTICALL3_ADDRESS)
            })
        }
        _ => false,
    }
}

fn check_v2_matches_oracle(data: &[u8], label: &str) {
    let expected_unsafe = oracle_is_unsafe(data);
    let stack = AccountStack::Eoa(EoaAccount {
        address: OWNER,
        code: EoaCode::Empty,
    });
    let plan_block = BlockRef {
        chain: Chain::Base,
        number: 64_184_800,
        hash: B256::repeat_byte(0x11),
        parent_hash: B256::repeat_byte(0x10),
        state_root: B256::repeat_byte(0x20),
        timestamp: DEADLINE - 600,
    };
    let call = BoundCall {
        index: 0,
        chain: Chain::Base,
        intent: IntentIndex(0),
        target: CANONICAL_PERMIT2_ADDRESS,
        value: U256::ZERO,
        calldata: AlloyBytes::copy_from_slice(data),
        bounds: Vec::new(),
        pins: vec![(
            CANONICAL_PERMIT2_ADDRESS,
            CodeIdentity::Observed(B256::repeat_byte(0xaa)),
        )],
        approval: None,
        verify: Vec::new(),
    };
    let shapes = BTreeMap::new();
    let classes = YieldClassMap::default();
    let policy = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
        ..LoweringPolicy::default()
    };
    let req = RoundLoweringRequest {
        stack: &stack,
        chain: Chain::Base,
        plan_block: &plan_block,
        calls: &[call],
        call_shapes: &shapes,
        swap_batches: &[],
        order: &[],
        swap_context: None,
        atomic: None,
        deadline: DEADLINE,
        first_nonce: 1,
        mandate_hash: B256::repeat_byte(0x77),
        policy: &policy,
        classes: &classes,
        projected_native: U256::ZERO,
    };
    let actual_unsafe = lower_round(&req).is_err();
    assert_eq!(
        actual_unsafe, expected_unsafe,
        "oracle mismatch on `{label}` (expected_unsafe={expected_unsafe}, actual_unsafe={actual_unsafe})"
    );
}

#[test]
fn permit2_allowance_batch_matches_oracle_across_edge_cases() {
    // Empty, single, multi (safe & unsafe at first/middle/last)
    for count in [0usize, 1, 3, 64] {
        let transfers: Vec<Permit2AllowanceTransfer> = (0..count)
            .map(|_| Permit2AllowanceTransfer {
                from: OWNER,
                to: RECIPIENT,
                amount: Uint::<160, 3>::from(100u64),
                token: TOKEN,
            })
            .collect();
        let valid = IPermit2Move::transferFromCall {
            transfers: transfers.clone(),
        }
        .abi_encode();
        check_v2_matches_oracle(&valid, &format!("tf_batch valid count={count}"));

        // Trailing bytes accepted by abi_decode_validate
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&[0xee; 37]);
        check_v2_matches_oracle(&trailing, &format!("tf_batch trailing count={count}"));

        // Truncations at boundary offsets
        for cut in [4, 20, 36, 50, valid.len().saturating_sub(1)] {
            if cut < valid.len() {
                check_v2_matches_oracle(
                    valid.get(..cut).unwrap_or(&[]),
                    &format!("tf_batch truncated cut={cut} count={count}"),
                );
            }
        }

        if count > 0 {
            for bad_idx in [0, count / 2, count - 1] {
                let mut bad = transfers.clone();
                if let Some(item) = bad.get_mut(bad_idx) {
                    item.to = MULTICALL3_ADDRESS;
                }
                let encoded = IPermit2Move::transferFromCall { transfers: bad }.abi_encode();
                check_v2_matches_oracle(
                    &encoded,
                    &format!("tf_batch multicall3 idx={bad_idx} count={count}"),
                );
            }
            // Dirty high 12 bytes on each of the 4 fields (from, to, uint160 amount, token)
            for field in 0..4usize {
                let mut dirty = valid.clone();
                let pos = 4 + 64 + field * 32;
                if let Some(slot) = dirty.get_mut(pos) {
                    *slot = 0x01;
                }
                check_v2_matches_oracle(
                    &dirty,
                    &format!("tf_batch dirty field={field} count={count}"),
                );
            }
        }
    }

    // Overflowing array count and huge offset words
    for word_val in [
        U256::MAX,
        U256::from(1u64) << 200,
        U256::from(usize::MAX / 64),
    ] {
        let mut bad_off = Vec::from(IPermit2Move::transferFromCall::SELECTOR);
        bad_off.extend_from_slice(&word_val.to_be_bytes::<32>());
        check_v2_matches_oracle(&bad_off, "tf_batch overflow offset");

        let mut bad_len = Vec::from(IPermit2Move::transferFromCall::SELECTOR);
        bad_len.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
        bad_len.extend_from_slice(&word_val.to_be_bytes::<32>());
        check_v2_matches_oracle(&bad_len, "tf_batch overflow len");
    }

    // Non-32-aligned offset (33) accepted by non-strict abi_decode_validate
    let mut unaligned = Vec::from(IPermit2Move::transferFromCall::SELECTOR);
    unaligned.extend_from_slice(&U256::from(33u64).to_be_bytes::<32>());
    unaligned.push(0);
    unaligned.extend_from_slice(&U256::ZERO.to_be_bytes::<32>());
    check_v2_matches_oracle(&unaligned, "tf_batch unaligned offset 33");
}

#[test]
fn permit_single_and_witness_single_match_oracle_across_edge_cases() {
    for sig_len in [0usize, 5, 32, 65] {
        for to in [RECIPIENT, MULTICALL3_ADDRESS] {
            let ptf = permitTransferFrom_0Call {
                permit: PermitTransferFrom {
                    permitted: TokenPermissions {
                        token: TOKEN,
                        amount: U256::from(42u64),
                    },
                    nonce: U256::from(7u64),
                    deadline: U256::from(DEADLINE),
                },
                transferDetails: SignatureTransferDetails {
                    to,
                    requestedAmount: U256::from(42u64),
                },
                owner: OWNER,
                signature: AlloyBytes::from(vec![0xaa; sig_len]),
            }
            .abi_encode();
            check_v2_matches_oracle(&ptf, &format!("ptf0 sig_len={sig_len} to={to}"));

            // Dirty token (word 0), to (word 4), owner (word 6)
            for word_idx in [0usize, 4, 6] {
                let mut dirty = ptf.clone();
                if let Some(b) = dirty.get_mut(4 + word_idx * 32) {
                    *b = 0x80;
                }
                check_v2_matches_oracle(&dirty, &format!("ptf0 dirty word={word_idx}"));
            }
            // Unpadded tail (between raw len and 32B pad) and truncated tail
            if sig_len == 5 {
                let short = ptf.get(..ptf.len().saturating_sub(10)).unwrap_or(&[]);
                check_v2_matches_oracle(short, "ptf0 unpadded sig");
                let too_short = ptf.get(..ptf.len().saturating_sub(28)).unwrap_or(&[]);
                check_v2_matches_oracle(too_short, "ptf0 truncated sig");
            }
        }
    }

    for (witness_str, to) in [
        ("", RECIPIENT),
        ("Witness(uint256 x)", RECIPIENT),
        ("Witness(uint256 x) \u{1F9CA}", RECIPIENT),
        ("Witness(uint256 x)", MULTICALL3_ADDRESS),
    ] {
        let pwtf = permitWitnessTransferFrom_0Call {
            permit: PermitTransferFrom {
                permitted: TokenPermissions {
                    token: TOKEN,
                    amount: U256::from(42u64),
                },
                nonce: U256::from(7u64),
                deadline: U256::from(DEADLINE),
            },
            transferDetails: SignatureTransferDetails {
                to,
                requestedAmount: U256::from(42u64),
            },
            owner: OWNER,
            witness: B256::repeat_byte(0x55),
            witnessTypeString: witness_str.to_owned(),
            signature: AlloyBytes::from(vec![0xbb; 65]),
        }
        .abi_encode();
        check_v2_matches_oracle(&pwtf, &format!("pwtf0 str={witness_str:?} to={to}"));

        // Corrupt UTF-8 in witnessTypeString
        if !witness_str.is_empty() {
            let mut bad_utf8 = pwtf.clone();
            let str_off = usize::try_from(U256::from_be_slice(
                pwtf.get(4 + 8 * 32..4 + 9 * 32).unwrap_or(&[0u8; 32]),
            ))
            .unwrap_or(0);
            if let Some(b) = bad_utf8.get_mut(4 + str_off + 32) {
                *b = 0xff;
            }
            check_v2_matches_oracle(&bad_utf8, "pwtf0 invalid utf8");
        }
    }
}

#[test]
fn permit_batch_and_witness_batch_match_oracle() {
    for count in [0usize, 1, 5, 32] {
        let perms: Vec<TokenPermissions> = (0..count)
            .map(|_| TokenPermissions {
                token: TOKEN,
                amount: U256::from(100u64),
            })
            .collect();
        let details: Vec<SignatureTransferDetails> = (0..count)
            .map(|_| SignatureTransferDetails {
                to: RECIPIENT,
                requestedAmount: U256::from(100u64),
            })
            .collect();

        // 1. permitTransferFrom batch
        let batch_valid = permitTransferFrom_1Call {
            permit: PermitBatchTransferFrom {
                permitted: perms.clone(),
                nonce: U256::from(1u64),
                deadline: U256::from(DEADLINE),
            },
            transferDetails: details.clone(),
            owner: OWNER,
            signature: AlloyBytes::from(vec![0xaa; 65]),
        }
        .abi_encode();
        check_v2_matches_oracle(&batch_valid, &format!("ptf1 valid count={count}"));

        // Overlapping offset: point transferDetails (word 1) at permitted[] inside permit (128 + 96)
        if count > 0 {
            let mut aliased = batch_valid.clone();
            if let Some(slot) = aliased.get_mut(4 + 32..4 + 64) {
                slot.copy_from_slice(&U256::from(224u64).to_be_bytes::<32>());
            }
            check_v2_matches_oracle(&aliased, &format!("ptf1 aliased count={count}"));

            let mut dirty_perm = batch_valid;
            let last_tok_pos = 4 + 128 + 96 + 32 + (count - 1) * 64;
            if let Some(b) = dirty_perm.get_mut(last_tok_pos) {
                *b = 0x02;
            }
            check_v2_matches_oracle(&dirty_perm, &format!("ptf1 dirty perm token count={count}"));

            let mut bad_details = details.clone();
            if let Some(last) = bad_details.last_mut() {
                last.to = MULTICALL3_ADDRESS;
            }
            let batch_mc3 = permitTransferFrom_1Call {
                permit: PermitBatchTransferFrom {
                    permitted: perms.clone(),
                    nonce: U256::from(1u64),
                    deadline: U256::from(DEADLINE),
                },
                transferDetails: bad_details,
                owner: OWNER,
                signature: AlloyBytes::from(vec![0xaa; 65]),
            }
            .abi_encode();
            check_v2_matches_oracle(&batch_mc3, &format!("ptf1 multicall3 count={count}"));
        }

        // 2. permitWitnessTransferFrom batch
        let witness_valid = permitWitnessTransferFrom_1Call {
            permit: PermitBatchTransferFrom {
                permitted: perms,
                nonce: U256::from(1u64),
                deadline: U256::from(DEADLINE),
            },
            transferDetails: details,
            owner: OWNER,
            witness: B256::repeat_byte(0x77),
            witnessTypeString: "Witness(uint256 x)".to_owned(),
            signature: AlloyBytes::from(vec![0xbb; 65]),
        }
        .abi_encode();
        check_v2_matches_oracle(&witness_valid, &format!("pwtf1 valid count={count}"));

        // Corrupt UTF-8 in witnessTypeString
        let str_off = usize::try_from(U256::from_be_slice(
            witness_valid
                .get(4 + 4 * 32..4 + 5 * 32)
                .unwrap_or(&[0u8; 32]),
        ))
        .unwrap_or(0);
        let mut bad_utf8 = witness_valid;
        if let Some(b) = bad_utf8.get_mut(4 + str_off + 32) {
            *b = 0xff;
        }
        check_v2_matches_oracle(&bad_utf8, &format!("pwtf1 bad utf8 count={count}"));
    }
}

fn build_batch_tails(count: usize) -> (Bytes, Bytes) {
    let perms: Vec<TokenPermissions> = (0..count)
        .map(|_| TokenPermissions {
            token: TOKEN,
            amount: U256::from(100u64),
        })
        .collect();
    let details: Vec<SignatureTransferDetails> = (0..count)
        .map(|_| SignatureTransferDetails {
            to: RECIPIENT,
            requestedAmount: U256::from(100u64),
        })
        .collect();
    let encoded = permitTransferFrom_1Call {
        permit: PermitBatchTransferFrom {
            permitted: perms,
            nonce: U256::from(1u64),
            deadline: U256::from(DEADLINE),
        },
        transferDetails: details,
        owner: OWNER,
        signature: AlloyBytes::from(vec![0xaa; 65]),
    }
    .abi_encode();
    let permit_len = 32 * (3 + 1 + 2 * count);
    let details_len = 32 * (1 + 2 * count);
    let permit_tail =
        Bytes::copy_from_slice(encoded.get(4 + 128..4 + 128 + permit_len).unwrap_or(&[]));
    let details_tail = Bytes::copy_from_slice(
        encoded
            .get(4 + 128 + permit_len..4 + 128 + permit_len + details_len)
            .unwrap_or(&[]),
    );
    (permit_tail, details_tail)
}

const fn make_permit2_call(selector: [u8; 4], args: Vec<CallArg>) -> LoweringCall {
    LoweringCall {
        target: CANONICAL_PERMIT2_ADDRESS,
        selector: Some(selector),
        raw_calldata_override: None,
        call_kind: CallKind::Call,
        native_value: U256::ZERO,
        args,
        return_mode: ReturnCaptureMode::Discard,
        caller_context: CallerContextRequirement::ContextAgnostic,
        failure_mode: CallFailureMode::MustSucceed,
    }
}

fn assert_weiroll_matches_encode(call: &LoweringCall, policy: &LoweringPolicy, label: &str) {
    assert_eq!(
        compile_weiroll_program_for_dialect(
            std::slice::from_ref(call),
            WeirollDialect::EnsoPinnedVm,
            policy,
        )
        .is_ok(),
        encode_lowering_call_calldata(call).is_ok(),
        "Weiroll parity mismatch: {label}"
    );
}

#[test]
fn weiroll_batch_permit_fast_path_and_cross_tail_alias_match_encode_check() {
    let policy = LoweringPolicy {
        erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
        post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
        ..LoweringPolicy::default()
    };

    for count in [0usize, 1, 5, 32] {
        let (permit_tail, details_tail) = build_batch_tails(count);
        let batch_call = make_permit2_call(
            permitTransferFrom_1Call::SELECTOR,
            vec![
                CallArg::AbiEncodedDynamicTail {
                    data: permit_tail.clone(),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::AbiEncodedDynamicTail {
                    data: details_tail.clone(),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::pinned_address(OWNER, CallArgRole::TargetAddress),
                CallArg::DynamicBytes {
                    data: Bytes::from(vec![0xaa; 65]),
                    role: CallArgRole::RawBytesPayload,
                    mutability: ArgMutability::Pinned,
                },
            ],
        );
        assert_weiroll_matches_encode(&batch_call, &policy, &format!("ptf1 count={count}"));

        let witness_call = make_permit2_call(
            permitWitnessTransferFrom_1Call::SELECTOR,
            vec![
                CallArg::AbiEncodedDynamicTail {
                    data: permit_tail,
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::AbiEncodedDynamicTail {
                    data: details_tail,
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::pinned_address(OWNER, CallArgRole::TargetAddress),
                CallArg::StaticWord {
                    word: B256::repeat_byte(0x77),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::DynamicBytes {
                    data: Bytes::from_static(b"Witness(uint256 x)"),
                    role: CallArgRole::RawBytesPayload,
                    mutability: ArgMutability::Pinned,
                },
                CallArg::DynamicBytes {
                    data: Bytes::from(vec![0xbb; 65]),
                    role: CallArgRole::RawBytesPayload,
                    mutability: ArgMutability::Pinned,
                },
            ],
        );
        assert_weiroll_matches_encode(&witness_call, &policy, &format!("pwtf1 count={count}"));

        // Adversarial cross-tail offset aliasing: permit_tail points into details_tail.
        let mut cross_tail_permit = Vec::with_capacity(96);
        cross_tail_permit.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
        cross_tail_permit.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
        cross_tail_permit.extend_from_slice(&U256::from(DEADLINE).to_be_bytes::<32>());
        let mut cross_call = batch_call;
        if let Some(first) = cross_call.args.first_mut() {
            *first = CallArg::AbiEncodedDynamicTail {
                data: Bytes::from(cross_tail_permit),
                role: CallArgRole::GenericStaticWord,
                mutability: ArgMutability::Pinned,
            };
        }
        assert_weiroll_matches_encode(&cross_call, &policy, &format!("cross-tail count={count}"));
    }
}

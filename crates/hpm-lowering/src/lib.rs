#![doc = include_str!("../README.md")]

//! Concrete backend lowering (`Weiroll`, `Makina`, `Multicall3`, `RawCalldata`), mandatory
//! terminal `HpmPostConditionGuard` sealing (`FC-10`), and canonical BLAKE3 `ExecutionId` sealing
//! (`ADR-016`, `SPEC-02 §3`, `FC-01`, `FC-03`, `FC-07`).
//!
//! Executes strictly **BEFORE** local REVM simulation (`hpm-sim`) and operator approval so that
//! the simulated bytes, operator-approved `ExecutionId`/`approval_digest`, and broadcast
//! transaction payload are cryptographically byte-identical.
//!
//! Zero first-party `dyn` trait objects (closed enum dispatch over [`ExecutionTarget`]), zero
//! `unsafe`, zero floating-point types, and zero panics/`unwrap`/`expect`/`as` casts.

pub mod error;
pub mod guard;
pub mod makina;
pub mod multicall3;
pub mod raw;
pub mod seal;
pub mod spec;
pub mod weiroll;

#[expect(
    clippy::redundant_pub_crate,
    reason = "approval policy is shared across backends and stays crate-private"
)]
mod approval;
pub mod enforcement;
pub mod eoa;
pub mod swap_batch;
pub mod v2;

use std::collections::{BTreeMap, HashMap};

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{DiagCode, ExecutionTarget};
use hpm_execution_ir::model::{ApprovalSpec, TokenStandard};
use hpm_execution_ir::{
    IrError, LoweredBundle, LoweredPayload, PostConditionCommitment, SealedCodePin,
    SealedDiamondFacetPin, SealedProxyExpectation, SealedTxEnvelope, backend_capabilities,
};
use hpm_registry::ProxyKind;
use smallvec::SmallVec;

use crate::guard::{DecodedGuardLookup, GUARD_INDEX_THRESHOLD};
use crate::makina::{abi_padded_len, lower_makina, write_abi_bytes_padded, write_abi_usize};
use crate::multicall3::{encode_static_calldata, lower_multicall3};
use crate::raw::lower_raw_calldata;
use crate::spec::{CallList, default_policy};

/// Canonical schema version for lowered execution envelopes (`"1.0.0"`).
pub const LOWERING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

pub use error::{LoweringError, LoweringWarning};
pub use guard::{
    ALLOWLISTED_GUARD_SELECTORS, ALLOWLISTED_GUARD_V2_PRECONDITION_SELECTORS, AaveHealthCheck,
    BalanceDeltaCheck, BalanceFloorCheck, BeaconCodehashCheck, CodehashChangedCheck, CodehashCheck,
    CompoundLiquidityCheck, DebtTokenCapCheck, DecodedGuardChecks, DecodedGuardDetails,
    DiamondFacetCheck, Erc20BalanceAtMostCheck, Erc4626ShareRateAtMostCheck, MaxSpendCheck,
    PostConditionBundle, PreconditionBundle, StaticCallIntAbsDiffGeCheck, StaticCallUintGeCheck,
    StaticCallUintLeCheck, ZeroAllowanceCheck, assertBalanceDeltasCall, assertBalanceFloorsCall,
    assertCodehashChangedCall, assertCodehashesCall, assertDeadlineCall,
    assertErc20BalanceAtMostCall, assertErc4626ShareRateAtMostCall, assertLendingInvariantsCall,
    assertMaxSpendsCall, assertPostConditionsCall, assertPreconditionsCall,
    assertStaticCallIntAbsDiffGeCall, assertStaticCallUintGeCall, assertStaticCallUintLeCall,
    assertZeroAllowancesCall, build_assert_deadline_guard_spec,
    build_assert_lending_invariants_call, build_assert_post_conditions_call,
    build_assert_preconditions_call, build_post_condition_guard_spec,
    decode_and_verify_guard_calldata, decode_and_verify_guard_details,
    is_allowlisted_guard_selector, is_allowlisted_guard_v2_precondition_selector,
};
pub use makina::{
    CaliberInstruction, CaliberSwapOrder, DebtPositionKind, MEDICI_V1_ODD_SENTINEL,
    MakinaMerkleTree, MerkleOddPadding, compute_caliber_masked_state_hash, compute_commands_hash,
    compute_makina_core_v2_leaf, compute_makina_leaf, compute_makina_x_leaf,
    compute_masked_state_hash, compute_medici_v1_leaf, compute_merkle_root_from_proof,
    compute_packed_address_array_hash, compute_slot_index_bitmap,
    decode_caliber_account_for_position_return, decode_makina_x_account_for_position_return,
    encode_caliber_account_for_position_calldata, encode_caliber_harvest_calldata,
    encode_caliber_manage_flash_loan_calldata, encode_caliber_manage_position_calldata,
    encode_makina_x_account_for_position_calldata, encode_medici_v1_calldata, hash_sorted_pair,
    verify_merkle_proof,
};
pub use multicall3::{
    ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR,
    MULTICALL3_ADDRESS, Multicall3CallManifestEntry, encode_multicall3_envelope,
    extract_multicall3_call_manifest, is_erc20_bool_return_selector,
    verify_multicall3_batch_results_with_allowlist, verify_multicall3_erc20_return_data,
    verify_multicall3_erc20_return_data_with_allowlist,
};
pub use seal::{
    BroadcastReceiptStatus, SealedBundle, attach_sealed_to_atomic_bundle, compute_approval_digest,
    compute_policy_proof_hash, compute_seal_digests, seal_lowered_bundle,
    verify_execution_id_byte_identity, verify_sealed_bundle_for_broadcast,
};
pub use spec::{
    ArgMutability, AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, GuardBoundTarget, LoweringCall, LoweringPolicy, LoweringRequest,
    MAINNET_USDT_ADDRESS, MakinaContext, MakinaDispatchSpec, MakinaInstructionMetadata,
    MakinaInstructionType, MakinaPairedAccounting, MakinaSwapOrderSpec, MutableSlotGuardBinding,
    OptionalClaimPolicy, PostConditionGuardPolicy, PostConditionGuardSpec, ReturnCaptureMode,
    ReturnDataShape, SafeErc20ReturnPolicy, UnpinnedSlotPolicy,
};
pub use weiroll::{
    DecodedWeirollCommand, SlotCommitment, WEIROLL_ALLOWED_FLAGS_MASK, WEIROLL_CALLTYPE_MASK,
    WEIROLL_DYNAMIC_SLOT_BIT, WEIROLL_END_OF_ARGS, WEIROLL_FLAG_EXTENDED_COMMAND,
    WEIROLL_FLAG_TUPLE_RETURN, WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK, WEIROLL_MAX_STATE_SLOTS,
    WEIROLL_NO_OUTPUT, WEIROLL_RESERVED_SLOT, WeirollDialect, WeirollEncodedProgram,
    abi_encode_weiroll_dynamic_bytes, compile_weiroll_program as encode_weiroll_program,
    compile_weiroll_program_for_dialect, decode_weiroll_command_word, derive_canonical_arg_role,
    encode_weiroll_command_word, validate_weiroll_command_word,
    validate_weiroll_command_word_for_dialect, validate_weiroll_program,
    validate_weiroll_program_for_dialect,
};

pub use enforcement::{Unenforceable, assign_balance_check, assign_enforcement};
pub use eoa::build_cancel;
pub use swap_batch::{
    AERO_METAROUTER_CMD_CL_SWAP_EXACT_IN, AERO_METAROUTER_CMD_V2_SWAP_EXACT_IN,
    AERO_METAROUTER_EXECUTE_SELECTOR, AEROCL_EXACT_INPUT_SINGLE_SELECTOR,
    AEROV2_SWAP_EXACT_TOKENS_SELECTOR, ALGEBRA_V3_EXACT_INPUT_SINGLE_SELECTOR,
    AMBIENT_CROC_SWAP_SELECTOR, AMBIENT_CROC_USER_CMD_SELECTOR, BALANCER_V2_VAULT_SWAP_SELECTOR,
    BALANCER_V3_SWAP_SINGLE_EXACT_IN_SELECTOR, BANCOR_V3_TRADE_BY_SOURCE_SELECTOR,
    CANONICAL_PERMIT2_ADDRESS, CARBON_TRADE_BY_SOURCE_SELECTOR, CONVEX_BOOSTER_DEPOSIT_SELECTOR,
    CONVEX_BOOSTER_WITHDRAW_SELECTOR, COW_AMM_SWAP_EXACT_AMOUNT_IN_SELECTOR,
    CURVE_CRYPTO_EXCHANGE_5ARG_SELECTOR, CURVE_EXCHANGE_UNDERLYING_4ARG_SELECTOR,
    CURVE_NG_EXCHANGE_5ARG_SELECTOR, CURVE_V1_EXCHANGE_INT128_SELECTOR,
    CURVE_V2_EXCHANGE_UINT256_SELECTOR, CurveLiquidityAbi, CurveSelectorKind,
    DEFAULT_SWAP_BATCH_EXECUTOR, DODO_V2_PROXY_SWAP_SELECTOR, EKUBO_CORE_SWAP_SELECTOR,
    ERC4626_DEPOSIT_SELECTOR, ERC4626_REDEEM_SELECTOR, EncodedSwapBatch,
    FLUID_DEX_SWAP_IN_SELECTOR, KYBER_DMM_SWAP_EXACT_TOKENS_SELECTOR,
    LIQUIDITY_BOOK_SWAP_EXACT_TOKENS_SELECTOR, MAVERICK_V2_EXACT_INPUT_SINGLE_SELECTOR,
    PENDLE_SWAP_EXACT_PT_FOR_SY_SELECTOR, PENDLE_SWAP_EXACT_SY_FOR_PT_SIMPLE_SELECTOR,
    PERMIT2_APPROVE_SELECTOR, RoutedSwapProgram, ShiftedWireKind, SwapApprovalPlan,
    SwapBatchBackend, SwapBatchEnvelopeEstimate, SwapBatchError, SwapBatchLeg, SwapBatchLowering,
    SwapBatchPlan, SwapIntermediateCheck, SwapOutputCapture, SwapOutputFloor,
    SwapPermit2ApprovalPlan, SwapVenueEncoding, SwapVmConfig, UNIV2_SWAP_EXACT_TOKENS_SELECTOR,
    UNIV3_EXACT_INPUT_SINGLE_SELECTOR, UNIV3_V1_EXACT_INPUT_SINGLE_SELECTOR,
    UNIV4_UNIVERSAL_ROUTER_EXECUTE_SELECTOR, WOOFI_ROUTER_SWAP_SELECTOR,
    encode_lowering_call_calldata, encode_route_plan_calls, encode_swap_leg_call,
    estimate_swap_batch_envelope, lower_ordered_swap_batches, lower_swap_batch_to_holder,
    lower_swap_batch_to_makina, lower_swap_batch_to_multicall, lower_swap_batch_to_weiroll,
    prepare_vm_swap_batch, resolve_manifest_router,
};
pub use v2::{
    AtomicRoundContext, ChainSubject, Layering, LoweredRound, PolicyRule, RoundLoweringError,
    RoundLoweringRequest, RoundSwapContext, RoundUnit, lower_round,
};

sol! {
    /// Standard Weiroll VM entrypoint `execute(bytes32[] commands, bytes[] state)`.
    function execute(bytes32[] commands, bytes[] state) external payable returns (bytes[]);
}

/// Lowers a [`LoweringRequest`] into a concrete, sealed [`SealedBundle`] via static closed-enum
/// dispatch over [`ExecutionTarget`] (zero `dyn`).
///
/// Enforces:
/// - `FC-10` mandatory terminal `HpmPostConditionGuard` `STATICCALL` inside the same reverting
///   atomic transaction for all state-changing bundles (rejecting `RawCalldata` when required);
/// - `BackendCapFlags` capability matrix checks (`E4005`);
/// - `FC-03` canonical ABI role derivation, flag/selector/spender/recipient/numeric-bound pinning
///   (`E5005`), and Enso `DELEGATECALL` rejection (`E4005`);
/// - Makina slot-index MSB-first bitmap & pre-sim active Merkle root verification (`E5015`);
/// - Multicall3 `allowFailure = false`, caller-context, zero-value optional claims, and ERC-20
///   wrapper/return guards;
/// - Exact native ETH conservation;
/// - Canonical BLAKE3 [`hpm_domain::ExecutionId`] & `approval_digest` sealing (`FC-01`).
///
/// # Errors
///
/// Returns [`LoweringError`] on any guard, capability, availability, capacity, policy, or Merkle
/// root check failure.
pub fn lower_bundle(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    lower_bundle_inner(request, policy, false)
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "distinguishes compiler-generated route wiring from generic calls"
)]
fn lower_bundle_inner(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
    internally_wired_route: bool,
) -> Result<SealedBundle, LoweringError> {
    let _span = tracing::debug_span!(
        "hpm_lowering.lower_bundle",
        bundle_id = request.bundle_id,
        chain = %request.chain,
        target = ?request.target,
        call_count = request.calls.len(),
    )
    .entered();

    let (effective_calls, active_guard) =
        prepare_calls_with_mandatory_guard(request, policy, internally_wired_route)?;
    if request.target_address == MULTICALL3_ADDRESS
        && request.target != ExecutionTarget::RawCalldata
        && let Some((index, _)) = effective_calls
            .iter()
            .enumerate()
            .find(|(_, call)| call.selector.is_some_and(approval::is_signature_transfer))
    {
        return Err(approval::public_multicall3_refusal(index));
    }

    let (payload, encoded_envelope, warnings) = match request.target {
        ExecutionTarget::Weiroll => lower_weiroll_target(request, effective_calls, policy)?,
        ExecutionTarget::Makina { dialect } => {
            lower_makina(request, effective_calls, dialect, policy)?
        }
        ExecutionTarget::Multicall3 => lower_multicall3(
            request,
            effective_calls,
            policy,
            active_guard.as_ref().map(|g| &g.encoded_calldata),
        )?,
        ExecutionTarget::RawCalldata => lower_raw_calldata(request, policy)?,
    };

    let transactions = build_sealed_tx_envelopes(request, &payload, &encoded_envelope)?;
    let mut required_boundaries = request.required_boundaries.clone();
    if !required_boundaries
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a < b))
    {
        required_boundaries.sort_unstable();
        required_boundaries.dedup();
    }
    let mut sealed_code_pins = request.sealed_code_pins.clone();
    if !sealed_code_pins
        .windows(2)
        .all(|pair| matches!(pair, [a, b] if a < b))
    {
        sealed_code_pins.sort_unstable();
        sealed_code_pins.dedup();
    }

    let postcondition_commitment = active_guard
        .as_ref()
        .map(|verified| build_postcondition_commitment(verified, &payload))
        .transpose()?;

    let bundle = LoweredBundle {
        bundle_id: request.bundle_id,
        program_id: request.program_id,
        wave: request.wave,
        chain: request.chain,
        target: request.target,
        sender: request.sender,
        executor: request.executor,
        target_address: request.target_address,
        native_value: request.native_value,
        nonce: request.nonce,
        max_fee_per_gas: request.max_fee_per_gas,
        max_priority_fee_per_gas: request.max_priority_fee_per_gas,
        gas_limit: request.gas_limit,
        block_ref: request.block_ref,
        verified_codehashes: request.verified_codehashes.clone(),
        verified_impl_codehashes: request.verified_impl_codehashes.clone(),
        mandate_hash: request.mandate_hash,
        expires_at_unix_secs: request.expires_at_unix_secs,
        transactions,
        required_boundaries: required_boundaries.clone(),
        sealed_code_pins,
        postcondition_commitment,
        payload,
    };

    bundle.validate_sealed_invariants()?;

    Ok(seal_lowered_bundle(
        bundle,
        required_boundaries,
        encoded_envelope,
        warnings,
    ))
}

fn build_sealed_tx_envelopes(
    request: &LoweringRequest,
    payload: &LoweredPayload,
    encoded_envelope: &Bytes,
) -> Result<Vec<SealedTxEnvelope>, LoweringError> {
    match payload {
        LoweredPayload::RawCalldata { txs } => {
            let mut out = Vec::with_capacity(txs.len());
            for (idx, tx) in txs.iter().enumerate() {
                let offset = u64::try_from(idx).map_err(|_| IrError::CapacityExceeded)?;
                let nonce = request.nonce.checked_add(offset).ok_or_else(|| {
                    LoweringError::InvalidCallSpec(
                        "RawCalldata sequential nonce overflow".to_owned(),
                    )
                })?;
                out.push(SealedTxEnvelope {
                    to: tx.to,
                    value: tx.value,
                    nonce,
                    data: tx.call_data.slice(..),
                });
            }
            Ok(out)
        }
        LoweredPayload::Weiroll { .. }
        | LoweredPayload::Makina { .. }
        | LoweredPayload::Multicall3 { .. } => {
            if request.target_address.is_zero() {
                return Err(LoweringError::InvalidCallSpec(
                    "batched/VM target_address must be non-zero".to_owned(),
                ));
            }
            Ok(vec![SealedTxEnvelope {
                to: request.target_address,
                value: request.native_value,
                nonce: request.nonce,
                data: encoded_envelope.slice(..),
            }])
        }
    }
}

struct VerifiedGuardContext<'a> {
    spec: &'a PostConditionGuardSpec,
    decoded: DecodedGuardChecks,
    encoded_calldata: Bytes,
}

fn build_postcondition_commitment(
    verified: &VerifiedGuardContext<'_>,
    payload: &LoweredPayload,
) -> Result<PostConditionCommitment, LoweringError> {
    let guard_idx_usize = match payload {
        LoweredPayload::Weiroll { commands, .. } | LoweredPayload::Makina { commands, .. } => {
            let words_used = if verified.spec.guard_call.args.len() > 6 {
                2usize
            } else {
                1usize
            };
            commands.len().checked_sub(words_used).ok_or_else(|| {
                LoweringError::MissingMandatoryPostConditionGuard {
                    code: DiagCode::E5001,
                    detail: "empty Weiroll/Makina command list cannot seal terminal guard"
                        .to_owned(),
                }
            })?
        }
        LoweredPayload::Multicall3 { calls } => calls.len().checked_sub(1).ok_or_else(|| {
            LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: "empty Multicall3 call list cannot seal terminal guard".to_owned(),
            }
        })?,
        LoweredPayload::RawCalldata { .. } => {
            return Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                target: ExecutionTarget::RawCalldata,
                capability: "ATOMIC_POSTCONDITION_GUARD",
                detail: "RawCalldata cannot commit an atomic terminal postcondition guard"
                    .to_owned(),
            });
        }
    };

    let mandatory_guard_call_index =
        u32::try_from(guard_idx_usize).map_err(|_| IrError::CapacityExceeded)?;
    let checks_digest = PostConditionCommitment::compute_checks_digest(&verified.encoded_calldata);

    Ok(PostConditionCommitment {
        guard_address: verified.spec.guard_address,
        mandatory_guard_call_index,
        checks_digest,
        min_output_check_count: verified.decoded.min_output_checks,
        health_check_count: verified.decoded.health_checks,
        codehash_pin_count: verified.decoded.codehash_pins,
    })
}

/// Validates and appends the mandatory terminal `HpmPostConditionGuard` `STATICCALL` for any
/// state-changing bundle (`FC-10`) and enforces `M2` on-chain economic bounds for any unpinned
/// `MutableBounded` or numeric `RuntimeReturn` slot.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "distinguishes compiler-generated route wiring from generic calls"
)]
fn prepare_calls_with_mandatory_guard<'a>(
    request: &'a LoweringRequest,
    policy: &LoweringPolicy,
    internally_wired_route: bool,
) -> Result<(CallList<'a>, Option<VerifiedGuardContext<'a>>), LoweringError> {
    let has_state_change = request
        .calls
        .iter()
        .any(|c| c.call_kind != CallKind::StaticCall);
    let uses_unpinned_or_runtime =
        weiroll::bundle_uses_unpinned_or_runtime_numeric_slots(&request.calls);

    if !has_state_change && !uses_unpinned_or_runtime {
        return Ok((CallList::from_slice(&request.calls), None));
    }

    if policy.post_condition_guard_policy == PostConditionGuardPolicy::AllowUnguardedSequential
        && request.post_condition_guard.is_none()
        && !uses_unpinned_or_runtime
    {
        return Ok((CallList::from_slice(&request.calls), None));
    }

    // State-changing bundle under MandatoryForStateChanges (default): require atomic guard!
    if request.target == ExecutionTarget::RawCalldata {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::RawCalldata,
            capability: "ATOMIC_POSTCONDITION_GUARD",
            detail: "RawCalldata cannot atomically revert earlier state-changing transactions on terminal HpmPostConditionGuard failure; use Weiroll, Makina, or Multicall3"
                .to_owned(),
        });
    }

    let Some(guard) = &request.post_condition_guard else {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "state-changing or unpinned/runtime-wired execution bundle MUST include a terminal HpmPostConditionGuard STATICCALL (FC-10 / M2)"
                .to_owned(),
        });
    };

    let needs_full_details = uses_unpinned_or_runtime
        && !internally_wired_route
        && matches!(
            request.target,
            ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } | ExecutionTarget::Multicall3
        );
    let decode_depth = if needs_full_details {
        GuardDecodeDepth::FullDetails
    } else {
        GuardDecodeDepth::SummaryOnly
    };
    let (decoded_guard, encoded_calldata) =
        validate_post_condition_guard_spec(guard, decode_depth)?;
    let decoded = decoded_guard.summary();
    if has_state_change && !decoded.has_non_deadline_check() {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "state-changing HpmPostConditionGuard call cannot be deadline-only; include at least one balance, spend, lending, allowance, or codehash check (FC-10)"
                .to_owned(),
        });
    }
    if uses_unpinned_or_runtime
        && matches!(
            request.target,
            ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } | ExecutionTarget::Multicall3
        )
    {
        if !decoded.has_economic_bound() {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: "FC-03 / M2 violation: unpinned MutableBounded slot or numeric RuntimeReturn requires a pinned terminal HpmPostConditionGuard with non-vacuous economic bounds"
                    .to_owned(),
            });
        }
        // Route-generated slots are sourced from a unique production leg, and the route's
        // snapshot guard restores the starting balance of every dynamically spent intermediate.
        // Generic user-provided calls always need the per-argument verification.
        if let VerifiedGuardDecoded::FullDetails(decoded_details) = decoded_guard {
            verify_mutable_and_runtime_slot_bindings(request, policy, guard, &decoded_details)?;
        }
    }

    // Borrow `&request.calls` plus optional trailing `&guard.guard_call` with zero call cloning.
    let effective = if request.calls.last() == Some(&guard.guard_call) {
        CallList::from_slice(&request.calls)
    } else {
        CallList::with_tail(&request.calls, &guard.guard_call)
    };
    Ok((
        effective,
        Some(VerifiedGuardContext {
            spec: guard,
            decoded,
            encoded_calldata,
        }),
    ))
}

/// Concrete economic target derived directly from a [`LoweringCall`] (its target contract,
/// canonical ABI selector, and pinned address arguments) — NEVER trusted from arbitrary
/// caller-declared `slot_bindings` alone (`M2` / `FC-03`).
enum DerivedCallTarget {
    Erc20Transfer {
        token: Address,
        recipient: Address,
        spender: Address,
    },
    Erc20TransferFrom {
        token: Address,
        from: Address,
        recipient: Address,
    },
    Approve {
        token: Address,
        spender: Address,
        owner: Address,
    },
    Erc4626DepositOrMint {
        vault: Address,
        receiver: Address,
    },
    Erc4626WithdrawOrRedeem {
        vault: Address,
        owner: Address,
    },
    AaveSupplyOrRepay {
        pool: Address,
        asset: Address,
        on_behalf_of: Address,
        spender: Address,
    },
    AaveWithdraw {
        pool: Address,
        asset: Address,
        recipient: Address,
        account: Address,
    },
    AaveBorrow {
        pool: Address,
        on_behalf_of: Address,
    },
    PinnedArgDerived {
        call_target: Address,
        tokens: Vec<Address>,
        recipients: Vec<Address>,
        caller: Address,
    },
}

const ERC4626_MINT_SELECTOR: [u8; 4] = [0x94, 0xbf, 0x80, 0x4d];
const ERC4626_WITHDRAW_SELECTOR: [u8; 4] = [0xb4, 0x60, 0xaf, 0x94];
const AAVE_SUPPLY_SELECTOR: [u8; 4] = [0x61, 0x7b, 0xa0, 0x37];
const AAVE_WITHDRAW_SELECTOR: [u8; 4] = [0x69, 0x32, 0x8d, 0xec];
const AAVE_REPAY_SELECTOR: [u8; 4] = [0x57, 0x3a, 0xde, 0x81];
const AAVE_BORROW_SELECTOR: [u8; 4] = [0xa4, 0x15, 0xbc, 0xad];

/// Derives the authoritative economic target directly from `call` (`call.target`, canonical ABI
/// selector, and pinned address arguments). Returns `None` when `call`'s economic target cannot be
/// derived from `call` itself (forcing `M2` fail-closed rejection with `E5005`).
///
/// On batched/VM targets (`Weiroll`, `Makina`, `Multicall3`), `LoweredBundle` seals
/// `tx.to == request.target_address`, so `msg.sender` seen by invoked contracts (`ERC20.transfer`,
/// `ERC20.approve`, `Permit2.approve`, Aave `supply`/`repay`/`withdraw`) is strictly
/// `request.target_address` (failing closed when `request.target_address` is `Address::ZERO`).
fn derive_call_economic_target(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
    call: &LoweringCall,
    arg_idx: usize,
) -> Option<DerivedCallTarget> {
    let effective_caller = match request.target {
        ExecutionTarget::RawCalldata => request.sender,
        ExecutionTarget::Weiroll | ExecutionTarget::Makina { .. } | ExecutionTarget::Multicall3 => {
            request.target_address
        }
    };
    if effective_caller.is_zero() {
        return None;
    }
    let selector = call.selector?;
    match (selector, arg_idx) {
        (ERC20_TRANSFER_SELECTOR, 1) => Some(DerivedCallTarget::Erc20Transfer {
            token: call.target,
            recipient: extract_pinned_address_arg(call, 0)?,
            spender: effective_caller,
        }),
        (ERC20_TRANSFER_FROM_SELECTOR, 2) => Some(DerivedCallTarget::Erc20TransferFrom {
            token: call.target,
            from: extract_pinned_address_arg(call, 0)?,
            recipient: extract_pinned_address_arg(call, 1)?,
        }),
        // A schema 1.x `LoweringCall` carries no token standard and approves ERC-20 allowances
        // only; the schema 2.0.0 rule, which reads the declared standard, is `approval_allowance`.
        (ERC20_APPROVE_SELECTOR, 1) => Some(DerivedCallTarget::Approve {
            token: call.target,
            spender: extract_pinned_address_arg(call, 0)?,
            owner: effective_caller,
        }),
        (PERMIT2_APPROVE_SELECTOR, 2) => Some(DerivedCallTarget::Approve {
            token: extract_pinned_address_arg(call, 0)?,
            spender: extract_pinned_address_arg(call, 1)?,
            owner: effective_caller,
        }),
        (ERC4626_DEPOSIT_SELECTOR | ERC4626_MINT_SELECTOR, 0) => {
            Some(DerivedCallTarget::Erc4626DepositOrMint {
                vault: call.target,
                receiver: extract_pinned_address_arg(call, 1)?,
            })
        }
        (ERC4626_WITHDRAW_SELECTOR | ERC4626_REDEEM_SELECTOR, 0) => {
            Some(DerivedCallTarget::Erc4626WithdrawOrRedeem {
                vault: call.target,
                owner: extract_pinned_address_arg(call, 2)?,
            })
        }
        (AAVE_SUPPLY_SELECTOR, 1) => Some(DerivedCallTarget::AaveSupplyOrRepay {
            pool: call.target,
            asset: extract_pinned_address_arg(call, 0)?,
            on_behalf_of: extract_pinned_address_arg(call, 2)?,
            spender: effective_caller,
        }),
        (AAVE_REPAY_SELECTOR, 1) => Some(DerivedCallTarget::AaveSupplyOrRepay {
            pool: call.target,
            asset: extract_pinned_address_arg(call, 0)?,
            on_behalf_of: extract_pinned_address_arg(call, 3)?,
            spender: effective_caller,
        }),
        (AAVE_WITHDRAW_SELECTOR, 1) => Some(DerivedCallTarget::AaveWithdraw {
            pool: call.target,
            asset: extract_pinned_address_arg(call, 0)?,
            recipient: extract_pinned_address_arg(call, 2)?,
            account: effective_caller,
        }),
        (AAVE_BORROW_SELECTOR, 1) => Some(DerivedCallTarget::AaveBorrow {
            pool: call.target,
            on_behalf_of: extract_pinned_address_arg(call, 4)?,
        }),
        _ => derive_pinned_arg_target(call, selector, policy, effective_caller),
    }
}

/// What `approve(address,uint256)` grants: an allowance amount for an ERC-20 token, a single
/// token id for an ERC-721 collection (design §5.8 "Approve standard").
///
/// The two standards share the selector and the encoding, so only the declared standard tells
/// them apart, and an ERC-721 approval is never read as an amount: `None`.
#[must_use]
pub const fn approval_allowance(spec: &ApprovalSpec) -> Option<U256> {
    match spec.standard {
        TokenStandard::Erc20 => Some(spec.amount),
        TokenStandard::Erc721 => None,
    }
}

fn derive_pinned_arg_target(
    call: &LoweringCall,
    selector: [u8; 4],
    policy: &LoweringPolicy,
    caller: Address,
) -> Option<DerivedCallTarget> {
    let mut tokens = Vec::new();
    let mut recipients = Vec::new();
    for (i, arg) in call.args.iter().enumerate() {
        let Some(addr) = extract_pinned_address_arg(call, i) else {
            continue;
        };
        let declared_role = match arg {
            CallArg::StaticWord { role, .. } => *role,
            _ => continue,
        };
        let effective_role =
            derive_canonical_arg_role(call.target, selector, i, policy).unwrap_or(declared_role);
        match effective_role {
            CallArgRole::TokenAddress => tokens.push(addr),
            CallArgRole::Recipient => recipients.push(addr),
            _ => {}
        }
    }
    if tokens.is_empty() {
        return None;
    }
    Some(DerivedCallTarget::PinnedArgDerived {
        call_target: call.target,
        tokens,
        recipients,
        caller,
    })
}

fn binding_matches_derived_call(derived: &DerivedCallTarget, target: GuardBoundTarget) -> bool {
    match derived {
        DerivedCallTarget::PinnedArgDerived {
            call_target,
            tokens,
            recipients,
            caller,
        } => match target {
            GuardBoundTarget::OutputFloorOrDelta {
                token: t,
                account: a,
                ..
            } => {
                tokens.contains(&t)
                    && (recipients.contains(&a) || (recipients.is_empty() && a == *caller))
            }
            GuardBoundTarget::MaxSpend {
                token: t,
                account: a,
                ..
            }
            | GuardBoundTarget::DebtCap {
                debt_token: t,
                account: a,
                ..
            } => tokens.contains(&t) && a == *caller,
            GuardBoundTarget::HealthTarget {
                market: m,
                account: a,
                ..
            } => m == *call_target && a == *caller,
        },
        _ => binding_matches_canonical_call(derived, target),
    }
}

fn binding_matches_canonical_call(derived: &DerivedCallTarget, target: GuardBoundTarget) -> bool {
    match (derived, target) {
        (
            DerivedCallTarget::Erc20Transfer {
                token,
                spender: actor,
                ..
            }
            | DerivedCallTarget::Approve {
                token,
                owner: actor,
                ..
            }
            | DerivedCallTarget::AaveSupplyOrRepay {
                asset: token,
                spender: actor,
                ..
            }
            | DerivedCallTarget::Erc20TransferFrom {
                token, from: actor, ..
            }
            | DerivedCallTarget::Erc4626WithdrawOrRedeem {
                vault: token,
                owner: actor,
            },
            GuardBoundTarget::MaxSpend {
                token: t,
                account: a,
                ..
            },
        ) => t == *token && a == *actor,
        (
            DerivedCallTarget::Erc20Transfer {
                token, recipient, ..
            }
            | DerivedCallTarget::Erc20TransferFrom {
                token, recipient, ..
            }
            | DerivedCallTarget::Erc4626DepositOrMint {
                vault: token,
                receiver: recipient,
            }
            | DerivedCallTarget::AaveWithdraw {
                asset: token,
                recipient,
                ..
            },
            GuardBoundTarget::OutputFloorOrDelta {
                token: t,
                account: a,
                ..
            },
        ) => t == *token && a == *recipient,
        (
            DerivedCallTarget::AaveSupplyOrRepay {
                pool,
                on_behalf_of: acct,
                ..
            }
            | DerivedCallTarget::AaveBorrow {
                pool,
                on_behalf_of: acct,
            }
            | DerivedCallTarget::AaveWithdraw {
                pool,
                account: acct,
                ..
            },
            GuardBoundTarget::HealthTarget {
                market: m,
                account: a,
                ..
            },
        ) => m == *pool && a == *acct,
        _ => false,
    }
}

/// Adaptive lookup over `guard.slot_bindings`: zero-allocation slice scan for small slices,
/// `O(1)` first-match hash map for large slices.
enum SlotBindingLookup<'a> {
    Direct(&'a [MutableSlotGuardBinding]),
    Indexed(HashMap<(usize, usize), GuardBoundTarget>),
}

impl<'a> SlotBindingLookup<'a> {
    fn adaptive(bindings: &'a [MutableSlotGuardBinding]) -> Self {
        if bindings.len() > GUARD_INDEX_THRESHOLD {
            let mut map = HashMap::with_capacity(bindings.len());
            for b in bindings {
                // Preserve first-match semantics of `bindings.iter().find(...)`.
                map.entry((b.call_index, b.arg_index)).or_insert(b.target);
            }
            Self::Indexed(map)
        } else {
            Self::Direct(bindings)
        }
    }

    fn find(&self, call_index: usize, arg_index: usize) -> Option<GuardBoundTarget> {
        match self {
            Self::Direct(bindings) => bindings
                .iter()
                .find(|b| b.call_index == call_index && b.arg_index == arg_index)
                .map(|b| b.target),
            Self::Indexed(map) => map.get(&(call_index, arg_index)).copied(),
        }
    }
}

/// Returns `true` iff `calls` (excluding `guard_call`) contains at least two mutable or runtime
/// arguments, justifying `O(G)` / `O(B)` index construction over a single linear scan.
fn has_multiple_unpinned_slots(calls: &[LoweringCall], guard_call: &LoweringCall) -> bool {
    let mut count = 0usize;
    for call in calls {
        if call == guard_call {
            continue;
        }
        for arg in &call.args {
            if matches!(
                arg,
                CallArg::StaticWord {
                    mutability: ArgMutability::MutableBounded { .. },
                    ..
                } | CallArg::RuntimeReturn { .. }
            ) {
                count = count.saturating_add(1);
                if count >= 2 {
                    return true;
                }
            }
        }
    }
    false
}

/// Enforces `M2` call-derived per-slot bound matching: EVERY unpinned `MutableBounded` or numeric
/// `RuntimeReturn` argument MUST match an economic target derived directly from `call` itself AND
/// be enforced by a matching non-vacuous decoded `HpmPostConditionGuard` check.
fn verify_mutable_and_runtime_slot_bindings(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
    guard: &PostConditionGuardSpec,
    decoded: &DecodedGuardDetails,
) -> Result<(), LoweringError> {
    let use_indexes = has_multiple_unpinned_slots(&request.calls, &guard.guard_call);
    let guard_lookup = if use_indexes {
        DecodedGuardLookup::adaptive(decoded)
    } else {
        DecodedGuardLookup::Direct(decoded)
    };
    let slot_lookup = if use_indexes {
        SlotBindingLookup::adaptive(&guard.slot_bindings)
    } else {
        SlotBindingLookup::Direct(&guard.slot_bindings)
    };

    for (call_idx, call) in request.calls.iter().enumerate() {
        if call == &guard.guard_call {
            continue;
        }
        for (arg_idx, arg) in call.args.iter().enumerate() {
            match arg {
                CallArg::StaticWord {
                    mutability: ArgMutability::MutableBounded { min, max },
                    ..
                } => verify_mutable_slot_binding(
                    request,
                    policy,
                    &slot_lookup,
                    &guard_lookup,
                    call_idx,
                    arg_idx,
                    call,
                    *min,
                    *max,
                )?,
                CallArg::RuntimeReturn { .. } => {
                    verify_runtime_return_binding(
                        request,
                        policy,
                        &slot_lookup,
                        &guard_lookup,
                        call_idx,
                        arg_idx,
                        call,
                    )?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal M2 call-derived per-slot bound verification avoids wrapper allocation"
)]
fn verify_mutable_slot_binding(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
    slot_lookup: &SlotBindingLookup<'_>,
    decoded: &DecodedGuardLookup<'_>,
    call_idx: usize,
    arg_idx: usize,
    call: &LoweringCall,
    min: U256,
    max: U256,
) -> Result<(), LoweringError> {
    let Some(derived) = derive_call_economic_target(request, policy, call, arg_idx) else {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} MutableBounded[{min}, {max}] economic target cannot be derived from call target & pinned ABI args"
            ),
        });
    };

    if let Some(target) = slot_lookup.find(call_idx, arg_idx) {
        let bound_matches_interval = match target {
            GuardBoundTarget::OutputFloorOrDelta { min_bound, .. } => {
                !min_bound.is_zero() && min_bound >= min
            }
            GuardBoundTarget::MaxSpend { max_bound, .. } => {
                max_bound < U256::MAX && max_bound <= max
            }
            GuardBoundTarget::DebtCap { max_debt_bound, .. } => {
                max_debt_bound < U256::MAX && max_debt_bound <= max
            }
            GuardBoundTarget::HealthTarget {
                min_health_or_liquidity,
                ..
            } => !min_health_or_liquidity.is_zero(),
        };
        if binding_matches_derived_call(&derived, target)
            && bound_matches_interval
            && decoded.satisfies_bound_target(target)
            && verify_derived_transfer_bounds(&derived, decoded, min, max)
        {
            return Ok(());
        }
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} MutableBounded[{min}, {max}] binding {target:?} does not match the call-derived economic target or lacks a non-vacuous HpmPostConditionGuard check"
            ),
        });
    }

    if verify_derived_canonical_mutable(&derived, decoded, min, max) {
        return Ok(());
    }

    Err(LoweringError::PolicyViolation {
        code: DiagCode::E5005,
        detail: format!(
            "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} MutableBounded[{min}, {max}] lacks a matching non-vacuous HpmPostConditionGuard check covering the call-derived target"
        ),
    })
}

fn verify_runtime_return_binding(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
    slot_lookup: &SlotBindingLookup<'_>,
    decoded: &DecodedGuardLookup<'_>,
    call_idx: usize,
    arg_idx: usize,
    call: &LoweringCall,
) -> Result<(), LoweringError> {
    let Some(derived) = derive_call_economic_target(request, policy, call, arg_idx) else {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} RuntimeReturn economic target cannot be derived from call target & pinned ABI args"
            ),
        });
    };

    if let Some(target) = slot_lookup.find(call_idx, arg_idx) {
        if binding_matches_derived_call(&derived, target) && decoded.satisfies_bound_target(target)
        {
            return Ok(());
        }
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} RuntimeReturn binding {target:?} does not match the call-derived economic target or lacks a non-vacuous HpmPostConditionGuard check"
            ),
        });
    }

    if verify_derived_canonical_runtime(&derived, decoded) {
        return Ok(());
    }

    Err(LoweringError::PolicyViolation {
        code: DiagCode::E5005,
        detail: format!(
            "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} RuntimeReturn lacks a matching non-vacuous HpmPostConditionGuard check covering the call-derived target"
        ),
    })
}

fn verify_derived_transfer_bounds(
    derived: &DerivedCallTarget,
    decoded: &DecodedGuardLookup<'_>,
    min: U256,
    max: U256,
) -> bool {
    match derived {
        DerivedCallTarget::Erc20Transfer {
            token,
            recipient,
            spender,
        }
        | DerivedCallTarget::Erc20TransferFrom {
            token,
            from: spender,
            recipient,
        } => {
            let floor_ok = min.is_zero()
                || decoded.satisfies_bound_target(GuardBoundTarget::OutputFloorOrDelta {
                    token: *token,
                    account: *recipient,
                    min_bound: min,
                });
            let spend_ok = decoded.satisfies_bound_target(GuardBoundTarget::MaxSpend {
                token: *token,
                account: *spender,
                max_bound: max,
            });
            floor_ok && spend_ok
        }
        _ => true,
    }
}

fn extract_pinned_address_arg(call: &LoweringCall, idx: usize) -> Option<Address> {
    match call.args.get(idx)? {
        CallArg::StaticWord {
            word,
            mutability: ArgMutability::Pinned,
            ..
        } if word.0.get(0..12).is_some_and(|p| p.iter().all(|&b| b == 0)) => {
            let addr = Address::from_slice(word.0.get(12..32)?);
            (!addr.is_zero()).then_some(addr)
        }
        _ => None,
    }
}

fn verify_derived_canonical_mutable(
    derived: &DerivedCallTarget,
    decoded: &DecodedGuardLookup<'_>,
    min: U256,
    max: U256,
) -> bool {
    let check_spend = |token: Address, account: Address| -> bool {
        decoded.satisfies_bound_target(GuardBoundTarget::MaxSpend {
            token,
            account,
            max_bound: max,
        })
    };
    let check_floor = |token: Address, account: Address| -> bool {
        min.is_zero()
            || decoded.satisfies_bound_target(GuardBoundTarget::OutputFloorOrDelta {
                token,
                account,
                min_bound: min,
            })
    };
    match derived {
        DerivedCallTarget::Erc20Transfer {
            token,
            recipient,
            spender,
        } => check_spend(*token, *spender) && check_floor(*token, *recipient),
        DerivedCallTarget::Erc20TransferFrom {
            token,
            from,
            recipient,
        } => check_spend(*token, *from) && check_floor(*token, *recipient),
        DerivedCallTarget::Approve {
            token,
            spender,
            owner,
        } => {
            check_spend(*token, *owner)
                || decoded.has_zero_allowance_check(*token, *owner, *spender)
        }
        DerivedCallTarget::Erc4626DepositOrMint { vault, receiver } => decoded
            .satisfies_bound_target(GuardBoundTarget::OutputFloorOrDelta {
                token: *vault,
                account: *receiver,
                min_bound: min.max(U256::from(1u64)),
            }),
        DerivedCallTarget::Erc4626WithdrawOrRedeem { vault, owner } => check_spend(*vault, *owner),
        DerivedCallTarget::AaveSupplyOrRepay {
            pool,
            asset,
            on_behalf_of,
            spender,
        } => {
            check_spend(*asset, *spender)
                || decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                    market: *pool,
                    account: *on_behalf_of,
                    min_health_or_liquidity: U256::from(1u64),
                })
        }
        DerivedCallTarget::AaveWithdraw {
            pool,
            asset,
            recipient,
            account,
        } => {
            decoded.satisfies_bound_target(GuardBoundTarget::OutputFloorOrDelta {
                token: *asset,
                account: *recipient,
                min_bound: min.max(U256::from(1u64)),
            }) || decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                market: *pool,
                account: *account,
                min_health_or_liquidity: U256::from(1u64),
            })
        }
        DerivedCallTarget::AaveBorrow { pool, on_behalf_of } => {
            decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                market: *pool,
                account: *on_behalf_of,
                min_health_or_liquidity: U256::from(1u64),
            })
        }
        DerivedCallTarget::PinnedArgDerived { .. } => false,
    }
}

fn verify_derived_canonical_runtime(
    derived: &DerivedCallTarget,
    decoded: &DecodedGuardLookup<'_>,
) -> bool {
    let max_non_vacuous = U256::MAX.saturating_sub(U256::from(1u64));
    let any_spend = |token: Address, account: Address| -> bool {
        decoded.satisfies_bound_target(GuardBoundTarget::MaxSpend {
            token,
            account,
            max_bound: max_non_vacuous,
        })
    };
    let any_floor = |token: Address, account: Address| -> bool {
        decoded.satisfies_bound_target(GuardBoundTarget::OutputFloorOrDelta {
            token,
            account,
            min_bound: U256::from(1u64),
        })
    };
    match derived {
        DerivedCallTarget::Erc20Transfer {
            token,
            recipient,
            spender,
        } => any_floor(*token, *recipient) || any_spend(*token, *spender),
        DerivedCallTarget::Erc20TransferFrom {
            token,
            from,
            recipient,
        } => any_floor(*token, *recipient) || any_spend(*token, *from),
        DerivedCallTarget::Approve {
            token,
            spender,
            owner,
        } => {
            any_spend(*token, *owner) || decoded.has_zero_allowance_check(*token, *owner, *spender)
        }
        DerivedCallTarget::Erc4626DepositOrMint { vault, receiver } => any_floor(*vault, *receiver),
        DerivedCallTarget::Erc4626WithdrawOrRedeem { vault, owner } => any_spend(*vault, *owner),
        DerivedCallTarget::AaveSupplyOrRepay {
            pool,
            asset,
            on_behalf_of,
            spender,
        } => {
            any_spend(*asset, *spender)
                || decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                    market: *pool,
                    account: *on_behalf_of,
                    min_health_or_liquidity: U256::from(1u64),
                })
        }
        DerivedCallTarget::AaveWithdraw {
            pool,
            asset,
            recipient,
            account,
        } => {
            any_floor(*asset, *recipient)
                || decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                    market: *pool,
                    account: *account,
                    min_health_or_liquidity: U256::from(1u64),
                })
        }
        DerivedCallTarget::AaveBorrow { pool, on_behalf_of } => {
            decoded.satisfies_bound_target(GuardBoundTarget::HealthTarget {
                market: *pool,
                account: *on_behalf_of,
                min_health_or_liquidity: U256::from(1u64),
            })
        }
        DerivedCallTarget::PinnedArgDerived { .. } => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardDecodeDepth {
    SummaryOnly,
    FullDetails,
}

enum VerifiedGuardDecoded {
    SummaryOnly(DecodedGuardChecks),
    FullDetails(Box<DecodedGuardDetails>),
}

impl VerifiedGuardDecoded {
    const fn summary(&self) -> DecodedGuardChecks {
        match self {
            Self::SummaryOnly(summary) => *summary,
            Self::FullDetails(details) => details.summary,
        }
    }
}

fn validate_post_condition_guard_spec(
    guard: &PostConditionGuardSpec,
    depth: GuardDecodeDepth,
) -> Result<(VerifiedGuardDecoded, Bytes), LoweringError> {
    if guard.guard_address.is_zero() || guard.guard_call.target != guard.guard_address {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "HpmPostConditionGuard address must be non-zero and match guard_call.target"
                .to_owned(),
        });
    }
    if guard.guard_call.call_kind != CallKind::StaticCall {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "terminal HpmPostConditionGuard call MUST use CallKind::StaticCall".to_owned(),
        });
    }
    if guard.guard_call.failure_mode != CallFailureMode::MustSucceed {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "terminal HpmPostConditionGuard call MUST enforce CallFailureMode::MustSucceed"
                .to_owned(),
        });
    }
    if !guard.guard_call.native_value.is_zero() {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "terminal HpmPostConditionGuard STATICCALL cannot forward native ETH value"
                .to_owned(),
        });
    }
    let selector = guard.guard_call.selector.ok_or_else(|| {
        LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: "terminal HpmPostConditionGuard call requires a pinned allowlisted selector"
                .to_owned(),
        }
    })?;
    if !is_allowlisted_guard_selector(selector) {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!(
                "terminal guard selector 0x{} is not an allowlisted HpmPostConditionGuard entrypoint (FC-10)",
                hex::encode(selector)
            ),
        });
    }

    // Every argument of HpmPostConditionGuard MUST be Pinned so relayers can never weaken guard
    // thresholds in Makina's unchecked slots (M2 / FC-10).
    for (idx, arg) in guard.guard_call.args.iter().enumerate() {
        let pinned_static = matches!(
            arg,
            CallArg::StaticWord {
                mutability: ArgMutability::Pinned,
                ..
            } | CallArg::DynamicBytes {
                mutability: ArgMutability::Pinned,
                ..
            } | CallArg::AbiEncodedDynamicTail {
                mutability: ArgMutability::Pinned,
                ..
            }
        );
        if !pinned_static {
            return Err(LoweringError::MissingMandatoryPostConditionGuard {
                code: DiagCode::E5001,
                detail: format!(
                    "HpmPostConditionGuard arg #{idx} MUST be Pinned static/ABI-encoded data (no MutableBounded or RuntimeReturn)"
                ),
            });
        }
    }

    let (encoded_calldata, _) = encode_static_calldata(
        0,
        &guard.guard_call,
        ExecutionTarget::Multicall3,
        default_policy(),
    )?;
    let decoded_guard = match depth {
        GuardDecodeDepth::SummaryOnly => {
            VerifiedGuardDecoded::SummaryOnly(decode_and_verify_guard_calldata(&encoded_calldata)?)
        }
        GuardDecodeDepth::FullDetails => VerifiedGuardDecoded::FullDetails(Box::new(
            decode_and_verify_guard_details(&encoded_calldata)?,
        )),
    };
    let decoded = decoded_guard.summary();

    if guard.min_output_check_count != decoded.min_output_checks
        || guard.health_check_count != decoded.health_checks
        || guard.codehash_pin_count != decoded.codehash_pins
    {
        return Err(LoweringError::MissingMandatoryPostConditionGuard {
            code: DiagCode::E5001,
            detail: format!(
                "declared PostConditionGuardSpec counts ({}, {}, {}) disagree with ABI-decoded guard calldata counts ({}, {}, {})",
                guard.min_output_check_count,
                guard.health_check_count,
                guard.codehash_pin_count,
                decoded.min_output_checks,
                decoded.health_checks,
                decoded.codehash_pins,
            ),
        });
    }

    Ok((decoded_guard, encoded_calldata))
}

fn lower_weiroll_target(
    request: &LoweringRequest,
    calls: CallList<'_>,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    let caps = backend_capabilities(ExecutionTarget::Weiroll);
    let mut sum_value = U256::ZERO;
    for (idx, call) in calls.iter().enumerate() {
        spec::require_caller_context(
            idx,
            call,
            ExecutionTarget::Weiroll,
            caps.flags,
            "the Weiroll VM (the smart-account address)",
        )?;
        sum_value = sum_value.checked_add(call.native_value).ok_or_else(|| {
            LoweringError::InvalidCallSpec("Weiroll native ETH value sum overflow".to_owned())
        })?;
    }

    if sum_value != request.native_value {
        return Err(LoweringError::NativeValueMismatch {
            expected_total: request.native_value,
            actual_sum: sum_value,
        });
    }

    let encoded = weiroll::compile_weiroll_program_for_dialect_list(
        calls,
        WeirollDialect::EnsoPinnedVm,
        policy,
    )?;
    let envelope = encode_weiroll_envelope(&encoded.commands, &encoded.state);
    let payload = LoweredPayload::Weiroll {
        commands: encoded.commands,
        state: encoded.state,
    };
    Ok((payload, envelope, Vec::new()))
}

fn encode_weiroll_envelope(commands: &[B256], state: &[Bytes]) -> Bytes {
    let commands_size = 32usize.saturating_add(commands.len().saturating_mul(32));
    let mut state_tail_bytes = 0usize;
    for slot in state {
        state_tail_bytes = state_tail_bytes
            .saturating_add(32)
            .saturating_add(abi_padded_len(slot.len()));
    }
    let state_size = 32usize
        .saturating_add(state.len().saturating_mul(32))
        .saturating_add(state_tail_bytes);
    let mut out = Vec::with_capacity(
        68usize
            .saturating_add(commands_size)
            .saturating_add(state_size),
    );
    out.extend_from_slice(&executeCall::SELECTOR);
    write_abi_usize(&mut out, 64);
    write_abi_usize(&mut out, 64usize.saturating_add(commands_size));

    write_abi_usize(&mut out, commands.len());
    for cmd in commands {
        out.extend_from_slice(cmd.as_slice());
    }
    write_abi_usize(&mut out, state.len());
    let mut cursor = state.len().saturating_mul(32);
    for slot in state {
        write_abi_usize(&mut out, cursor);
        cursor = cursor
            .saturating_add(32)
            .saturating_add(abi_padded_len(slot.len()));
    }
    for slot in state {
        write_abi_bytes_padded(&mut out, slot);
    }
    Bytes::from(out)
}

/// Populates pinned contract, proxy implementation, and complete [`SealedCodePin`] expectations
/// from `registry` (`FC-02` / Blocker #3).
///
/// Binds every touched call target, guard address, executor, and primary target address onto
/// `request` so `ExecutionId` cryptographically commits deployed runtime, proxy architecture,
/// invoked selectors, and implementation identities. Returns the number of manifest entries bound.
pub fn pin_registry_codehashes(
    request: &mut LoweringRequest,
    registry: &hpm_registry::ContractRegistry,
) -> usize {
    let empty_facets: BTreeMap<Address, Vec<SealedDiamondFacetPin>> = BTreeMap::new();
    pin_registry_codehashes_inner(
        request,
        registry,
        &empty_facets,
        PinDiamondMode::SkipMissing,
    )
    .unwrap_or(0)
}

/// Fail-closed variant of [`pin_registry_codehashes`] enforcing complete proxy and Diamond pins (`FC-02`).
///
/// Requires explicit pinned EIP-2535 Diamond facet expectations in `diamond_facets` and non-empty
/// implementation hashes for every manifest proxy.
///
/// # Errors
///
/// Returns [`LoweringError::PolicyViolation`] with [`DiagCode::E5005`] if any touched manifest
/// proxy lacks a pinned implementation codehash or any touched EIP-2535 Diamond lacks pinned
/// selector facets.
pub fn pin_registry_codehashes_strict(
    request: &mut LoweringRequest,
    registry: &hpm_registry::ContractRegistry,
    diamond_facets: &BTreeMap<Address, Vec<SealedDiamondFacetPin>>,
) -> Result<usize, LoweringError> {
    pin_registry_codehashes_inner(
        request,
        registry,
        diamond_facets,
        PinDiamondMode::FailClosed,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PinDiamondMode {
    SkipMissing,
    FailClosed,
}

#[derive(Clone, Copy)]
enum LastPinLookup {
    Uninit,
    Miss,
    Hit(usize),
}

struct PinnedHit<'a> {
    addr: Address,
    verified: &'a hpm_registry::VerifiedContract,
    selectors: SmallVec<[[u8; 4]; 4]>,
}

/// 512-slot exact miss cache (`4-probe` open window over `valid` bitset + full `Address` tags)
/// allocated only on a cold stack frame once a request exceeds 4 distinct unpinned addresses.
struct LargePinMissCache {
    valid: [u64; 8],
    addrs: [Address; 512],
}

impl LargePinMissCache {
    #[inline]
    fn slot_matches(&self, idx: usize, addr: Address) -> bool {
        let word = idx >> 6;
        let bit = 1u64 << (idx & 63);
        self.valid.get(word).is_some_and(|&mask| (mask & bit) != 0)
            && self.addrs.get(idx) == Some(&addr)
    }

    #[inline]
    fn contains(&self, addr: Address, hash: u64) -> bool {
        let base = usize::try_from(hash & 511).unwrap_or(0);
        for step in 0..4usize {
            let idx = base.wrapping_add(step) & 511;
            let word = idx >> 6;
            let bit = 1u64 << (idx & 63);
            if self.valid.get(word).is_none_or(|&mask| (mask & bit) == 0) {
                return false;
            }
            if self.addrs.get(idx) == Some(&addr) {
                return true;
            }
        }
        false
    }

    #[inline]
    fn insert(&mut self, addr: Address, hash: u64) {
        let base = usize::try_from(hash & 511).unwrap_or(0);
        for step in 0..4usize {
            let idx = base.wrapping_add(step) & 511;
            let word = idx >> 6;
            let bit = 1u64 << (idx & 63);
            if self.valid.get(word).is_some_and(|&mask| (mask & bit) == 0) {
                if let Some(m) = self.valid.get_mut(word) {
                    *m |= bit;
                }
                if let Some(slot) = self.addrs.get_mut(idx) {
                    *slot = addr;
                }
                return;
            }
            if self.slot_matches(idx, addr) {
                return;
            }
        }
        let victim = base.wrapping_add(usize::try_from((hash >> 9) & 3).unwrap_or(0)) & 511;
        let word = victim >> 6;
        if let Some(m) = self.valid.get_mut(word) {
            *m |= 1u64 << (victim & 63);
        }
        if let Some(slot) = self.addrs.get_mut(victim) {
            *slot = addr;
        }
    }
}

/// Adaptive hit index: zero-init linear scan for `<= 4` hits, 256-slot stack open-addressed
/// table for `5..=128` hits, and single-allocation heap table beyond `128` hits.
#[expect(
    clippy::large_enum_variant,
    reason = "single stack-local collector per pin_registry_codehashes call; 512B stack table avoids heap allocation for up to 128 manifest hits"
)]
enum PinHitIndex {
    Inline,
    Stack([u16; 256]),
    Heap(Vec<u32>),
}

#[inline]
const fn hash_pin_address(addr: Address) -> u64 {
    let b = addr.0.0;
    let lo = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    let mid = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
    let hi = u64::from_le_bytes([b[16], b[17], b[18], b[19], 0, 0, 0, 0]);
    let mixed = (lo ^ mid.rotate_left(29) ^ hi.rotate_left(13)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed ^ (mixed >> 32)
}

#[inline]
fn record_selector(selectors: &mut SmallVec<[[u8; 4]; 4]>, sel: Option<[u8; 4]>) {
    if let Some(s) = sel
        && !selectors.contains(&s)
    {
        selectors.push(s);
    }
}

struct PinCollector<'a> {
    chain_id: hpm_domain::ChainId,
    registry: &'a hpm_registry::ContractRegistry,
    hits: SmallVec<[PinnedHit<'a>; 16]>,
    index: PinHitIndex,
    last_addr: Address,
    last_sel: Option<[u8; 4]>,
    last_state: LastPinLookup,
    small_misses: [Address; 4],
    small_miss_len: usize,
}

impl<'a> PinCollector<'a> {
    fn new(chain_id: hpm_domain::ChainId, registry: &'a hpm_registry::ContractRegistry) -> Self {
        Self {
            chain_id,
            registry,
            hits: SmallVec::new(),
            index: PinHitIndex::Inline,
            last_addr: Address::ZERO,
            last_sel: None,
            last_state: LastPinLookup::Uninit,
            small_misses: [Address::ZERO; 4],
            small_miss_len: 0,
        }
    }

    fn find_hit(&self, addr: Address, hash: u64) -> Option<usize> {
        match &self.index {
            PinHitIndex::Inline => self.hits.iter().position(|h| h.addr == addr),
            PinHitIndex::Stack(table) => {
                let mut slot = usize::try_from(hash & 255).unwrap_or(0);
                while let Some(&entry) = table.get(slot) {
                    if entry == 0 {
                        return None;
                    }
                    let idx = usize::from(entry.saturating_sub(1));
                    if self.hits.get(idx).is_some_and(|h| h.addr == addr) {
                        return Some(idx);
                    }
                    slot = slot.wrapping_add(1) & 255;
                }
                None
            }
            PinHitIndex::Heap(table) => {
                let mask = table.len().saturating_sub(1);
                let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
                let mut slot = usize::try_from(hash & mask_u64).unwrap_or(0);
                while let Some(&entry) = table.get(slot) {
                    if entry == 0 {
                        return None;
                    }
                    let idx = usize::try_from(entry.saturating_sub(1)).unwrap_or(0);
                    if self.hits.get(idx).is_some_and(|h| h.addr == addr) {
                        return Some(idx);
                    }
                    slot = slot.wrapping_add(1) & mask;
                }
                None
            }
        }
    }

    fn rebuild_heap_index(&mut self, cap: usize) {
        let mut table = vec![0u32; cap];
        let mask = cap.saturating_sub(1);
        let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
        for (i, hit) in self.hits.iter().enumerate() {
            let idx_p1 = u32::try_from(i.saturating_add(1)).unwrap_or(0);
            let mut slot = usize::try_from(hash_pin_address(hit.addr) & mask_u64).unwrap_or(0);
            while let Some(cell) = table.get_mut(slot) {
                if *cell == 0 {
                    *cell = idx_p1;
                    break;
                }
                slot = slot.wrapping_add(1) & mask;
            }
        }
        self.index = PinHitIndex::Heap(table);
    }

    fn insert_hit_index(&mut self, idx: usize, hash: u64) {
        let count = self.hits.len();
        match &mut self.index {
            PinHitIndex::Inline => {
                if count > 4 {
                    let mut table = [0u16; 256];
                    for (i, hit) in self.hits.iter().enumerate() {
                        let idx_p1 = u16::try_from(i.saturating_add(1)).unwrap_or(0);
                        let mut slot =
                            usize::try_from(hash_pin_address(hit.addr) & 255).unwrap_or(0);
                        while let Some(cell) = table.get_mut(slot) {
                            if *cell == 0 {
                                *cell = idx_p1;
                                break;
                            }
                            slot = slot.wrapping_add(1) & 255;
                        }
                    }
                    self.index = PinHitIndex::Stack(table);
                }
            }
            PinHitIndex::Stack(table) => {
                if count > 128 {
                    self.rebuild_heap_index(512);
                    return;
                }
                let idx_p1 = u16::try_from(idx.saturating_add(1)).unwrap_or(0);
                let mut slot = usize::try_from(hash & 255).unwrap_or(0);
                while let Some(cell) = table.get_mut(slot) {
                    if *cell == 0 {
                        *cell = idx_p1;
                        break;
                    }
                    slot = slot.wrapping_add(1) & 255;
                }
            }
            PinHitIndex::Heap(table) => {
                if count.saturating_mul(2) > table.len() {
                    let next_cap = table.len().saturating_mul(2).max(512);
                    self.rebuild_heap_index(next_cap);
                    return;
                }
                let mask = table.len().saturating_sub(1);
                let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
                let idx_p1 = u32::try_from(idx.saturating_add(1)).unwrap_or(0);
                let mut slot = usize::try_from(hash & mask_u64).unwrap_or(0);
                while let Some(cell) = table.get_mut(slot) {
                    if *cell == 0 {
                        *cell = idx_p1;
                        break;
                    }
                    slot = slot.wrapping_add(1) & mask;
                }
            }
        }
    }

    #[inline]
    fn record_hit(
        &mut self,
        addr: Address,
        verified: &'a hpm_registry::VerifiedContract,
        sel: Option<[u8; 4]>,
        hash: u64,
    ) {
        let mut selectors = SmallVec::new();
        record_selector(&mut selectors, sel);
        let slot = self.hits.len();
        self.hits.push(PinnedHit {
            addr,
            verified,
            selectors,
        });
        self.insert_hit_index(slot, hash);
        self.last_addr = addr;
        self.last_sel = sel;
        self.last_state = LastPinLookup::Hit(slot);
    }

    /// Visits one address using the 4-slot inline miss buffer. Returns `true` if the miss buffer
    /// overflowed and the caller should spill remaining calls into `visit_remaining_with_large_miss_cache`.
    #[inline]
    fn visit_small(&mut self, addr: Address, sel: Option<[u8; 4]>) -> bool {
        if !matches!(self.last_state, LastPinLookup::Uninit) && self.last_addr == addr {
            if let LastPinLookup::Hit(slot) = self.last_state
                && sel != self.last_sel
                && let Some(hit) = self.hits.get_mut(slot)
            {
                record_selector(&mut hit.selectors, sel);
                self.last_sel = sel;
            }
            return false;
        }
        let hash = hash_pin_address(addr);
        if let Some(slot) = self.find_hit(addr, hash) {
            self.last_addr = addr;
            self.last_sel = sel;
            self.last_state = LastPinLookup::Hit(slot);
            if let Some(hit) = self.hits.get_mut(slot) {
                record_selector(&mut hit.selectors, sel);
            }
            return false;
        }
        if self
            .small_misses
            .get(..self.small_miss_len)
            .is_some_and(|slice| slice.contains(&addr))
        {
            self.last_addr = addr;
            self.last_sel = None;
            self.last_state = LastPinLookup::Miss;
            return false;
        }
        if let Some(verified) = self.registry.get_by_address(self.chain_id, addr) {
            self.record_hit(addr, verified, sel, hash);
            return false;
        }
        self.last_addr = addr;
        self.last_sel = None;
        self.last_state = LastPinLookup::Miss;
        if let Some(slot) = self.small_misses.get_mut(self.small_miss_len) {
            *slot = addr;
            self.small_miss_len = self.small_miss_len.saturating_add(1);
            false
        } else {
            true
        }
    }

    #[inline(never)]
    fn visit_remaining_with_large_miss_cache(
        &mut self,
        overflow_addr: Address,
        calls: &[LoweringCall],
    ) {
        let mut cache = LargePinMissCache {
            valid: [0u64; 8],
            addrs: [Address::ZERO; 512],
        };
        if let Some(slice) = self.small_misses.get(..self.small_miss_len) {
            for &m in slice {
                cache.insert(m, hash_pin_address(m));
            }
        }
        cache.insert(overflow_addr, hash_pin_address(overflow_addr));
        for call in calls {
            let addr = call.target;
            let sel = call.selector;
            if !matches!(self.last_state, LastPinLookup::Uninit) && self.last_addr == addr {
                if let LastPinLookup::Hit(slot) = self.last_state
                    && sel != self.last_sel
                    && let Some(hit) = self.hits.get_mut(slot)
                {
                    record_selector(&mut hit.selectors, sel);
                    self.last_sel = sel;
                }
                continue;
            }
            let hash = hash_pin_address(addr);
            if let Some(slot) = self.find_hit(addr, hash) {
                self.last_addr = addr;
                self.last_sel = sel;
                self.last_state = LastPinLookup::Hit(slot);
                if let Some(hit) = self.hits.get_mut(slot) {
                    record_selector(&mut hit.selectors, sel);
                }
                continue;
            }
            if cache.contains(addr, hash) {
                self.last_addr = addr;
                self.last_sel = None;
                self.last_state = LastPinLookup::Miss;
                continue;
            }
            if let Some(verified) = self.registry.get_by_address(self.chain_id, addr) {
                self.record_hit(addr, verified, sel, hash);
            } else {
                cache.insert(addr, hash);
                self.last_addr = addr;
                self.last_sel = None;
                self.last_state = LastPinLookup::Miss;
            }
        }
    }
}

fn pin_registry_codehashes_inner(
    request: &mut LoweringRequest,
    registry: &hpm_registry::ContractRegistry,
    diamond_facets: &BTreeMap<Address, Vec<SealedDiamondFacetPin>>,
    mode: PinDiamondMode,
) -> Result<usize, LoweringError> {
    let chain_id = request.chain.chain_id();
    let mut collector = PinCollector::new(chain_id, registry);
    let _ = collector.visit_small(request.executor, None);
    let _ = collector.visit_small(request.target_address, None);
    if let Some(guard) = &request.post_condition_guard {
        let _ = collector.visit_small(guard.guard_address, guard.guard_call.selector);
    }
    for (idx, call) in request.calls.iter().enumerate() {
        if collector.visit_small(call.target, call.selector) {
            if let Some(rest) = request.calls.get(idx.saturating_add(1)..) {
                collector.visit_remaining_with_large_miss_cache(call.target, rest);
            }
            break;
        }
    }

    let mut hits = collector.hits;
    if hits.is_empty() {
        return Ok(0);
    }
    if hits.len() > 1 {
        hits.sort_unstable_by_key(|h| h.addr);
    }

    // Validate and build every sealed code pin in ascending address order before mutating
    // `request` so `FailClosed` errors leave `request` untouched and report the earliest address.
    let mut staged_pins: Vec<SealedCodePin> = Vec::with_capacity(hits.len());
    for hit in &mut hits {
        if hpm_registry::is_empty_or_zero_codehash(hit.verified.codehash) {
            continue;
        }
        if let Some(proxy) =
            build_sealed_proxy_expectation(hit.verified, diamond_facets.get(&hit.addr), mode)?
        {
            if hit.selectors.len() > 1 {
                hit.selectors.sort_unstable();
            }
            let invoked_selectors = if hit.selectors.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut hit.selectors).into_vec()
            };
            staged_pins.push(SealedCodePin {
                address: hit.addr,
                expected_runtime_codehash: hit.verified.codehash,
                invoked_selectors,
                proxy,
            });
        }
    }

    let mut bound = 0usize;
    for hit in &hits {
        if request
            .verified_codehashes
            .insert(hit.addr, hit.verified.codehash)
            .is_none()
        {
            bound = bound.saturating_add(1);
        }
        if let Some(impl_hash) = hit.verified.implementation_codehash {
            let impl_key = hit.verified.implementation.unwrap_or(hit.addr);
            let _ = request.verified_impl_codehashes.insert(impl_key, impl_hash);
        }
        if let (Some(beacon_addr), Some(beacon_hash)) =
            (hit.verified.beacon_address, hit.verified.beacon_codehash)
        {
            let _ = request
                .verified_impl_codehashes
                .insert(beacon_addr, beacon_hash);
        }
    }
    if !staged_pins.is_empty() {
        if request.sealed_code_pins.is_empty() {
            request.sealed_code_pins = staged_pins;
        } else {
            // `staged_pins` is strictly ascending by `address` because `hits` was sorted.
            request.sealed_code_pins.retain(|p| {
                staged_pins
                    .binary_search_by_key(&p.address, |pin| pin.address)
                    .is_err()
            });
            request.sealed_code_pins.extend(staged_pins);
        }
    }
    Ok(bound)
}

fn build_sealed_proxy_expectation(
    verified: &hpm_registry::VerifiedContract,
    diamond_facets: Option<&Vec<SealedDiamondFacetPin>>,
    mode: PinDiamondMode,
) -> Result<Option<SealedProxyExpectation>, LoweringError> {
    let require_impl = || -> Result<Option<B256>, LoweringError> {
        match verified.implementation_codehash {
            Some(hash) if !hpm_registry::is_empty_or_zero_codehash(hash) => Ok(Some(hash)),
            _ if mode == PinDiamondMode::FailClosed => Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "manifest proxy {} ({:?}) missing non-empty implementation_codehash",
                    verified.address, verified.proxy_kind
                ),
            }),
            _ => Ok(None),
        }
    };

    match verified.proxy_kind {
        ProxyKind::None => Ok(Some(SealedProxyExpectation::None)),
        ProxyKind::Eip1967 => Ok(require_impl()?.map(|hash| SealedProxyExpectation::Eip1967 {
            expected_impl_address: verified.implementation,
            expected_impl_codehash: hash,
        })),
        ProxyKind::Eip1967Beacon => {
            let Some(impl_hash) = require_impl()? else {
                return Ok(None);
            };
            match verified.validate_beacon_pin(verified.beacon_address, verified.beacon_codehash) {
                Ok(()) => Ok(Some(SealedProxyExpectation::Eip1967Beacon {
                    expected_beacon_address: verified.beacon_address,
                    expected_beacon_codehash: verified.beacon_codehash,
                    expected_impl_address: verified.implementation,
                    expected_impl_codehash: impl_hash,
                })),
                Err(err) if mode == PinDiamondMode::FailClosed => {
                    Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "FC-02 Beacon proxy {} requires pinned non-zero beacon_address and non-empty beacon_codehash: {err}",
                            verified.address
                        ),
                    })
                }
                Err(_) => Ok(None),
            }
        }
        ProxyKind::Eip1167Clone => {
            Ok(
                require_impl()?.map(|hash| SealedProxyExpectation::Eip1167Clone {
                    expected_impl_address: verified.implementation,
                    expected_impl_codehash: hash,
                }),
            )
        }
        ProxyKind::CompoundMTokenDelegator => {
            Ok(
                require_impl()?.map(|hash| SealedProxyExpectation::CompoundMTokenDelegator {
                    expected_impl_address: verified.implementation,
                    expected_impl_codehash: hash,
                }),
            )
        }
        ProxyKind::CompoundUnitroller => {
            Ok(
                require_impl()?.map(|hash| SealedProxyExpectation::CompoundUnitroller {
                    expected_impl_address: verified.implementation,
                    expected_impl_codehash: hash,
                }),
            )
        }
        ProxyKind::Eip2535Diamond => match diamond_facets {
            Some(facets) if !facets.is_empty() => {
                Ok(Some(SealedProxyExpectation::Eip2535Diamond {
                    selector_facets: facets.clone(),
                }))
            }
            _ if mode == PinDiamondMode::FailClosed => Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "EIP-2535 Diamond {} requires explicit pinned selector_facets (FC-02)",
                    verified.address
                ),
            }),
            _ => Ok(None),
        },
        // A schema-1.x sealed pin has no native-precompile expectation; refuse like a diamond
        // without facets rather than seal it as plain code.
        ProxyKind::NativePrecompile if mode == PinDiamondMode::FailClosed => {
            Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "native precompile {} has no schema-1.x sealed code pin (FC-02)",
                    verified.address
                ),
            })
        }
        ProxyKind::NativePrecompile => Ok(None),
    }
}

#[cfg(test)]
mod weiroll_envelope_parity_tests {
    use alloy_primitives::B256;
    use alloy_sol_types::SolCall;
    use bytes::Bytes;

    use super::{encode_weiroll_envelope, executeCall};

    #[test]
    fn single_alloc_weiroll_envelope_matches_sol_call() {
        let commands = vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)];
        let state = vec![
            Bytes::new(),
            Bytes::from_static(&[0xaa; 1]),
            Bytes::from_static(&[0xbb; 32]),
            Bytes::from_static(&[0xcc; 33]),
            Bytes::from_static(&[0xdd; 96]),
        ];
        let fast = encode_weiroll_envelope(&commands, &state);
        let sol = executeCall {
            commands,
            state: state
                .iter()
                .map(|slot| alloy_primitives::Bytes::from(slot.slice(..)))
                .collect(),
        }
        .abi_encode();
        assert_eq!(
            fast.as_ref(),
            sol.as_slice(),
            "single-alloc encode_weiroll_envelope must match executeCall::abi_encode"
        );
    }

    const fn test_guard_addr(tag: u8, id: u16) -> alloy_primitives::Address {
        let [hi, lo] = id.to_be_bytes();
        alloy_primitives::Address::new([
            tag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo,
        ])
    }

    fn build_mutable_transfer_call(
        token: alloy_primitives::Address,
        recipient: alloy_primitives::Address,
        min_val: alloy_primitives::U256,
        max_val: alloy_primitives::U256,
    ) -> crate::LoweringCall {
        use alloy_primitives::U256;

        use crate::{
            ArgMutability, CallArg, CallArgRole, CallFailureMode, CallKind,
            CallerContextRequirement, ERC20_TRANSFER_SELECTOR, LoweringCall, ReturnCaptureMode,
        };

        LoweringCall {
            target: token,
            selector: Some(ERC20_TRANSFER_SELECTOR),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::pinned_address(recipient, CallArgRole::Recipient),
                CallArg::u256(
                    U256::from(500u64),
                    CallArgRole::BoundedAmount,
                    ArgMutability::bounded(min_val, max_val),
                ),
            ],
            return_mode: ReturnCaptureMode::Discard,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        }
    }

    fn build_large_multicall3_mutable_fixture(
        count: usize,
    ) -> (crate::LoweringRequest, crate::PostConditionGuardSpec) {
        use std::collections::BTreeMap;

        use alloy_primitives::U256;
        use hpm_domain::{BlockRef, Chain, ExecutionTarget, ProgramId};

        use crate::{
            AtomicityRequirement, BalanceFloorCheck, CodehashCheck, GuardBoundTarget,
            LoweringRequest, MaxSpendCheck, MutableSlotGuardBinding, PostConditionBundle,
            build_post_condition_guard_spec,
        };

        let (sender, executor, recipient, guard_addr) = (
            test_guard_addr(0x01, 1),
            test_guard_addr(0x02, 1),
            test_guard_addr(0x03, 1),
            test_guard_addr(0x04, 1),
        );
        let (min_val, max_val) = (U256::from(100u64), U256::from(1_000u64));
        let mut calls = Vec::with_capacity(count);
        let mut max_spends = Vec::with_capacity(count);
        let mut balance_floors = Vec::with_capacity(count);
        let mut slot_bindings = Vec::with_capacity(count);

        for i in 0..count {
            let token = test_guard_addr(0x50, u16::try_from(i.saturating_add(1)).expect("id"));
            calls.push(build_mutable_transfer_call(
                token, recipient, min_val, max_val,
            ));
            max_spends.push(MaxSpendCheck {
                token,
                account: executor,
                preBalance: U256::from(10_000u64),
                maxSpend: max_val,
            });
            balance_floors.push(BalanceFloorCheck {
                token,
                account: recipient,
                minPostBal: min_val,
            });
            slot_bindings.push(MutableSlotGuardBinding {
                call_index: i,
                arg_index: 1,
                target: GuardBoundTarget::MaxSpend {
                    token,
                    account: executor,
                    max_bound: max_val,
                },
            });
        }

        let mut guard = build_post_condition_guard_spec(
            guard_addr,
            &PostConditionBundle {
                deadline: U256::from(1_800_000_000u64),
                codeChecks: vec![CodehashCheck {
                    target: test_guard_addr(0x50, 1),
                    expectedHash: B256::repeat_byte(0xAA),
                }],
                balanceFloors: balance_floors,
                maxSpends: max_spends,
                ..PostConditionBundle::default()
            },
        );
        guard.slot_bindings = slot_bindings;

        let req = LoweringRequest {
            bundle_id: 7,
            program_id: ProgramId(B256::repeat_byte(0xBB)),
            wave: 0,
            required_boundaries: Vec::new(),
            chain: Chain::EthereumMainnet,
            target: ExecutionTarget::Multicall3,
            sender,
            executor,
            target_address: executor,
            native_value: U256::ZERO,
            nonce: 1,
            max_fee_per_gas: 25_000_000_000,
            max_priority_fee_per_gas: 1_500_000_000,
            gas_limit: 10_000_000,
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
            sealed_code_pins: Vec::new(),
            mandate_hash: B256::repeat_byte(0xCC),
            expires_at_unix_secs: 1_800_000_000,
            atomicity: AtomicityRequirement::AtomicSingleTx,
            calls,
            post_condition_guard: Some(guard.clone()),
            makina: None,
        };
        (req, guard)
    }

    #[test]
    fn large_multicall3_mutable_guard_indexed_matches_direct_verification() {
        use alloy_primitives::U256;

        use crate::guard::{DecodedGuardIndex, DecodedGuardLookup};
        use crate::{
            GuardBoundTarget, GuardDecodeDepth, LoweringPolicy, MutableSlotGuardBinding,
            SafeErc20ReturnPolicy, SlotBindingLookup, VerifiedGuardDecoded, lower_bundle,
            validate_post_condition_guard_spec, verify_mutable_slot_binding,
        };

        let (req, guard) = build_large_multicall3_mutable_fixture(96);
        let policy = LoweringPolicy {
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            ..LoweringPolicy::default()
        };

        let sealed_with_bindings =
            lower_bundle(&req, &policy).expect("large bundle with slot_bindings must lower");
        let mut req_canonical = req.clone();
        if let Some(g) = req_canonical.post_condition_guard.as_mut() {
            g.slot_bindings.clear();
        }
        let sealed_canonical =
            lower_bundle(&req_canonical, &policy).expect("large canonical bundle must lower");
        assert_eq!(
            sealed_with_bindings.execution_id, sealed_canonical.execution_id,
            "execution_id must be byte-identical"
        );
        assert_eq!(
            sealed_with_bindings.encoded_envelope, sealed_canonical.encoded_envelope,
            "encoded_envelope must be byte-identical"
        );

        let mut dup_guard = guard;
        dup_guard.slot_bindings.insert(
            0,
            MutableSlotGuardBinding {
                call_index: 50,
                arg_index: 1,
                target: GuardBoundTarget::MaxSpend {
                    token: test_guard_addr(0x50, 999),
                    account: req.executor,
                    max_bound: U256::from(1_000u64),
                },
            },
        );
        let (decoded_guard, _) =
            validate_post_condition_guard_spec(&dup_guard, GuardDecodeDepth::FullDetails)
                .expect("guard spec decodes");
        let decoded = match decoded_guard {
            VerifiedGuardDecoded::FullDetails(details) => Some(details),
            VerifiedGuardDecoded::SummaryOnly(_) => None,
        }
        .expect("FullDetails decode depth must return full decoded guard details");
        let direct_slots = SlotBindingLookup::Direct(&dup_guard.slot_bindings);
        let indexed_slots = SlotBindingLookup::adaptive(&dup_guard.slot_bindings);
        let direct_guard = DecodedGuardLookup::Direct(decoded.as_ref());
        let indexed_guard = DecodedGuardLookup::Indexed(Box::new(DecodedGuardIndex::from_details(
            decoded.as_ref(),
        )));

        for (call_idx, call) in req.calls.iter().enumerate() {
            let direct_res = verify_mutable_slot_binding(
                &req,
                &policy,
                &direct_slots,
                &direct_guard,
                call_idx,
                1,
                call,
                U256::from(100u64),
                U256::from(1_000u64),
            );
            let indexed_res = verify_mutable_slot_binding(
                &req,
                &policy,
                &indexed_slots,
                &indexed_guard,
                call_idx,
                1,
                call,
                U256::from(100u64),
                U256::from(1_000u64),
            );
            assert_eq!(
                indexed_res, direct_res,
                "indexed vs direct guard verification diverged at call #{call_idx}"
            );
            if call_idx == 50 {
                assert!(
                    indexed_res.is_err(),
                    "duplicate slot_binding must preserve first-match refusal at call #50"
                );
            } else {
                assert!(
                    indexed_res.is_ok(),
                    "valid call #{call_idx} must pass both indexed and direct verification"
                );
            }
        }
    }

    fn build_large_pin_test_registry() -> hpm_registry::ContractRegistry {
        use std::collections::BTreeMap;

        use hpm_registry::manifest::DeploymentStatus;
        use hpm_registry::{ContractEntry, ContractRegistry, ManifestFile, ProxyKind};

        let mut contracts = Vec::with_capacity(140);
        let abi_sha = format!("{:x}", B256::repeat_byte(0x11));
        for i in 1..=140u16 {
            let addr = test_guard_addr(0x60, i);
            let proxy_kind = if i == 10 || i == 135 {
                ProxyKind::Eip2535Diamond
            } else {
                ProxyKind::None
            };
            contracts.push(ContractEntry {
                id: format!("test_contract_{i}"),
                protocol: "test".to_owned(),
                version: "v1".to_owned(),
                tier: 1,
                archetype: "ExecutionBatcher".to_owned(),
                chain_id: 1,
                chain_name: "ethereum".to_owned(),
                address: addr.to_checksum(None),
                abi_path: "abis/standards/ERC20.json".to_owned(),
                abi_sha256: abi_sha.clone(),
                abi_entries: 0,
                abi_source: "test".to_owned(),
                codehash: format!(
                    "{:#x}",
                    B256::repeat_byte(u8::try_from((i % 250) + 1).expect("nz"))
                ),
                proxy_kind,
                implementation: None,
                implementation_codehash: None,
                beacon_address: None,
                beacon_codehash: None,
                verified_at_block: 22_000_000,
                verified_rpc: "test".to_owned(),
                source_repo: "test".to_owned(),
                status: DeploymentStatus::default(),
                deployment: None,
                first_block: None,
            });
        }
        let manifest = ManifestFile {
            schema_version: "1.0.0".to_owned(),
            hash_algorithm: "sha256".to_owned(),
            codehash_algorithm: "keccak256".to_owned(),
            verification_policy: "test".to_owned(),
            verified_blocks: BTreeMap::from([("1".to_owned(), 22_000_000)]),
            standards: Vec::new(),
            contracts,
        };
        let manifest_json = serde_json::to_string(&manifest).expect("serialize test manifest");
        let abis = BTreeMap::from([("abis/standards/ERC20.json".to_owned(), "[]".to_owned())]);
        ContractRegistry::from_in_memory_lazy(&manifest_json, abis)
            .expect("in-memory registry must construct")
    }

    #[test]
    fn pin_registry_codehashes_matches_reference_across_hit_miss_and_strict_paths() {
        use std::collections::BTreeMap;

        use alloy_primitives::Address;
        use hpm_execution_ir::SealedDiamondFacetPin;

        // Exercises Inline (<=4), Stack (5..=128), and Heap (>128) hit indices plus
        // LargePinMissCache (>4 misses) and strict FailClosed earliest-address error ordering.
        let registry = build_large_pin_test_registry();

        let (mut req, _) = build_large_multicall3_mutable_fixture(1);
        req.calls.clear();
        let sels = [
            crate::ERC20_TRANSFER_SELECTOR,
            crate::ERC20_APPROVE_SELECTOR,
            crate::ERC20_TRANSFER_FROM_SELECTOR,
            [0xaa, 0xbb, 0xcc, 0xdd],
            [0x11, 0x22, 0x33, 0x44],
        ];
        // Add 20 distinct unpinned targets (spilling LargePinMissCache) interleaved with all 140
        // manifest contracts (including consecutive MRU repeats and >4 distinct selectors).
        for i in 0..20u16 {
            let unpinned = test_guard_addr(0x90, i + 1);
            let mut c = build_mutable_transfer_call(
                unpinned,
                test_guard_addr(0x03, 1),
                alloy_primitives::U256::from(1u64),
                alloy_primitives::U256::from(10u64),
            );
            c.selector = sels.get(usize::from(i) % sels.len()).copied();
            req.calls.push(c.clone());
            req.calls.push(c);
        }
        for i in (1..=140u16).rev() {
            let addr = test_guard_addr(0x60, i);
            for (k, &sel) in sels.iter().enumerate() {
                if i == 1 || k < 2 {
                    let mut c = build_mutable_transfer_call(
                        addr,
                        test_guard_addr(0x03, 1),
                        alloy_primitives::U256::from(1u64),
                        alloy_primitives::U256::from(10u64),
                    );
                    c.selector = Some(sel);
                    req.calls.push(c.clone());
                    if k == 0 {
                        req.calls.push(c); // consecutive identical (target, selector)
                    }
                }
            }
        }

        // FailClosed must reject the earliest failing proxy (i == 10, not i == 135) with ZERO mutation.
        let empty_facets: BTreeMap<Address, Vec<SealedDiamondFacetPin>> = BTreeMap::new();
        let err = crate::pin_registry_codehashes_strict(&mut req, &registry, &empty_facets)
            .expect_err("missing impl codehash on proxy must fail closed");
        let err_msg = err.to_string();
        assert!(
            err_msg.contains(&test_guard_addr(0x60, 10).to_string()),
            "expected earliest proxy address (id=10) in error, got: {err_msg}"
        );
        assert_eq!(req.verified_codehashes.len(), 0);
        assert_eq!(req.sealed_code_pins.len(), 0);

        // SkipMissing mode pins all 140 codehashes and 138 non-proxy SealedCodePins sorted by address.
        let bound = crate::pin_registry_codehashes(&mut req, &registry);
        assert_eq!(bound, 140);
        assert_eq!(req.verified_codehashes.len(), 140);
        assert_eq!(req.sealed_code_pins.len(), 138);
        assert!(
            req.sealed_code_pins
                .windows(2)
                .all(|w| matches!(w, [a, b] if a.address < b.address)),
            "sealed_code_pins must be strictly ascending by address"
        );
        let pin_1 = req
            .sealed_code_pins
            .first()
            .expect("first pin must be contract #1");
        let mut expected_sels = sels.to_vec();
        expected_sels.sort_unstable();
        assert_eq!(pin_1.invoked_selectors, expected_sels);

        // Idempotent re-pinning replaces existing entries without duplicating them and returns 0 new.
        let bound_again = crate::pin_registry_codehashes(&mut req, &registry);
        assert_eq!(bound_again, 0);
        assert_eq!(req.sealed_code_pins.len(), 138);
    }
}

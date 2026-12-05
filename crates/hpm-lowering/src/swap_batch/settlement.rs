//! Transaction settlement for routed swaps. Every backend consumes the same venue and funding
//! information. Atomic backends check wallet balances relative to in-transaction snapshots.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::{DiagCode, ExecutionTarget, MakinaDialect};

use super::{
    EncodedSwapBatch, LegFundingMode, SwapBatchError, SwapBatchLeg, SwapBatchPlan,
    SwapIntermediateCheck, SwapOutputFloor, SwapVenueEncoding, ValidatedBatchLedger, b256_address,
    build_call, build_erc20_approve_call, build_erc20_transfer_call,
    build_erc20_transfer_from_call, collect_exact_approvals, emit_leg_funding_calls,
    encode_address_array_tail, encode_route_plan_calls, encode_swap_leg_call, erc20_addr,
    estimate_lowering_call_calldata_len, index_erc20_approvals, index_permit2_approvals,
    pinned_dynamic_tail, static_word, validate_plan_invariants,
};
use crate::guard::{
    SnapshotBalanceDeltaCheck, SnapshotMaxSpendCheck, SnapshotPostConditionBundle,
    ZeroAllowanceCheck, assertSnapshotBalanceDeltasCall, assertSnapshotPostConditionsCall,
    snapshotBalancesCall,
};
use crate::makina::{abi_padded_len, caliber_instruction_abi_size, require_makina_authorization};
use crate::spec::{
    CallArg, CallArgRole, CallKind, LoweringCall, LoweringPolicy, LoweringRequest, MakinaContext,
    MakinaDispatchSpec, MakinaInstructionMetadata, PostConditionGuardSpec, ReturnCaptureMode,
    ReturnDataShape, default_policy,
};
use crate::weiroll::estimate_weiroll_program_shape;
use crate::{
    ERC20_APPROVE_SELECTOR, LoweringError, MULTICALL3_ADDRESS, PERMIT2_APPROVE_SELECTOR,
    SealedBundle, WeirollDialect, lower_bundle, lower_bundle_inner,
};

sol! {
    function balanceOf(address owner) external view returns (uint256);
    function sub(uint256 left, uint256 right) external pure returns (uint256);
}

impl From<SwapBatchError> for LoweringError {
    fn from(error: SwapBatchError) -> Self {
        Self::InvalidCallSpec(error.to_string())
    }
}

/// How the executor can capture a swap's settled output.
#[expect(
    clippy::exhaustive_enums,
    reason = "word return or checked wallet balance"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapOutputCapture {
    /// The venue returns a single uint256 with the output amount.
    Uint256,
    /// Measure the recipient's actual ERC-20 balance increase.
    BalanceDelta,
}

impl SwapVenueEncoding {
    /// Returns the output capture method for the selected wire ABI.
    #[must_use]
    pub const fn output_capture(self) -> SwapOutputCapture {
        use super::ShiftedWireKind;
        match self {
            Self::UniV3 { .. }
            | Self::AeroCl { .. }
            | Self::AlgebraV3 { .. }
            | Self::BalancerV2Vault { .. }
            | Self::Balancer { .. }
            | Self::Erc4626 { .. }
            | Self::LiquidityBook { .. }
            | Self::LiquidityBookV20 { .. }
            | Self::MaverickV1 { .. }
            | Self::MaverickV2 { .. }
            | Self::KyberElastic { .. }
            | Self::WooFiRouter { .. }
            | Self::ShiftedDirect {
                wire_kind: ShiftedWireKind::SmarDex | ShiftedWireKind::BancorV3,
                ..
            } => SwapOutputCapture::Uint256,
            Self::CurveLiquidity { abi, .. } if abi.has_receiver() => SwapOutputCapture::Uint256,
            _ => SwapOutputCapture::BalanceDelta,
        }
    }
}

/// Guard and optional balance-delta computation used by routed VM programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapVmConfig {
    /// Verified HPM postcondition guard with the transient snapshot ABI.
    pub guard: Address,
    /// Optional verified pure uint256 subtraction contract exposing `sub(uint256,uint256)`.
    /// A checked subtraction allows a balance-delta producer to pass its realized amount to a hop.
    pub delta_math: Option<Address>,
}

/// Ordered VM calls and their terminal assertion, suitable for computing a Makina leaf.
#[derive(Debug, PartialEq, Eq)]
pub struct RoutedSwapProgram {
    /// Calls including the mandatory terminal guard as the last entry.
    pub calls: Vec<LoweringCall>,
    /// Terminal guard for the canonical commitment.
    pub guard: PostConditionGuardSpec,
}

/// Backend whose transaction envelope is being estimated.
#[expect(
    clippy::exhaustive_enums,
    reason = "concrete supported routed lowering backends"
)]
#[derive(Clone, Copy, Debug)]
pub enum SwapBatchBackend<'a> {
    /// Holder-originated raw transactions.
    DirectHolder,
    /// Multicall ABI on a verified private executor.
    PrivateExecutor {
        /// Verified HPM postcondition guard.
        guard: Address,
    },
    /// Weiroll `execute` transaction.
    Weiroll(SwapVmConfig),
    /// Authorized Medici, Caliber, or `MakinaX` transaction.
    Makina {
        /// Routed VM configuration.
        config: SwapVmConfig,
        /// Active root, instruction metadata, and proof.
        context: &'a MakinaContext,
    },
}

/// Size and shape of an exact routed transaction envelope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapBatchEnvelopeEstimate {
    /// Number of outer transactions.
    pub tx_count: usize,
    /// Number of ERC-20 approve calls, including resets.
    pub approval_call_count: usize,
    /// Number of Permit2 approve calls.
    pub permit2_call_count: usize,
    /// Sum of outer transaction calldata sizes.
    pub total_calldata_bytes: usize,
    /// Whether the entire plan fits into one transaction.
    pub atomic_singleton_eligible: bool,
}

/// Computes exact envelope counts and byte size using closed-form ABI sizing over the same route
/// preparation as sealing (zero envelope buffer materialization and zero Merkle hashing).
///
/// # Errors
///
/// Rejects invalid plans, incompatible backends, state slot overflow, and invalid Makina contexts.
pub fn estimate_swap_batch_envelope(
    plan: &SwapBatchPlan<'_>,
    backend: SwapBatchBackend<'_>,
) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
    let policy = default_policy();
    let (calls, outer_size) = match backend {
        SwapBatchBackend::DirectHolder => (prepare_direct(plan)?, None),
        SwapBatchBackend::PrivateExecutor { guard } => {
            let program = prepare_private(plan, guard)?;
            let calls = program.calls;
            let any_value = calls.iter().any(|c| !c.native_value.is_zero());
            let per_call_fixed = if any_value { 160usize } else { 128usize };
            // 4B selector + 32B array offset + 32B array len + N*32B element offsets
            let mut size = 68usize.saturating_add(calls.len().saturating_mul(32));
            for call in &calls {
                let data_len = estimate_lowering_call_calldata_len(call)?;
                size = size
                    .saturating_add(per_call_fixed)
                    .saturating_add(abi_padded_len(data_len));
            }
            (calls, Some(size))
        }
        SwapBatchBackend::Weiroll(config) => {
            let program = prepare_vm_swap_batch(plan, config)?;
            let shape = estimate_weiroll_program_shape(
                &program.calls,
                WeirollDialect::EnsoPinnedVm,
                policy,
            )?;
            // 4B selector + 64B offsets + 32B cmds len + cmds*32 + 32B state len + state*32 + tails
            let size = 132usize
                .saturating_add(
                    shape
                        .commands_len
                        .saturating_add(shape.state_len)
                        .saturating_mul(32),
                )
                .saturating_add(shape.state_tail_bytes);
            (program.calls, Some(size))
        }
        SwapBatchBackend::Makina { config, context } => {
            if context.expected_root.is_zero() {
                return Err(LoweringError::MakinaAuthorizationMissing {
                    code: DiagCode::E5015,
                });
            }
            validate_makina_context(plan, context, policy)?;
            let program = prepare_vm_swap_batch(plan, config)?;
            let shape = estimate_weiroll_program_shape(
                &program.calls,
                WeirollDialect::MakinaVerifiedVm,
                policy,
            )?;
            let size = estimate_makina_envelope_len(context, shape)?;
            (program.calls, Some(size))
        }
    };
    let mut estimate = SwapBatchEnvelopeEstimate {
        tx_count: outer_size.map_or(calls.len(), |_| 1),
        total_calldata_bytes: outer_size.unwrap_or_default(),
        ..SwapBatchEnvelopeEstimate::default()
    };
    estimate.atomic_singleton_eligible = estimate.tx_count == 1;
    for call in &calls {
        match call.selector {
            Some(ERC20_APPROVE_SELECTOR) => {
                estimate.approval_call_count = estimate.approval_call_count.saturating_add(1);
            }
            Some(PERMIT2_APPROVE_SELECTOR) => {
                estimate.permit2_call_count = estimate.permit2_call_count.saturating_add(1);
            }
            _ => {}
        }
        if outer_size.is_none() {
            estimate.total_calldata_bytes = estimate
                .total_calldata_bytes
                .saturating_add(estimate_lowering_call_calldata_len(call)?);
        }
    }
    Ok(estimate)
}

fn estimate_makina_envelope_len(
    context: &MakinaContext,
    shape: crate::weiroll::WeirollProgramShape,
) -> Result<usize, LoweringError> {
    match &context.metadata {
        MakinaInstructionMetadata::MediciV1 => {
            // 4B selector + 128B head + 3*32B array lens + (cmds + state + proof)*32B + state tails
            Ok(228usize
                .saturating_add(
                    shape
                        .commands_len
                        .saturating_add(shape.state_len)
                        .saturating_add(context.merkle_proof.len())
                        .saturating_mul(32),
                )
                .saturating_add(shape.state_tail_bytes))
        }
        MakinaInstructionMetadata::MakinaCoreV2 {
            instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
            ..
        }
        | MakinaInstructionMetadata::MakinaX {
            instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
            ..
        } => {
            if dispatch.expected_instruction_type() != *instruction_type {
                return Err(LoweringError::InvalidCallSpec(format!(
                    "Makina instruction_type {instruction_type:?} does not match dispatch {:?}",
                    dispatch.expected_instruction_type()
                )));
            }
            let primary_size = caliber_instruction_abi_size(
                affected_tokens.len(),
                position_tokens.len(),
                shape.commands_len,
                shape.state_len,
                shape.state_tail_bytes,
                context.merkle_proof.len(),
            );
            match dispatch {
                MakinaDispatchSpec::AccountForPosition => Ok(36usize.saturating_add(primary_size)),
                MakinaDispatchSpec::ManagePosition { paired_accounting } => {
                    let acct_size = paired_accounting.as_ref().map_or_else(
                        || caliber_instruction_abi_size(0, 0, 0, 0, 0, 0),
                        |paired| {
                            let paired_state_tail = paired.state.iter().fold(0usize, |acc, slot| {
                                acc.saturating_add(32)
                                    .saturating_add(abi_padded_len(slot.len()))
                            });
                            caliber_instruction_abi_size(
                                paired.affected_tokens.len(),
                                paired.position_tokens.len(),
                                paired.commands.len(),
                                paired.state.len(),
                                paired_state_tail,
                                paired.merkle_proof.len(),
                            )
                        },
                    );
                    Ok(68usize
                        .saturating_add(primary_size)
                        .saturating_add(acct_size))
                }
                MakinaDispatchSpec::Harvest { swap_orders } => {
                    if swap_orders.iter().any(|order| {
                        !order.input_amount.is_zero() && order.min_output_amount.is_zero()
                    }) {
                        return Err(LoweringError::PolicyViolation {
                            code: DiagCode::E5005,
                            detail: String::from(
                                "Makina Harvest swap order with nonzero input requires a positive min_output_amount floor",
                            ),
                        });
                    }
                    let orders_tails = swap_orders.iter().fold(0usize, |acc, order| {
                        acc.saturating_add(224)
                            .saturating_add(abi_padded_len(order.data.len()))
                    });
                    let orders_size = 32usize
                        .saturating_add(swap_orders.len().saturating_mul(32))
                        .saturating_add(orders_tails);
                    Ok(68usize
                        .saturating_add(primary_size)
                        .saturating_add(orders_size))
                }
                MakinaDispatchSpec::ManageFlashLoan { .. } => Err(LoweringError::InvalidCallSpec(
                    "manageFlashLoan cannot be dispatched as a standalone top-level transaction; invoke it inside an active flash-loan callback initiated by managePosition (M1)"
                        .to_owned(),
                )),
            }
        }
    }
}

/// Seals holder-originated transactions including all funding calls.
///
/// # Errors
///
/// Rejects a different sender/holder, an invalid plan, or any route needing an atomic guard.
pub fn lower_swap_batch_to_holder(
    plan: &SwapBatchPlan<'_>,
    mut request: LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    validate_request(plan, &request, ExecutionTarget::RawCalldata)?;
    if request.sender != plan.holder {
        return Err(invalid("a direct swap must be sent by the holder"));
    }
    request.calls = prepare_direct(plan)?;
    lower_bundle(&request, policy)
}

fn prepare_direct(plan: &SwapBatchPlan<'_>) -> Result<Vec<LoweringCall>, LoweringError> {
    if plan.executor != plan.holder {
        return Err(invalid("a direct swap must execute as the holder"));
    }
    let encoded = encode_route_plan_calls(plan)?;
    if encoded.requires_output_floor_guard() {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::RawCalldata,
            capability: "ATOMIC_POSTCONDITION_GUARD",
            detail: "the route requires an atomic output guard".to_owned(),
        });
    }
    Ok(encoded.into_calls())
}

/// Seals a routed Multicall ABI transaction on a private, holder-authorized executor.
///
/// # Errors
///
/// Rejects unverified execution/guard addresses, invalid funding, or an invalid route.
pub fn lower_swap_batch_to_multicall(
    plan: &SwapBatchPlan<'_>,
    guard: Address,
    request: LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    validate_request(plan, &request, ExecutionTarget::Multicall3)?;
    require_pin(&request, plan.executor, "private executor")?;
    require_pin(&request, guard, "postcondition guard")?;
    let program = prepare_private(plan, guard)?;
    seal_program(request, policy, program, false)
}

/// Seals a routed program for the pinned Weiroll VM.
///
/// # Errors
///
/// Rejects unverified execution/guard addresses, invalid routing, or excess state slots.
pub fn lower_swap_batch_to_weiroll(
    plan: &SwapBatchPlan<'_>,
    config: SwapVmConfig,
    request: LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    validate_request(plan, &request, ExecutionTarget::Weiroll)?;
    validate_vm_pins(&request, config)?;
    let program = prepare_vm_swap_batch(plan, config)?;
    seal_program(request, policy, program, true)
}

/// Seals a routed program for a Medici, Caliber, or `MakinaX` executor under its active root.
///
/// # Errors
///
/// Rejects missing authorization, mismatched proofs, invalid wiring, or unverified executors.
pub fn lower_swap_batch_to_makina(
    plan: &SwapBatchPlan<'_>,
    config: SwapVmConfig,
    request: LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    let ExecutionTarget::Makina { dialect } = request.target else {
        return Err(invalid("expected a Makina execution target"));
    };
    let context = require_makina_authorization(&request)?;
    validate_request(plan, &request, ExecutionTarget::Makina { dialect })?;
    validate_makina_context(plan, context, policy)?;
    if let MakinaInstructionMetadata::MakinaX { module_address, .. } = &context.metadata
        && *module_address != request.target_address
    {
        return Err(invalid(
            "MakinaX module does not match the transaction target",
        ));
    }
    validate_vm_pins(&request, config)?;
    let program = prepare_vm_swap_batch(plan, config)?;
    seal_program(request, policy, program, true)
}

/// Seals routed swaps between the prefix and suffix of one ordered bundle.
///
/// Ordinary calls retain their order. Each routed trade settles and checks its balances before
/// the next trade begins. VM register references are relocated to the combined call list.
///
/// # Errors
///
/// Rejects unsupported ordinary-call wiring, inconsistent routes, and invalid backend context.
#[expect(
    clippy::too_many_lines,
    reason = "orders prefix, routed swap plans, suffix, and mandatory terminal guard in one pass"
)]
pub fn lower_ordered_swap_batches(
    plans: &[SwapBatchPlan<'_>],
    config: Option<SwapVmConfig>,
    mut request: LoweringRequest,
    prefix_len: usize,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    if plans.is_empty() || prefix_len > request.calls.len() {
        return Err(invalid("missing routed settlement or invalid call order"));
    }
    if crate::weiroll::bundle_uses_unpinned_or_runtime_numeric_slots(&request.calls)
        || request.calls.iter().flat_map(|call| &call.args).any(|arg| {
            matches!(
                arg,
                CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. }
            )
        })
    {
        return Err(invalid(
            "ordinary calls around routed swaps require pinned arguments",
        ));
    }
    let mut calls = std::mem::take(&mut request.calls);
    let suffix = calls.split_off(prefix_len);
    let native_value = std::mem::take(&mut request.native_value);
    for plan in plans {
        validate_request(plan, &request, request.target)?;
    }
    request.native_value = native_value;

    if request.target == ExecutionTarget::RawCalldata {
        for plan in plans {
            if request.sender != plan.holder {
                return Err(invalid("a direct swap must be sent by the holder"));
            }
            calls.extend(prepare_direct(plan)?);
        }
        calls.extend(suffix);
        request.calls = calls;
        return lower_bundle(&request, policy);
    }

    let config = config.ok_or_else(|| invalid("atomic route requires a verified guard"))?;
    let vm = request.target != ExecutionTarget::Multicall3;
    if vm {
        validate_vm_pins(&request, config)?;
    } else {
        require_pin(&request, request.executor, "private executor")?;
        require_pin(&request, config.guard, "postcondition guard")?;
    }
    let caller_guard = request.post_condition_guard.take();
    let suffix_mutates_state = suffix
        .iter()
        .any(|call| call.call_kind != CallKind::StaticCall);
    if !suffix.is_empty() && suffix_mutates_state && caller_guard.is_none() {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: String::from(
                "ordered atomic swap bundle with state-mutating suffix calls requires an explicit post_condition_guard covering post-suffix state",
            ),
        });
    }
    let mut terminal_guard = None;
    for (position, plan) in plans.iter().enumerate() {
        if matches!(request.target, ExecutionTarget::Makina { .. }) {
            let context = require_makina_authorization(&request)?;
            validate_makina_context(plan, context, policy)?;
            if let MakinaInstructionMetadata::MakinaX { module_address, .. } = &context.metadata
                && *module_address != request.target_address
            {
                return Err(invalid(
                    "MakinaX module does not match the transaction target",
                ));
            }
        }
        let mut program = if vm {
            prepare_vm_swap_batch(plan, config)?
        } else {
            prepare_private(plan, config.guard)?
        };
        for call in &mut program.calls {
            for arg in &mut call.args {
                if let CallArg::RuntimeReturn {
                    from_call_index, ..
                } = arg
                {
                    *from_call_index = from_call_index
                        .checked_add(calls.len())
                        .ok_or_else(|| invalid("route VM register index overflow"))?;
                }
            }
        }
        let last = position.saturating_add(1) == plans.len();
        if last {
            if let Some(guard) = caller_guard.as_ref() {
                // Keep each swap plan's intermediate guard before the suffix; the caller-supplied
                // post-suffix guard seals the end of the bundle after `suffix`.
                let _ = guard;
            } else {
                if !suffix.is_empty() && program.calls.last() == Some(&program.guard.guard_call) {
                    // Read-only suffix: relocate the terminal swap guard to the end once instead
                    // of running a duplicate guard both before and after `suffix`.
                    let _ = program.calls.pop();
                }
                terminal_guard = Some(program.guard);
            }
        }
        calls.extend(program.calls);
    }
    if caller_guard.is_some() {
        terminal_guard = caller_guard;
    }
    calls.extend(suffix);
    request.calls = calls;
    request.post_condition_guard = terminal_guard;
    lower_bundle_inner(&request, policy, vm)
}

fn validate_makina_context(
    plan: &SwapBatchPlan<'_>,
    context: &MakinaContext,
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    let (position_id, dispatch, needs_accounting) = match &context.metadata {
        MakinaInstructionMetadata::MediciV1 => return Ok(()),
        MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            dispatch,
            ..
        } => (*position_id, dispatch, true),
        MakinaInstructionMetadata::MakinaX {
            safe_account,
            position_id,
            dispatch,
            ..
        } => {
            if *safe_account != plan.executor {
                return Err(invalid("MakinaX Safe does not match the route executor"));
            }
            (*position_id, dispatch, false)
        }
    };
    match dispatch {
        MakinaDispatchSpec::ManagePosition { paired_accounting } => {
            if position_id.is_zero() {
                return Err(invalid("Makina management requires a nonzero position id"));
            }
            if let Some(paired) = paired_accounting {
                crate::validate_weiroll_program(&paired.commands, &paired.state, policy)?;
                let mut commands = paired.commands.iter().copied();
                while let Some(word) = commands.next() {
                    let decoded = crate::decode_weiroll_command_word(word);
                    if decoded.call_kind != CallKind::StaticCall {
                        return Err(invalid("routed Makina accounting must be read-only"));
                    }
                    if decoded.is_extended() {
                        commands.next();
                    }
                }
            } else if needs_accounting {
                return Err(LoweringError::MakinaAuthorizationMissing {
                    code: DiagCode::E5015,
                });
            }
        }
        // Harvest's auxiliary orders execute after the route's terminal guard on chain.
        MakinaDispatchSpec::Harvest { swap_orders } if swap_orders.is_empty() => {}
        _ => {
            return Err(invalid(
                "Makina routes require management or harvest with all swaps inside the verified program",
            ));
        }
    }
    Ok(())
}

fn validate_request(
    plan: &SwapBatchPlan<'_>,
    request: &LoweringRequest,
    target: ExecutionTarget,
) -> Result<(), LoweringError> {
    if request.target != target
        || request.chain != plan.chain
        || request.block_ref.chain != plan.chain
        || request.executor != plan.executor
        || !request.native_value.is_zero()
        || plan.deadline == 0
        || request.expires_at_unix_secs != plan.deadline
        || !request.calls.is_empty()
        || request.post_condition_guard.is_some()
    {
        return Err(invalid(
            "route and lowering request disagree on execution or settlement",
        ));
    }
    let has_distinct_module = matches!(
        target,
        ExecutionTarget::Makina {
            dialect: MakinaDialect::MakinaX
        }
    );
    if request.target_address == MULTICALL3_ADDRESS
        || request.target_address.is_zero()
        || (!has_distinct_module && request.target_address != plan.executor)
    {
        return Err(invalid(
            "route execution must target the authorized private account",
        ));
    }
    Ok(())
}

fn require_pin(
    request: &LoweringRequest,
    address: Address,
    role: &str,
) -> Result<(), LoweringError> {
    use alloy_primitives::KECCAK256_EMPTY;
    if address.is_zero()
        || address == MULTICALL3_ADDRESS
        || (!request
            .verified_codehashes
            .get(&address)
            .is_some_and(|hash| !hash.is_zero() && *hash != KECCAK256_EMPTY)
            && !request.sealed_code_pins.iter().any(|pin| {
                pin.address == address
                    && !pin.expected_runtime_codehash.is_zero()
                    && pin.expected_runtime_codehash != KECCAK256_EMPTY
            }))
    {
        return Err(invalid(&format!(
            "route {role} requires verified deployed code at {address}"
        )));
    }
    Ok(())
}

fn validate_vm_pins(request: &LoweringRequest, config: SwapVmConfig) -> Result<(), LoweringError> {
    require_pin(request, request.target_address, "entrypoint")?;
    require_pin(request, request.executor, "executor")?;
    require_pin(request, config.guard, "postcondition guard")?;
    if let Some(math) = config.delta_math {
        require_pin(request, math, "balance-delta math")?;
    }
    Ok(())
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "tracks whether the compiler authored all runtime slots"
)]
fn seal_program(
    mut request: LoweringRequest,
    policy: &LoweringPolicy,
    program: RoutedSwapProgram,
    generated_wiring: bool,
) -> Result<SealedBundle, LoweringError> {
    request.calls = program.calls;
    request.post_condition_guard = Some(program.guard);
    lower_bundle_inner(&request, policy, generated_wiring)
}

fn prepare_private(
    plan: &SwapBatchPlan<'_>,
    guard: Address,
) -> Result<RoutedSwapProgram, LoweringError> {
    validate_guard(guard)?;
    let encoded = encode_route_plan_calls(plan)?;
    let EncodedSwapBatch::PrivateExecutorBatch {
        calls,
        output_floors,
        intermediate_checks,
        ..
    } = encoded
    else {
        return Err(invalid(
            "private Multicall settlement requires a distinct executor",
        ));
    };
    let extra_calls = calls
        .len()
        .saturating_add(intermediate_checks.len().saturating_mul(2))
        .saturating_add(1);
    let (mut routed, mut terminal) = start_atomic_program(
        plan,
        guard,
        &output_floors,
        Some(plan.executor),
        extra_calls,
    )?;
    // Only leg-local captures are re-used here. They never become cumulative terminal floors.
    let mut checks = intermediate_checks.into_iter().peekable();
    for (index, call) in calls.into_iter().enumerate() {
        let boundary = checks.next_if(|check| check.call_index == index);
        if let Some(check) = boundary {
            routed.push(snapshot(
                guard,
                check.recipient,
                &[erc20_addr(check.token, index)?],
            ));
        }
        routed.push(call);
        if let Some(check) = boundary {
            routed.push(assert_leg_delta(guard, check)?);
        }
    }
    // A private batch must not consume executor inventory to make up a deficient holder transfer.
    // For intermediate outputs this follows from each venue min-out or its leg-local check.
    let root = erc20_addr(plan.token_in, 0)?;
    terminal
        .snapshotBalanceDeltas
        .push(delta(root, plan.executor, U256::ZERO));
    Ok(finish_program(routed, guard, &terminal))
}

/// Builds the exact routed VM commands' inputs, including guard and all funding calls. To derive
/// a Makina leaf, compile these calls using `WeirollDialect::MakinaVerifiedVm`.
///
/// # Errors
///
/// Rejects invalid routes or unsafe addresses. Compiling the calls checks VM slot capacity.
#[expect(
    clippy::too_many_lines,
    reason = "walks the route once and emits ordered dependent calls"
)]
pub fn prepare_vm_swap_batch(
    plan: &SwapBatchPlan<'_>,
    config: SwapVmConfig,
) -> Result<RoutedSwapProgram, LoweringError> {
    validate_guard(config.guard)?;
    if let Some(math) = config.delta_math {
        validate_guard(math)?;
    }
    let ledger = validate_plan_invariants(plan)?;
    let terminal_amount = plan
        .legs
        .iter()
        .filter(|leg| leg.token_out == plan.token_out)
        .try_fold(U256::ZERO, |sum, leg| sum.checked_add(leg.min_amount_out))
        .ok_or_else(|| invalid("terminal minimum output overflow"))?;
    let holder_floor = SwapOutputFloor {
        recipient: plan.holder,
        token: plan.token_out,
        min_amount_out: terminal_amount,
        requires_external_guard: true,
    };
    let (mut calls, mut terminal) =
        start_atomic_program(plan, config.guard, &[holder_floor], None, 0)?;
    let root = erc20_addr(plan.token_in, 0)?;
    let mut piped_outputs = BTreeSet::new();
    for (index, leg) in plan.legs.iter().enumerate() {
        if leg.token_out != plan.token_out
            && (leg.venue.output_capture() == SwapOutputCapture::Uint256
                || config.delta_math.is_some())
            && can_pipe(plan, index, leg, config.delta_math)?
        {
            piped_outputs.insert(erc20_addr(leg.token_out, index)?);
        }
    }
    // Terminal snapshot checks must bind to the batch-start state. Leg-local captures can
    // overwrite transient slots only for assets without a terminal snapshot check.
    let mut executor_tokens: Vec<_> = piped_outputs.iter().copied().collect();
    if plan.holder != plan.executor {
        executor_tokens.push(root);
    }
    if !executor_tokens.is_empty() {
        calls.push(snapshot(config.guard, plan.executor, &executor_tokens));
        terminal.snapshotBalanceDeltas.extend(
            executor_tokens
                .into_iter()
                .map(|token| delta(token, plan.executor, U256::ZERO)),
        );
    }
    if plan.holder != plan.executor {
        calls.push(build_erc20_transfer_from_call(
            root,
            plan.holder,
            plan.executor,
            plan.total_amount_in,
        ));
    }

    let (approvals, permit2) =
        collect_exact_approvals(plan.chain, plan.legs, plan.deadline, plan.zero_reset_tokens)?;
    let approval_map = index_erc20_approvals(&approvals);
    let permit2_map = index_permit2_approvals(&permit2);
    let mut emitted_erc20 = BTreeSet::new();
    let mut emitted_permit2 = BTreeSet::new();
    let mut selectors = BTreeMap::new();
    let mut dynamic_amounts = BTreeMap::new();

    for (index, leg) in plan.legs.iter().enumerate() {
        let input = erc20_addr(leg.token_in, index)?;
        let output = erc20_addr(leg.token_out, index)?;
        let is_terminal = leg.token_out == plan.token_out;
        let forward =
            is_terminal && plan.executor != plan.holder && !leg.venue.supports_explicit_recipient();
        let recipient = if is_terminal && !forward {
            plan.holder
        } else {
            plan.executor
        };
        let mut swap = encode_swap_leg_call(index, leg, recipient, plan.executor, plan.deadline)?;
        let source = dynamic_amounts.remove(&input);
        let spender = leg.venue.approval_spender(leg.pool_address);
        if let Some(source) = source {
            replace_amount(&mut swap, source)?;
            if leg.venue.funding_mode() == LegFundingMode::ApproveSpender {
                let key = (input, spender);
                let approval = approval_map
                    .get(&key)
                    .ok_or_else(|| invalid("missing runtime hop allowance"))?;
                if approval.requires_zero_reset {
                    calls.push(build_erc20_approve_call(input, spender, U256::ZERO));
                }
                let math = config
                    .delta_math
                    .ok_or_else(|| invalid("dynamic allowance requires checked math"))?;
                calls.push(checked_sub(
                    math,
                    static_word(
                        super::b256_u256(U256::MAX.saturating_sub(U256::from(1u8))),
                        CallArgRole::BoundedAmount,
                    ),
                    runtime_amount(source),
                    ReturnCaptureMode::Discard,
                ));
                let mut allowance = build_erc20_approve_call(input, spender, U256::ZERO);
                replace_amount(&mut allowance, source)?;
                calls.push(allowance);
                terminal.zeroAllowances.push(ZeroAllowanceCheck {
                    token: input,
                    owner: plan.executor,
                    spender,
                });
            }
        } else {
            emit_leg_funding_calls(
                leg,
                input,
                swap.target,
                &approval_map,
                &permit2_map,
                &mut emitted_erc20,
                &mut emitted_permit2,
                &mut selectors,
                &mut calls,
            );
        }

        let capture_hop = piped_outputs.contains(&output);
        let local_check = (!is_terminal && leg.venue.requires_external_output_guard()) || forward;
        if local_check && !capture_hop {
            calls.push(snapshot(config.guard, recipient, &[output]));
        }
        let delta_math = config.delta_math.filter(|_| {
            (capture_hop && leg.venue.output_capture() == SwapOutputCapture::BalanceDelta)
                || forward
        });
        let pre_balance = delta_math.map(|_| push_balance_read(&mut calls, output, recipient));
        if capture_hop && delta_math.is_none() {
            swap.return_mode = ReturnCaptureMode::FixedWord;
        }
        let swap_index = calls.len();
        calls.push(swap);
        if local_check {
            calls.push(assert_leg_delta(
                config.guard,
                SwapIntermediateCheck {
                    call_index: swap_index,
                    recipient,
                    token: leg.token_out,
                    min_amount_out: leg.min_amount_out,
                },
            )?);
        }
        let amount = if let Some((math, before)) = delta_math.zip(pre_balance) {
            let after = push_balance_read(&mut calls, output, recipient);
            let index = calls.len();
            calls.push(checked_sub(
                math,
                runtime_amount(after),
                runtime_amount(before),
                ReturnCaptureMode::FixedWord,
            ));
            index
        } else {
            swap_index
        };
        if capture_hop {
            dynamic_amounts.insert(output, amount);
        }
        if forward {
            let mut transfer = build_erc20_transfer_call(output, plan.holder, leg.min_amount_out);
            if delta_math.is_some() {
                replace_amount(&mut transfer, amount)?;
            }
            calls.push(transfer);
            calls.push(assert_leg_delta(
                config.guard,
                SwapIntermediateCheck {
                    call_index: swap_index,
                    recipient,
                    token: leg.token_out,
                    min_amount_out: U256::ZERO,
                },
            )?);
        }
        if source.is_some() && leg.venue.funding_mode() == LegFundingMode::ApproveSpender {
            calls.push(build_erc20_approve_call(input, spender, U256::ZERO));
        }
    }

    sweep_static_residuals(plan, &ledger, &mut calls);
    Ok(finish_program(calls, config.guard, &terminal))
}

fn can_pipe(
    plan: &SwapBatchPlan<'_>,
    producer: usize,
    leg: &SwapBatchLeg,
    math: Option<Address>,
) -> Result<bool, LoweringError> {
    if plan
        .legs
        .iter()
        .filter(|other| other.token_out == leg.token_out)
        .count()
        != 1
    {
        return Ok(false);
    }
    let mut consumers = plan
        .legs
        .iter()
        .enumerate()
        .filter(|(_, other)| other.token_in == leg.token_out);
    let Some((index, next)) = consumers.next() else {
        return Ok(false);
    };
    if consumers.next().is_some() || index <= producer || next.amount_in != leg.min_amount_out
        || (next.venue.funding_mode() == LegFundingMode::ApproveSpender && math.is_none())
        || !matches!(next.venue.funding_mode(), LegFundingMode::ApproveSpender | LegFundingMode::BurnFromCaller)
        // Ambient and Carbon encode narrow amounts or nested settlement fields.
        || matches!(next.venue, SwapVenueEncoding::AmbientCroc { .. }
            | SwapVenueEncoding::ShiftedDirect { wire_kind: super::ShiftedWireKind::Carbon { .. }, .. }
            | SwapVenueEncoding::EkuboCore { .. })
    {
        return Ok(false);
    }
    let call = encode_swap_leg_call(index, next, plan.executor, plan.executor, plan.deadline)?;
    Ok(call.args.iter().filter(|arg| is_amount(arg)).count() == 1)
}

fn sweep_static_residuals(
    plan: &SwapBatchPlan<'_>,
    ledger: &ValidatedBatchLedger,
    calls: &mut Vec<LoweringCall>,
) {
    if plan.executor != plan.holder {
        for (&token, &amount) in &ledger.remaining_intermediate {
            if !amount.is_zero() {
                calls.push(build_erc20_transfer_call(token, plan.holder, amount));
            }
        }
    }
}

const fn is_amount(arg: &CallArg) -> bool {
    matches!(
        arg,
        CallArg::StaticWord {
            role: CallArgRole::BoundedAmount,
            ..
        }
    )
}

const fn runtime_amount(from_call_index: usize) -> CallArg {
    CallArg::RuntimeReturn {
        from_call_index,
        shape: ReturnDataShape::Fixed32,
        role: CallArgRole::BoundedAmount,
    }
}

fn replace_amount(call: &mut LoweringCall, source: usize) -> Result<(), LoweringError> {
    let arg = call
        .args
        .iter_mut()
        .find(|arg| is_amount(arg))
        .ok_or_else(|| invalid("dynamic amount has no writable ABI field"))?;
    *arg = runtime_amount(source);
    Ok(())
}

fn checked_sub(
    target: Address,
    left: CallArg,
    right: CallArg,
    capture: ReturnCaptureMode,
) -> LoweringCall {
    let mut call = build_call(target, subCall::SELECTOR, vec![left, right]);
    call.call_kind = CallKind::StaticCall;
    call.return_mode = capture;
    call
}

fn push_balance_read(calls: &mut Vec<LoweringCall>, token: Address, account: Address) -> usize {
    let mut call = build_call(
        token,
        balanceOfCall::SELECTOR,
        vec![static_word(
            b256_address(account),
            CallArgRole::TargetAddress,
        )],
    );
    call.call_kind = CallKind::StaticCall;
    call.return_mode = ReturnCaptureMode::FixedWord;
    let index = calls.len();
    calls.push(call);
    index
}

fn validate_guard(address: Address) -> Result<(), LoweringError> {
    if address.is_zero() || address == MULTICALL3_ADDRESS {
        return Err(invalid(
            "route guard and helper addresses must be nonzero and private-batch compatible",
        ));
    }
    Ok(())
}

fn invalid(detail: &str) -> LoweringError {
    LoweringError::InvalidCallSpec(detail.to_owned())
}

fn start_atomic_program(
    plan: &SwapBatchPlan<'_>,
    guard: Address,
    floors: &[SwapOutputFloor],
    leading_root_snapshot_account: Option<Address>,
    extra_call_cap: usize,
) -> Result<(Vec<LoweringCall>, SnapshotPostConditionBundle), LoweringError> {
    if plan.deadline == 0 || plan.total_amount_in == U256::MAX {
        return Err(invalid(
            "atomic swap requires a bounded spend and a positive deadline",
        ));
    }
    let root = erc20_addr(plan.token_in, 0)?;
    let cap = 1usize
        .saturating_add(usize::from(leading_root_snapshot_account.is_some()))
        .saturating_add(floors.len())
        .saturating_add(extra_call_cap);
    let mut calls = Vec::with_capacity(cap);
    if let Some(account) = leading_root_snapshot_account {
        calls.push(snapshot(guard, account, &[root]));
    }
    calls.push(snapshot(guard, plan.holder, &[root]));
    let mut terminal = SnapshotPostConditionBundle {
        deadline: U256::from(plan.deadline),
        snapshotMaxSpends: vec![SnapshotMaxSpendCheck {
            token: root,
            account: plan.holder,
            maxSpend: plan.total_amount_in,
        }],
        ..SnapshotPostConditionBundle::default()
    };
    for floor in floors {
        let token = erc20_addr(floor.token, 0)?;
        calls.push(snapshot(guard, floor.recipient, &[token]));
        terminal
            .snapshotBalanceDeltas
            .push(delta(token, floor.recipient, floor.min_amount_out));
    }
    Ok((calls, terminal))
}

fn snapshot(guard: Address, account: Address, tokens: &[Address]) -> LoweringCall {
    build_call(
        guard,
        snapshotBalancesCall::SELECTOR,
        vec![
            static_word(b256_address(account), CallArgRole::TargetAddress),
            pinned_dynamic_tail(
                encode_address_array_tail(tokens),
                CallArgRole::GenericStaticWord,
            ),
        ],
    )
}

const fn delta(token: Address, account: Address, minimum: U256) -> SnapshotBalanceDeltaCheck {
    SnapshotBalanceDeltaCheck {
        token,
        account,
        minIncrease: minimum,
        maxDecrease: U256::ZERO,
    }
}

fn assert_leg_delta(
    guard: Address,
    check: SwapIntermediateCheck,
) -> Result<LoweringCall, LoweringError> {
    let token = erc20_addr(check.token, check.call_index)?;
    let data = assertSnapshotBalanceDeltasCall {
        checks: vec![delta(token, check.recipient, check.min_amount_out)],
    }
    .abi_encode();
    Ok(guard_assertion(
        guard,
        assertSnapshotBalanceDeltasCall::SELECTOR,
        &data,
    ))
}

fn guard_assertion(guard: Address, selector: [u8; 4], data: &[u8]) -> LoweringCall {
    let tail = data.get(36..).map_or_default(Bytes::copy_from_slice);
    let mut call = build_call(
        guard,
        selector,
        vec![pinned_dynamic_tail(tail, CallArgRole::GenericStaticWord)],
    );
    call.call_kind = CallKind::StaticCall;
    call
}

fn finish_program(
    mut calls: Vec<LoweringCall>,
    address: Address,
    terminal: &SnapshotPostConditionBundle,
) -> RoutedSwapProgram {
    let min_output_check_count = u32::try_from(
        terminal
            .snapshotMaxSpends
            .len()
            .saturating_add(terminal.snapshotBalanceDeltas.len()),
    )
    .unwrap_or(u32::MAX);
    let tail = Bytes::from(terminal.abi_encode_params());
    let build_guard_call = |data: Bytes| {
        let mut call = build_call(
            address,
            assertSnapshotPostConditionsCall::SELECTOR,
            vec![pinned_dynamic_tail(data, CallArgRole::GenericStaticWord)],
        );
        call.call_kind = CallKind::StaticCall;
        call
    };
    let guard_call = build_guard_call(tail.slice(..));
    calls.push(build_guard_call(tail));
    RoutedSwapProgram {
        calls,
        guard: PostConditionGuardSpec {
            guard_address: address,
            guard_call,
            min_output_check_count,
            health_check_count: 0,
            codehash_pin_count: 0,
            slot_bindings: Vec::new(),
        },
    }
}

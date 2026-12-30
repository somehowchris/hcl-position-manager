//! Transaction settlement for routed swaps. Every backend consumes the same venue and funding
//! information. Atomic backends check wallet balances relative to in-transaction snapshots.

use std::hash::BuildHasherDefault;

use alloy_primitives::{Address, U256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::{Chain, DiagCode, ExecutionTarget, MakinaDialect};
use smallvec::SmallVec;

use super::{
    ApprovalEmissionState, CurveLiquidityAbi, CurveSelectorKind, EncodedSwapBatch, FastAddrMap,
    FastApprovalTotals, IntermediateBalances, LegFundingMode, MAINNET_USDT_ADDRESS,
    ShiftedWireKind, SwapBatchError, SwapBatchPlan, SwapIntermediateCheck, SwapOutputFloor,
    SwapVenueEncoding, ValidatedBatchLedger, accumulate_erc20_approval, addr_tail_u64,
    b256_address, build_call, build_erc20_approve_call, build_erc20_transfer_call,
    build_erc20_transfer_from_call, collect_exact_approvals, encode_address_array_tail,
    encode_route_plan_calls, encode_swap_leg_call, erc20_addr, estimate_swap_batch_plan_shape,
    pinned_dynamic_tail, reject_public_multicall3_approval, static_word, validate_leg_basics,
    validate_permit2_bounds, validate_plan_header, validate_plan_invariants,
    validate_venue_and_calldata_len, write_abi_u64, write_abi_zero,
};
use crate::guard::{
    SnapshotBalanceDeltaCheck, SnapshotMaxSpendCheck, SnapshotPostConditionBundle,
    ZeroAllowanceCheck, assertSnapshotBalanceDeltasCall, assertSnapshotPostConditionsCall,
    snapshotBalancesCall,
};
use crate::makina::{
    abi_padded_len, require_makina_authorization, verify_makina_program_and_estimate_len,
    write_abi_address, write_abi_usize,
};
use crate::spec::{
    CallArg, CallArgRole, CallKind, CallList, LoweringCall, LoweringPolicy, LoweringRequest,
    MakinaContext, MakinaDispatchSpec, MakinaInstructionMetadata, PostConditionGuardSpec,
    ReturnCaptureMode, ReturnDataShape, default_policy,
};
use crate::weiroll::{WEIROLL_MAX_STATE_SLOTS, estimate_weiroll_program_shape};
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

const ERC20_APPROVE_CALLDATA_LEN: usize = 68;
const PERMIT2_APPROVE_CALLDATA_LEN: usize = 132;
const ERC20_APPROVE_PADDED_LEN: usize = 96;
const ERC20_TRANSFER_PADDED_LEN: usize = 96;
const ERC20_TRANSFER_FROM_PADDED_LEN: usize = 128;
const PERMIT2_APPROVE_PADDED_LEN: usize = 160;
const SINGLE_TOKEN_SNAPSHOT_PADDED_LEN: usize = 160;
const ASSERT_LEG_DELTA_PADDED_LEN: usize = 224;
const PRIVATE_TERMINAL_GUARD_PADDED_LEN: usize = 1088;

fn estimate_private_executor_envelope(
    plan: &SwapBatchPlan<'_>,
    guard: Address,
) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
    validate_guard(guard)?;
    if plan.executor == plan.holder {
        return Err(invalid(
            "private Multicall settlement requires a distinct executor",
        ));
    }
    let est = estimate_swap_batch_plan_shape(plan, true)?;
    if plan.deadline == 0 || plan.total_amount_in == U256::MAX {
        return Err(invalid(
            "atomic swap requires a bounded spend and a positive deadline",
        ));
    }
    let total_calls = 5usize
        .saturating_add(est.approval_call_count)
        .saturating_add(est.permit2_call_count)
        .saturating_add(plan.legs.len())
        .saturating_add(est.local_boundary_count.saturating_mul(2))
        .saturating_add(est.settle_transfer_count)
        .saturating_add(est.residual_sweep_count);
    let padded_payload = SINGLE_TOKEN_SNAPSHOT_PADDED_LEN
        .saturating_mul(3usize.saturating_add(est.local_boundary_count))
        .saturating_add(ASSERT_LEG_DELTA_PADDED_LEN.saturating_mul(est.local_boundary_count))
        .saturating_add(ERC20_TRANSFER_FROM_PADDED_LEN)
        .saturating_add(ERC20_APPROVE_PADDED_LEN.saturating_mul(est.approval_call_count))
        .saturating_add(PERMIT2_APPROVE_PADDED_LEN.saturating_mul(est.permit2_call_count))
        .saturating_add(
            ERC20_TRANSFER_PADDED_LEN.saturating_mul(
                est.settle_transfer_count
                    .saturating_add(est.residual_sweep_count),
            ),
        )
        .saturating_add(est.multicall_padded_swap_bytes)
        .saturating_add(PRIVATE_TERMINAL_GUARD_PADDED_LEN);
    Ok(SwapBatchEnvelopeEstimate {
        tx_count: 1,
        approval_call_count: est.approval_call_count,
        permit2_call_count: est.permit2_call_count,
        total_calldata_bytes: 68usize
            .saturating_add(total_calls.saturating_mul(160))
            .saturating_add(padded_payload),
        atomic_singleton_eligible: true,
    })
}

/// Computes exact envelope counts and byte size over the same preparation and authorization as
/// sealing.
///
/// Uses a single-pass fused closed-form estimator with zero call/ABI materialization for
/// `DirectHolder` and `PrivateExecutor`, closed-form Weiroll ABI sizing for `Weiroll`, and full
/// Makina Weiroll `FC-03` + Merkle root verification for `Makina`.
///
/// # Errors
///
/// Rejects invalid plans, incompatible backends, state slot overflow, and unauthorized or
/// invalid Makina contexts and Merkle proofs.
pub fn estimate_swap_batch_envelope(
    plan: &SwapBatchPlan<'_>,
    backend: SwapBatchBackend<'_>,
) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
    match backend {
        SwapBatchBackend::DirectHolder => {
            if plan.executor != plan.holder {
                return Err(invalid("a direct swap must execute as the holder"));
            }
            let est = estimate_swap_batch_plan_shape(plan, false)?;
            if est.requires_output_floor_guard {
                return Err(LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    target: ExecutionTarget::RawCalldata,
                    capability: "ATOMIC_POSTCONDITION_GUARD",
                    detail: "the route requires an atomic output guard".to_owned(),
                });
            }
            let tx_count = est
                .approval_call_count
                .saturating_add(est.permit2_call_count)
                .saturating_add(plan.legs.len());
            let total_calldata_bytes = est
                .approval_call_count
                .saturating_mul(ERC20_APPROVE_CALLDATA_LEN)
                .saturating_add(
                    est.permit2_call_count
                        .saturating_mul(PERMIT2_APPROVE_CALLDATA_LEN),
                )
                .saturating_add(est.direct_swap_calldata_bytes);
            return Ok(SwapBatchEnvelopeEstimate {
                tx_count,
                approval_call_count: est.approval_call_count,
                permit2_call_count: est.permit2_call_count,
                total_calldata_bytes,
                atomic_singleton_eligible: tx_count == 1,
            });
        }
        SwapBatchBackend::PrivateExecutor { guard } => {
            return estimate_private_executor_envelope(plan, guard);
        }
        SwapBatchBackend::Weiroll(config) => {
            return estimate_weiroll_swap_batch_envelope(plan, config);
        }
        SwapBatchBackend::Makina { .. } => {}
    }

    let policy = default_policy();
    let (calls, outer_size) = match backend {
        SwapBatchBackend::Makina { config, context } => {
            if context.expected_root.is_zero() {
                return Err(LoweringError::MakinaAuthorizationMissing {
                    code: DiagCode::E5015,
                });
            }
            validate_makina_context(plan.executor, context, policy)?;
            let program = prepare_vm_swap_batch(plan, config)?;
            let size = verify_makina_program_and_estimate_len(
                CallList::from_slice(&program.calls),
                context,
                policy,
            )?;
            (program.calls, size)
        }
        SwapBatchBackend::DirectHolder
        | SwapBatchBackend::PrivateExecutor { .. }
        | SwapBatchBackend::Weiroll(_) => {
            return Err(invalid("unreachable swap batch backend"));
        }
    };
    let mut approval_call_count: usize = 0;
    let mut permit2_call_count: usize = 0;
    for call in &calls {
        match call.selector {
            Some(ERC20_APPROVE_SELECTOR) => {
                approval_call_count = approval_call_count.saturating_add(1);
            }
            Some(PERMIT2_APPROVE_SELECTOR) => {
                permit2_call_count = permit2_call_count.saturating_add(1);
            }
            _ => {}
        }
    }
    Ok(SwapBatchEnvelopeEstimate {
        tx_count: 1,
        approval_call_count,
        permit2_call_count,
        total_calldata_bytes: outer_size,
        atomic_singleton_eligible: true,
    })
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
    validate_makina_context(plan.executor, context, policy)?;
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
    if matches!(request.target, ExecutionTarget::Makina { .. }) {
        let context = require_makina_authorization(&request)?;
        // `validate_request` already verified `plan.executor == request.executor` for every plan,
        // so validating the Makina context and paired accounting once before the loop is exact.
        validate_makina_context(request.executor, context, policy)?;
        if let MakinaInstructionMetadata::MakinaX { module_address, .. } = &context.metadata
            && *module_address != request.target_address
        {
            return Err(invalid(
                "MakinaX module does not match the transaction target",
            ));
        }
    }
    let mut terminal_guard = None;
    for (position, plan) in plans.iter().enumerate() {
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
    executor: Address,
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
            if *safe_account != executor {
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
        1,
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
    let root = erc20_addr(plan.token_in, 0)?;
    let has_distinct_executor = plan.holder != plan.executor;
    let pipe_plan = plan_runtime_pipes(plan, config.delta_math, has_distinct_executor)?;
    let piped_count = pipe_plan.piped_tokens.len();
    let executor_tokens_len = piped_count.saturating_add(usize::from(has_distinct_executor));
    let extra_call_cap = plan
        .legs
        .len()
        .saturating_mul(2)
        .saturating_add(piped_count.saturating_mul(4))
        .saturating_add(4);
    let (mut calls, mut terminal) = start_atomic_program(
        plan,
        config.guard,
        &[holder_floor],
        None,
        extra_call_cap,
        executor_tokens_len,
    )?;
    if piped_count > 0 {
        terminal.zeroAllowances.reserve(piped_count);
    }
    // Terminal snapshot checks must bind to the batch-start state. Leg-local captures can
    // overwrite transient slots only for assets without a terminal snapshot check.
    let mut executor_tokens = pipe_plan.piped_tokens;
    if has_distinct_executor {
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
    if has_distinct_executor {
        calls.push(build_erc20_transfer_from_call(
            root,
            plan.holder,
            plan.executor,
            plan.total_amount_in,
        ));
    }

    let (approvals, permit2) =
        collect_exact_approvals(plan.chain, plan.legs, plan.deadline, plan.zero_reset_tokens)?;
    let mut approval_state = ApprovalEmissionState::new(&approvals, &permit2);
    let mut consumer_source: SmallVec<[Option<usize>; 16]> =
        SmallVec::with_capacity(plan.legs.len());
    consumer_source.resize(plan.legs.len(), None);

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
        let source = consumer_source.get(index).copied().flatten();
        let spender = leg.venue.approval_spender(leg.pool_address);
        if let Some(source) = source {
            replace_amount(&mut swap, source)?;
            if leg.venue.funding_mode() == LegFundingMode::ApproveSpender {
                let (_, approval) = approval_state
                    .find_erc20(input, spender)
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
            approval_state.emit_leg_funding_calls(leg, input, swap.target, None, &mut calls);
        }

        let target_consumer = pipe_plan.pipe_to_consumer.get(index).copied().flatten();
        let capture_hop = target_consumer.is_some();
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
        if let Some(consumer_idx) = target_consumer
            && let Some(slot) = consumer_source.get_mut(consumer_idx)
        {
            *slot = Some(amount);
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

#[derive(Clone, Copy)]
enum PipeEndpoint {
    None,
    One(usize),
    Many,
}

impl PipeEndpoint {
    const fn record(&mut self, index: usize) {
        *self = match *self {
            Self::None => Self::One(index),
            Self::One(_) | Self::Many => Self::Many,
        };
    }
}

#[derive(Clone, Copy)]
struct TokenPipeSlot {
    producer: PipeEndpoint,
    consumer: PipeEndpoint,
}

impl TokenPipeSlot {
    const EMPTY: Self = Self {
        producer: PipeEndpoint::None,
        consumer: PipeEndpoint::None,
    };
}

struct RuntimePipePlan {
    pipe_to_consumer: SmallVec<[Option<usize>; 16]>,
    piped_tokens: Vec<Address>,
}

#[derive(Clone, Copy)]
enum PipeDirection {
    Producer,
    Consumer,
}

fn record_small_pipe_endpoint(
    slots: &mut SmallVec<[(Address, TokenPipeSlot); 16]>,
    token: Address,
    index: usize,
    dir: PipeDirection,
) {
    let apply = |slot: &mut TokenPipeSlot| match dir {
        PipeDirection::Producer => slot.producer.record(index),
        PipeDirection::Consumer => slot.consumer.record(index),
    };
    // Chains most commonly reference the immediately preceding token, so check the tail first.
    if let Some((last_addr, last_slot)) = slots.last_mut()
        && *last_addr == token
    {
        apply(last_slot);
        return;
    }
    if let Some((_, existing)) = slots.iter_mut().find(|(addr, _)| *addr == token) {
        apply(existing);
        return;
    }
    let mut slot = TokenPipeSlot::EMPTY;
    apply(&mut slot);
    slots.push((token, slot));
}

fn eligible_pipe_pair(
    plan: &SwapBatchPlan<'_>,
    math: Option<Address>,
    slot: TokenPipeSlot,
) -> Option<(usize, usize)> {
    let (PipeEndpoint::One(producer), PipeEndpoint::One(consumer)) = (slot.producer, slot.consumer)
    else {
        return None;
    };
    if consumer <= producer {
        return None;
    }
    let (prod_leg, cons_leg) = (plan.legs.get(producer)?, plan.legs.get(consumer)?);
    if (prod_leg.venue.output_capture() != SwapOutputCapture::Uint256 && math.is_none())
        || cons_leg.amount_in != prod_leg.min_amount_out
        || !cons_leg.venue.supports_runtime_piped_amount()
        || (cons_leg.venue.funding_mode() == LegFundingMode::ApproveSpender && math.is_none())
    {
        return None;
    }
    Some((producer, consumer))
}

fn evaluate_pipe_pair(
    plan: &SwapBatchPlan<'_>,
    math: Option<Address>,
    token: Address,
    slot: TokenPipeSlot,
    pipe_to_consumer: &mut SmallVec<[Option<usize>; 16]>,
    piped_tokens: &mut Vec<Address>,
) {
    if let Some((producer, consumer)) = eligible_pipe_pair(plan, math, slot) {
        if let Some(entry) = pipe_to_consumer.get_mut(producer) {
            *entry = Some(consumer);
        }
        piped_tokens.push(token);
    }
}

/// Plans all eligible single-producer -> single-consumer intermediate runtime amount pipes in a
/// single O(N) pass without throwaway calldata encoding.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "single flag reserves one extra slot for the root token snapshot"
)]
fn plan_runtime_pipes(
    plan: &SwapBatchPlan<'_>,
    math: Option<Address>,
    reserve_root_slot: bool,
) -> Result<RuntimePipePlan, LoweringError> {
    let n = plan.legs.len();
    let mut pipe_to_consumer: SmallVec<[Option<usize>; 16]> = SmallVec::with_capacity(n);
    pipe_to_consumer.resize(n, None);
    if n < 2 {
        return Ok(RuntimePipePlan {
            pipe_to_consumer,
            piped_tokens: Vec::with_capacity(usize::from(reserve_root_slot)),
        });
    }

    let mut piped_tokens = Vec::new();
    if n <= 16 {
        let mut slots: SmallVec<[(Address, TokenPipeSlot); 16]> = SmallVec::new();
        for (index, leg) in plan.legs.iter().enumerate() {
            if leg.token_in != plan.token_in {
                let in_addr = erc20_addr(leg.token_in, index)?;
                record_small_pipe_endpoint(&mut slots, in_addr, index, PipeDirection::Consumer);
            }
            if leg.token_out != plan.token_out {
                let out_addr = erc20_addr(leg.token_out, index)?;
                record_small_pipe_endpoint(&mut slots, out_addr, index, PipeDirection::Producer);
            }
        }
        piped_tokens.reserve(slots.len().saturating_add(usize::from(reserve_root_slot)));
        for (token, slot) in slots {
            evaluate_pipe_pair(
                plan,
                math,
                token,
                slot,
                &mut pipe_to_consumer,
                &mut piped_tokens,
            );
        }
    } else {
        let mut slots: FastAddrMap<Address, TokenPipeSlot> =
            FastAddrMap::with_capacity_and_hasher(n, BuildHasherDefault::default());
        for (index, leg) in plan.legs.iter().enumerate() {
            if leg.token_in != plan.token_in {
                let in_addr = erc20_addr(leg.token_in, index)?;
                slots
                    .entry(in_addr)
                    .or_insert(TokenPipeSlot::EMPTY)
                    .consumer
                    .record(index);
            }
            if leg.token_out != plan.token_out {
                let out_addr = erc20_addr(leg.token_out, index)?;
                slots
                    .entry(out_addr)
                    .or_insert(TokenPipeSlot::EMPTY)
                    .producer
                    .record(index);
            }
        }
        piped_tokens.reserve(slots.len().saturating_add(usize::from(reserve_root_slot)));
        for (token, slot) in slots {
            evaluate_pipe_pair(
                plan,
                math,
                token,
                slot,
                &mut pipe_to_consumer,
                &mut piped_tokens,
            );
        }
    }

    if piped_tokens.len() > 1 {
        piped_tokens.sort_unstable();
    }
    Ok(RuntimePipePlan {
        pipe_to_consumer,
        piped_tokens,
    })
}

fn sweep_static_residuals(
    plan: &SwapBatchPlan<'_>,
    ledger: &ValidatedBatchLedger,
    calls: &mut Vec<LoweringCall>,
) {
    if plan.executor != plan.holder {
        ledger.for_each_remaining(|token, amount| {
            calls.push(build_erc20_transfer_call(token, plan.holder, amount));
        });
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
    extra_delta_cap: usize,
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
        snapshotBalanceDeltas: Vec::with_capacity(floors.len().saturating_add(extra_delta_cap)),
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
    // Single-buffer ABI encoding of 1-element `SnapshotBalanceDeltaCheck[]` dynamic tail
    // (5 words = 160 bytes): len=1, token, account, minIncrease, maxDecrease=0.
    let mut tail = Vec::with_capacity(160);
    write_abi_u64(&mut tail, 1);
    write_abi_address(&mut tail, token);
    write_abi_address(&mut tail, check.recipient);
    tail.extend_from_slice(&check.min_amount_out.to_be_bytes::<32>());
    write_abi_zero(&mut tail);
    let mut call = build_call(
        guard,
        assertSnapshotBalanceDeltasCall::SELECTOR,
        vec![pinned_dynamic_tail(
            Bytes::from(tail),
            CallArgRole::GenericStaticWord,
        )],
    );
    call.call_kind = CallKind::StaticCall;
    Ok(call)
}

/// Closed-form Weiroll `(arg_desc_count, state_tail_bytes)` for every [`SwapVenueEncoding`]
/// variant (exact match to [`encode_swap_leg_call`] + `estimate_weiroll_program_shape`).
#[inline]
fn weiroll_venue_call_shape(venue: &SwapVenueEncoding) -> (usize, usize) {
    match venue {
        SwapVenueEncoding::UniV2 { .. }
        | SwapVenueEncoding::ShiftedDirect {
            wire_kind: ShiftedWireKind::SmarDex | ShiftedWireKind::Carbon { .. },
            ..
        } => (5, 384),
        SwapVenueEncoding::AeroV2 { .. } => (5, 448),
        SwapVenueEncoding::UniV3 {
            has_deadline: true, ..
        }
        | SwapVenueEncoding::AeroCl { .. }
        | SwapVenueEncoding::Balancer { .. }
        | SwapVenueEncoding::MaverickV1 { .. }
        | SwapVenueEncoding::KyberElastic { .. } => (8, 512),
        SwapVenueEncoding::UniV3 {
            has_deadline: false,
            ..
        }
        | SwapVenueEncoding::AlgebraV3 { .. } => (7, 448),
        SwapVenueEncoding::CurveNg { .. }
        | SwapVenueEncoding::MaverickV2 { .. }
        | SwapVenueEncoding::ShiftedDirect {
            wire_kind: ShiftedWireKind::CowAmm,
            ..
        }
        | SwapVenueEncoding::CurveExchange {
            selector_kind: CurveSelectorKind::NgReceiver | CurveSelectorKind::CryptoReceiver,
            ..
        } => (5, 320),
        SwapVenueEncoding::CurveExchange { .. }
        | SwapVenueEncoding::FluidDex { .. }
        | SwapVenueEncoding::Pendle { sy_to_pt: true, .. } => (4, 256),
        SwapVenueEncoding::Erc4626 { is_deposit: true }
        | SwapVenueEncoding::ConvexSidechainBooster { .. }
        | SwapVenueEncoding::ConvexCrvDepositor { .. }
        | SwapVenueEncoding::ConvexBooster {
            is_deposit: false, ..
        } => (2, 128),
        SwapVenueEncoding::Erc4626 { is_deposit: false }
        | SwapVenueEncoding::ConvexBooster {
            is_deposit: true, ..
        } => (3, 192),
        SwapVenueEncoding::Pendle {
            sy_to_pt: false, ..
        } => (5, 544),
        SwapVenueEncoding::UniV4 { .. } => (3, 1184),
        SwapVenueEncoding::PancakeInfinityCl { .. }
        | SwapVenueEncoding::PancakeInfinityBin { .. } => (3, 1216),
        SwapVenueEncoding::AeroMetaRouter { .. } => (3, 608),
        SwapVenueEncoding::BalancerV2Vault { .. } => (7, 640),
        SwapVenueEncoding::LiquidityBook { .. } => (5, 608),
        SwapVenueEncoding::AmbientCroc { .. } => (2, 448),
        SwapVenueEncoding::EkuboCore { .. } => (9, 576),
        SwapVenueEncoding::DodoProxy { .. } | SwapVenueEncoding::DodoProxyWithFunding { .. } => {
            (8, 544)
        }
        SwapVenueEncoding::WooFiRouter { .. }
        | SwapVenueEncoding::ShiftedDirect {
            wire_kind: ShiftedWireKind::BancorV3,
            ..
        } => (6, 384),
        SwapVenueEncoding::ShiftedDirect {
            wire_kind: ShiftedWireKind::KyberDmm,
            ..
        }
        | SwapVenueEncoding::LiquidityBookV20 { .. } => (6, 480),
        SwapVenueEncoding::CamelotV2 { .. } => (6, 448),
        SwapVenueEncoding::CurveLiquidity {
            abi,
            coin_count,
            is_deposit,
            ..
        } => {
            let extra = usize::from(matches!(abi, CurveLiquidityAbi::TricryptoNgWeth))
                .saturating_add(usize::from(abi.has_receiver()));
            if !*is_deposit {
                let n = 3usize.saturating_add(extra);
                (n, n.saturating_mul(64))
            } else if matches!(abi, CurveLiquidityAbi::StableNg) {
                let tail_len = usize::from(*coin_count)
                    .saturating_add(1)
                    .saturating_mul(32);
                (3, 160usize.saturating_add(tail_len))
            } else {
                let n = usize::from(*coin_count)
                    .saturating_add(1)
                    .saturating_add(extra);
                (n, n.saturating_mul(64))
            }
        }
    }
}

#[derive(Default)]
struct WeirollEnvelopeAcc {
    commands_len: usize,
    state_len: usize,
    state_tail_bytes: usize,
    approval_call_count: usize,
    permit2_call_count: usize,
}

impl WeirollEnvelopeAcc {
    #[inline]
    const fn add_call(&mut self, arg_desc_count: usize, slots: usize, tail_bytes: usize) {
        let cmd_words = if arg_desc_count > 6 { 2 } else { 1 };
        self.commands_len = self.commands_len.saturating_add(cmd_words);
        self.state_len = self.state_len.saturating_add(slots);
        self.state_tail_bytes = self.state_tail_bytes.saturating_add(tail_bytes);
    }

    #[inline]
    const fn add_snapshot(&mut self, token_count: usize) {
        self.add_call(
            2,
            2,
            128usize.saturating_add(token_count.saturating_mul(32)),
        );
    }

    #[inline]
    const fn add_static_approve(&mut self) {
        self.approval_call_count = self.approval_call_count.saturating_add(1);
        self.add_call(2, 2, 128);
    }

    #[inline]
    const fn add_permit2_approve(&mut self) {
        self.permit2_call_count = self.permit2_call_count.saturating_add(1);
        self.add_call(4, 4, 256);
    }

    const fn finish(self) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
        if self.state_len > WEIROLL_MAX_STATE_SLOTS {
            return Err(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: WEIROLL_MAX_STATE_SLOTS.saturating_add(1),
                max_slots: WEIROLL_MAX_STATE_SLOTS,
            });
        }
        let words = self.commands_len.saturating_add(self.state_len);
        Ok(SwapBatchEnvelopeEstimate {
            tx_count: 1,
            approval_call_count: self.approval_call_count,
            permit2_call_count: self.permit2_call_count,
            total_calldata_bytes: 132usize
                .saturating_add(words.saturating_mul(32))
                .saturating_add(self.state_tail_bytes),
            atomic_singleton_eligible: true,
        })
    }
}

#[cold]
#[inline(never)]
fn estimate_weiroll_via_program(
    plan: &SwapBatchPlan<'_>,
    config: SwapVmConfig,
) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
    let program = prepare_vm_swap_batch(plan, config)?;
    let shape = estimate_weiroll_program_shape(
        &program.calls,
        WeirollDialect::EnsoPinnedVm,
        default_policy(),
    )?;
    let mut approval_call_count: usize = 0;
    let mut permit2_call_count: usize = 0;
    for call in &program.calls {
        if call.selector == Some(ERC20_APPROVE_SELECTOR) {
            approval_call_count = approval_call_count.saturating_add(1);
        } else if call.selector == Some(PERMIT2_APPROVE_SELECTOR) {
            permit2_call_count = permit2_call_count.saturating_add(1);
        }
    }
    let words = shape.commands_len.saturating_add(shape.state_len);
    Ok(SwapBatchEnvelopeEstimate {
        tx_count: 1,
        approval_call_count,
        permit2_call_count,
        total_calldata_bytes: 132usize
            .saturating_add(words.saturating_mul(32))
            .saturating_add(shape.state_tail_bytes),
        atomic_singleton_eligible: true,
    })
}

#[expect(
    clippy::large_enum_variant,
    reason = "stack-only accumulator; inline Small variant avoids heap allocation for <=16-leg routes"
)]
enum PipeSlots {
    Small(SmallVec<[(Address, TokenPipeSlot); 16]>),
    Large(FastAddrMap<Address, TokenPipeSlot>),
}

impl PipeSlots {
    fn new(leg_count: usize) -> Self {
        if leg_count <= 16 {
            Self::Small(SmallVec::new())
        } else {
            Self::Large(FastAddrMap::with_capacity_and_hasher(
                leg_count,
                BuildHasherDefault::default(),
            ))
        }
    }

    #[inline]
    fn record(&mut self, token: Address, index: usize, dir: PipeDirection) {
        match self {
            Self::Small(slots) => record_small_pipe_endpoint(slots, token, index, dir),
            Self::Large(map) => {
                let slot = map.entry(token).or_insert(TokenPipeSlot::EMPTY);
                match dir {
                    PipeDirection::Producer => slot.producer.record(index),
                    PipeDirection::Consumer => slot.consumer.record(index),
                }
            }
        }
    }

    fn resolve(
        self,
        plan: &SwapBatchPlan<'_>,
        math: Option<Address>,
    ) -> (SmallVec<[bool; 16]>, SmallVec<[bool; 16]>, usize) {
        let n = plan.legs.len();
        let mut prod: SmallVec<[bool; 16]> = SmallVec::with_capacity(n);
        prod.resize(n, false);
        let mut cons: SmallVec<[bool; 16]> = SmallVec::with_capacity(n);
        cons.resize(n, false);
        let mut piped_count: usize = 0;
        let mut apply = |slot: TokenPipeSlot| {
            if let Some((p, c)) = eligible_pipe_pair(plan, math, slot) {
                if let Some(flag) = prod.get_mut(p) {
                    *flag = true;
                }
                if let Some(flag) = cons.get_mut(c) {
                    *flag = true;
                }
                piped_count = piped_count.saturating_add(1);
            }
        };
        match self {
            Self::Small(slots) => slots.into_iter().for_each(|(_, slot)| apply(slot)),
            Self::Large(map) => map.into_values().for_each(apply),
        }
        (prod, cons, piped_count)
    }
}

/// Zero-call-allocation closed-form estimator for [`SwapBatchBackend::Weiroll`] matching
/// `prepare_vm_swap_batch` + `estimate_weiroll_program_shape` bit-for-bit across all 31
/// [`SwapVenueEncoding`] variants, runtime pipes, approvals, residual sweeps, and `E4008`
/// slot capacity bounds (`WEIROLL_MAX_STATE_SLOTS`).
#[expect(
    clippy::too_many_lines,
    reason = "single-pass closed-form validation and Weiroll slot/command accounting"
)]
fn estimate_weiroll_swap_batch_envelope(
    plan: &SwapBatchPlan<'_>,
    config: SwapVmConfig,
) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
    validate_guard(config.guard)?;
    if let Some(math) = config.delta_math {
        validate_guard(math)?;
    }
    validate_plan_header(plan)?;
    let _root = erc20_addr(plan.token_in, 0)?;
    let _out_token = erc20_addr(plan.token_out, 0)?;
    if plan.deadline == 0 || plan.total_amount_in == U256::MAX {
        return Err(invalid(
            "atomic swap requires a bounded spend and a positive deadline",
        ));
    }

    let n_legs = plan.legs.len();
    let track_pipes = n_legs >= 2;
    let mut pipe_slots = PipeSlots::new(if track_pipes { n_legs } else { 0 });
    let mut root_in_sum = U256::ZERO;
    let mut terminal_amount = U256::ZERO;
    let mut available_intermediate = IntermediateBalances::new();
    let mut has_terminal_leg = false;
    let mut erc20_totals: FastApprovalTotals<(Address, Address)> = FastApprovalTotals::new();
    let mut permit2_totals: FastApprovalTotals<(Address, Address, Address)> =
        FastApprovalTotals::new();

    for (leg_idx, leg) in plan.legs.iter().enumerate() {
        validate_leg_basics(leg_idx, leg, plan)?;
        let in_addr = erc20_addr(leg.token_in, leg_idx)?;
        let out_addr = erc20_addr(leg.token_out, leg_idx)?;
        reject_public_multicall3_approval(in_addr)?;
        reject_public_multicall3_approval(out_addr)?;
        if in_addr == out_addr {
            return Err(invalid("leg token_in and token_out must be distinct"));
        }
        if leg.pool_address.is_zero() {
            return Err(SwapBatchError::ZeroAddress { label: "pool" }.into());
        }
        if leg.token_in == plan.token_in {
            root_in_sum = root_in_sum
                .checked_add(leg.amount_in)
                .ok_or_else(|| invalid("root input sum overflowed U256"))?;
        } else {
            if track_pipes {
                pipe_slots.record(in_addr, leg_idx, PipeDirection::Consumer);
            }
            if available_intermediate
                .consume(in_addr, leg.amount_in)
                .is_err()
            {
                return Err(invalid(
                    "leg consumes more intermediate token than produced",
                ));
            }
        }
        if leg.token_out == plan.token_in {
            return Err(invalid("leg cycles output back into root input token"));
        }
        if leg.token_out == plan.token_out {
            has_terminal_leg = true;
            terminal_amount = terminal_amount
                .checked_add(leg.min_amount_out)
                .ok_or_else(|| invalid("terminal minimum output overflow"))?;
        } else {
            if track_pipes {
                pipe_slots.record(out_addr, leg_idx, PipeDirection::Producer);
            }
            if available_intermediate
                .produce(out_addr, leg.min_amount_out)
                .is_none()
            {
                return Err(invalid("intermediate output sum overflowed U256"));
            }
        }

        let target = leg.venue.target(leg.pool_address);
        reject_public_multicall3_approval(target)?;
        let _ = validate_venue_and_calldata_len(
            leg_idx,
            leg,
            target,
            in_addr,
            out_addr,
            plan.deadline,
        )?;
        match leg.venue.funding_mode() {
            LegFundingMode::ApproveSpender => {
                let spender = leg.venue.approval_spender(leg.pool_address);
                accumulate_erc20_approval(&mut erc20_totals, in_addr, spender, leg.amount_in)?;
            }
            LegFundingMode::Permit2Allowance { permit2 } => {
                accumulate_erc20_approval(&mut erc20_totals, in_addr, permit2, leg.amount_in)?;
                let hash = addr_tail_u64(in_addr) ^ addr_tail_u64(permit2) ^ addr_tail_u64(target);
                let next_p2 = permit2_totals
                    .add_checked((in_addr, permit2, target), hash, leg.amount_in)
                    .ok_or(SwapBatchError::ApprovalCapViolation {
                        token: in_addr,
                        spender: target,
                    })?;
                validate_permit2_bounds(leg_idx, next_p2, plan.deadline)?;
            }
            LegFundingMode::BurnFromCaller => {}
        }
    }
    if root_in_sum != plan.total_amount_in || !has_terminal_leg {
        return Err(invalid(
            "swap batch conservation or terminal output mismatch",
        ));
    }

    let has_distinct_executor = plan.holder != plan.executor;
    let (producer_pipes, consumer_pipes, piped_count) = if track_pipes {
        pipe_slots.resolve(plan, config.delta_math)
    } else {
        (SmallVec::new(), SmallVec::new(), 0)
    };
    let executor_tokens_len = piped_count.saturating_add(usize::from(has_distinct_executor));

    let mut acc = WeirollEnvelopeAcc::default();
    acc.add_snapshot(1);
    acc.add_snapshot(1);
    if executor_tokens_len > 0 {
        acc.add_snapshot(executor_tokens_len);
    }
    if has_distinct_executor {
        acc.add_call(3, 3, 192);
    }

    let is_zero_reset = |token: Address| -> bool {
        (!plan.zero_reset_tokens.is_empty()
            && plan.zero_reset_tokens.contains(&(plan.chain, token)))
            || (plan.chain == Chain::EthereumMainnet && token == MAINNET_USDT_ADDRESS)
    };
    let zero_reset_count: usize = match &erc20_totals {
        FastApprovalTotals::Small { keys, .. } => {
            keys.iter().filter(|(tok, _)| is_zero_reset(*tok)).count()
        }
        FastApprovalTotals::Large(map) => map.keys().filter(|(tok, _)| is_zero_reset(*tok)).count(),
    };
    for _ in 0..zero_reset_count {
        acc.add_static_approve();
    }

    let mut piped_approve_count: usize = 0;
    for (idx, leg) in plan.legs.iter().enumerate() {
        let is_piped_consumer = consumer_pipes.get(idx).copied().unwrap_or(false);
        let capture_hop = producer_pipes.get(idx).copied().unwrap_or(false);
        let is_terminal = leg.token_out == plan.token_out;
        let forward =
            is_terminal && has_distinct_executor && !leg.venue.supports_explicit_recipient();

        if is_piped_consumer {
            match leg.venue.funding_mode() {
                LegFundingMode::ApproveSpender => {
                    piped_approve_count = piped_approve_count.saturating_add(1);
                    acc.add_call(2, 1, 64);
                    acc.approval_call_count = acc.approval_call_count.saturating_add(1);
                    acc.add_call(2, 1, 64);
                    acc.add_static_approve();
                }
                LegFundingMode::Permit2Allowance { .. } => {
                    return estimate_weiroll_via_program(plan, config);
                }
                LegFundingMode::BurnFromCaller => {}
            }
        }
        let local_check = (!is_terminal && leg.venue.requires_external_output_guard()) || forward;
        if local_check && !capture_hop {
            acc.add_snapshot(1);
        }
        let uses_delta_math = config.delta_math.is_some()
            && ((capture_hop && leg.venue.output_capture() == SwapOutputCapture::BalanceDelta)
                || forward);
        if uses_delta_math {
            acc.add_call(1, 2, 128);
            acc.add_call(1, 2, 128);
            acc.add_call(2, 1, 64);
        }

        let (arg_count, mut tail) = weiroll_venue_call_shape(&leg.venue);
        let mut slots = arg_count;
        if is_piped_consumer {
            slots = slots.saturating_sub(1);
            tail = tail.saturating_sub(64);
        }
        if capture_hop && !uses_delta_math {
            slots = slots.saturating_add(1);
            tail = tail.saturating_add(64);
        }
        acc.add_call(arg_count, slots, tail);
        if local_check {
            acc.add_call(1, 1, 192);
        }
        if forward {
            if uses_delta_math {
                acc.add_call(2, 1, 64);
            } else {
                acc.add_call(2, 2, 128);
            }
            acc.add_call(1, 1, 192);
        }
    }

    for _ in 0..erc20_totals.len().saturating_sub(piped_approve_count) {
        acc.add_static_approve();
    }
    for _ in 0..permit2_totals.len() {
        acc.add_permit2_approve();
    }
    if has_distinct_executor {
        let sweep_count = match &available_intermediate {
            IntermediateBalances::Small(entries) => {
                entries.iter().filter(|(_, amt)| !amt.is_zero()).count()
            }
            IntermediateBalances::Large(map) => map.values().filter(|amt| !amt.is_zero()).count(),
        };
        for _ in 0..sweep_count {
            acc.add_call(2, 2, 128);
        }
    }
    let terminal_tail_len = 896usize
        .saturating_add(executor_tokens_len.saturating_mul(128))
        .saturating_add(piped_approve_count.saturating_mul(96));
    acc.add_call(
        1,
        1,
        32usize.saturating_add(abi_padded_len(terminal_tail_len)),
    );
    acc.finish()
}

/// Single-allocation ABI encoder for routed [`SnapshotPostConditionBundle`]s (populated with
/// `snapshotMaxSpends`, `snapshotBalanceDeltas`, and `zeroAllowances`), falling back to alloy
/// `abi_encode_params` if any auxiliary check array is populated.
fn encode_snapshot_bundle_params(b: &SnapshotPostConditionBundle) -> Bytes {
    if !b.codeChecks.is_empty()
        || !b.beaconChecks.is_empty()
        || !b.diamondChecks.is_empty()
        || !b.balanceFloors.is_empty()
        || !b.aaveHealthChecks.is_empty()
        || !b.compoundLiquidityChecks.is_empty()
        || !b.debtTokenCaps.is_empty()
    {
        return Bytes::from(b.abi_encode_params());
    }
    let off_spends = 480usize;
    let off_deltas = off_spends
        .saturating_add(32)
        .saturating_add(b.snapshotMaxSpends.len().saturating_mul(96));
    let off_zero = off_deltas
        .saturating_add(32)
        .saturating_add(b.snapshotBalanceDeltas.len().saturating_mul(128));
    let off_aave = off_zero
        .saturating_add(32)
        .saturating_add(b.zeroAllowances.len().saturating_mul(96));
    let off_comp = off_aave.saturating_add(32);
    let off_debt = off_comp.saturating_add(32);
    let total = off_debt.saturating_add(32);

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&b.deadline.to_be_bytes::<32>());
    write_abi_usize(&mut out, 352);
    write_abi_usize(&mut out, 384);
    write_abi_usize(&mut out, 416);
    write_abi_usize(&mut out, 448);
    write_abi_usize(&mut out, off_spends);
    write_abi_usize(&mut out, off_deltas);
    write_abi_usize(&mut out, off_zero);
    write_abi_usize(&mut out, off_aave);
    write_abi_usize(&mut out, off_comp);
    write_abi_usize(&mut out, off_debt);
    // 4 empty leading arrays (`codeChecks`, `beaconChecks`, `diamondChecks`, `balanceFloors`).
    out.extend_from_slice(&[0u8; 128]);
    write_abi_usize(&mut out, b.snapshotMaxSpends.len());
    for c in &b.snapshotMaxSpends {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.maxSpend.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.snapshotBalanceDeltas.len());
    for c in &b.snapshotBalanceDeltas {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.account);
        out.extend_from_slice(&c.minIncrease.to_be_bytes::<32>());
        out.extend_from_slice(&c.maxDecrease.to_be_bytes::<32>());
    }
    write_abi_usize(&mut out, b.zeroAllowances.len());
    for c in &b.zeroAllowances {
        write_abi_address(&mut out, c.token);
        write_abi_address(&mut out, c.owner);
        write_abi_address(&mut out, c.spender);
    }
    // 3 empty trailing arrays (`aaveHealthChecks`, `compoundLiquidityChecks`, `debtTokenCaps`).
    out.extend_from_slice(&[0u8; 96]);
    Bytes::from(out)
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
    let tail = encode_snapshot_bundle_params(terminal);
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

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "unit tests combine ? propagation with assert_eq! diagnostics"
)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alloy_primitives::{B256, address};
    use hpm_domain::{AssetId, BlockRef, Chain, ProgramId};

    use super::*;
    use crate::swap_batch::{CurveLiquidityAbi, SwapBatchLeg, encode_lowering_call_calldata};
    use crate::{
        AtomicityRequirement, DebtPositionKind, LoweringPolicy, MakinaInstructionType,
        MakinaPairedAccounting, MakinaSwapOrderSpec, PostConditionGuardPolicy,
        SafeErc20ReturnPolicy, WeirollDialect, compile_weiroll_program_for_dialect,
        compute_makina_core_v2_leaf, compute_makina_leaf, compute_slot_index_bitmap,
        hash_sorted_pair,
    };

    const HOLDER: Address = address!("1111111111111111111111111111111111111111");
    const EXECUTOR: Address = address!("5555555555555555555555555555555555555555");
    const GUARD: Address = Address::repeat_byte(0x9a);
    const MATH: Address = Address::repeat_byte(0x9b);
    const DEADLINE: u64 = 1_900_000_000;

    fn addr_seed(seed: u32) -> Address {
        let mut b = [0u8; 20];
        if let Some(first) = b.first_mut() {
            *first = 0x30;
        }
        if let Some(tail) = b.get_mut(16..20) {
            tail.copy_from_slice(&seed.to_be_bytes());
        }
        Address::from(b)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies 6-, 64-, and 256-leg runtime piping chains and snapshot ordering"
    )]
    #[test]
    fn runtime_piping_chains_6_64_256_and_snapshot_ordering() -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let router_v3 = address!("68b3465833fb72A70ecDF485E0e4C7bD8665Fc45");
        let router_v2 = address!("7a250d5630B4cF539739dF2C5dAcb4c659F2488D");
        let router_woofi = address!("4c4AF8DBc524681930a27b2F1Af5bcC8062E6fB7");
        let zero_reset = BTreeSet::new();
        let config = SwapVmConfig {
            guard: GUARD,
            delta_math: Some(MATH),
        };

        for chain_len in [6usize, 64usize, 256usize] {
            // Assign intermediate token addresses in descending order so we also verify
            // `plan_runtime_pipes` restores strictly ascending `Address` snapshot order.
            let mut legs = Vec::with_capacity(chain_len);
            let mut amount = U256::from(10_000_000u64);
            for i in 0..chain_len {
                let in_seed = u32::try_from(10_000usize.saturating_sub(i))
                    .map_err(|_| "seed overflow".to_owned())?;
                let out_seed = in_seed.saturating_sub(1);
                let min_out = amount.saturating_sub(U256::from(10u64));
                let venue = match i % 3 {
                    0 => SwapVenueEncoding::UniV3 {
                        router: router_v3,
                        fee_ppm: 500,
                        has_deadline: false,
                    },
                    1 => SwapVenueEncoding::UniV2 { router: router_v2 },
                    _ => SwapVenueEncoding::WooFiRouter {
                        router: router_woofi,
                    },
                };
                legs.push(SwapBatchLeg {
                    pool_address: addr_seed(50_000u32.saturating_add(out_seed)),
                    token_in: AssetId::erc20(chain, addr_seed(in_seed)),
                    token_out: AssetId::erc20(chain, addr_seed(out_seed)),
                    amount_in: amount,
                    min_amount_out: min_out,
                    venue,
                });
                amount = min_out;
            }
            let first = legs.first().ok_or_else(|| "empty legs".to_owned())?;
            let last = legs.last().ok_or_else(|| "empty legs".to_owned())?;
            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: EXECUTOR,
                token_in: first.token_in,
                token_out: last.token_out,
                total_amount_in: first.amount_in,
                deadline: DEADLINE,
                legs: &legs,
                zero_reset_tokens: &zero_reset,
            };

            let program = prepare_vm_swap_batch(&plan, config)
                .map_err(|e| format!("prepare_vm({chain_len}): {e}"))?;

            // Every leg 1..chain_len must be wired via `RuntimeReturn` with `from_call_index < idx`.
            let piped_swaps = program
                .calls
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    (c.target == router_v3 || c.target == router_v2 || c.target == router_woofi)
                        && c.args.iter().any(|a| {
                            matches!(
                                a,
                                CallArg::RuntimeReturn {
                                    role: CallArgRole::BoundedAmount,
                                    ..
                                }
                            )
                        })
                })
                .collect::<Vec<_>>();
            assert_eq!(piped_swaps.len(), chain_len.saturating_sub(1));
            for (call_idx, call) in piped_swaps {
                for arg in &call.args {
                    if let CallArg::RuntimeReturn {
                        from_call_index, ..
                    } = arg
                    {
                        assert!(
                            *from_call_index < call_idx,
                            "runtime return index {from_call_index} must precede call {call_idx}"
                        );
                    }
                }
            }

            // Executor snapshot tokens must list piped intermediates in ascending `Address` order
            // followed by `root` at the end.
            let exec_snap = program
                .calls
                .iter()
                .find(|c| {
                    c.selector == Some(snapshotBalancesCall::SELECTOR)
                        && c.args.first()
                            == Some(&static_word(
                                b256_address(EXECUTOR),
                                CallArgRole::TargetAddress,
                            ))
                })
                .ok_or_else(|| format!("missing executor snapshot for {chain_len} legs"))?;
            let snap_cd = encode_lowering_call_calldata(exec_snap).map_err(|e| e.to_string())?;
            let decoded_snap = snapshotBalancesCall::abi_decode_validate(&snap_cd)
                .map_err(|e| format!("decode executor snapshot: {e}"))?;
            assert_eq!(decoded_snap.tokens.len(), chain_len);
            let piped_slice = decoded_snap
                .tokens
                .get(..chain_len.saturating_sub(1))
                .ok_or_else(|| "missing piped tokens slice".to_owned())?;
            assert!(
                piped_slice.windows(2).all(|w| match (w.first(), w.get(1)) {
                    (Some(a), Some(b)) => a < b,
                    _ => true,
                }),
                "piped intermediate snapshot tokens must be strictly ascending"
            );
            assert_eq!(decoded_snap.tokens.last(), Some(&addr_seed(10_000)));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies interleaved non-pipable vs pipable venues and delta_math=None behavior"
    )]
    #[test]
    fn interleaved_non_pipable_and_pipable_venues_pipe_only_eligible_hops() -> Result<(), String> {
        let chain = Chain::Base;
        let router_v3 = address!("68b3465833fb72A70ecDF485E0e4C7bD8665Fc45");
        let router_v2 = address!("7a250d5630B4cF539739dF2C5dAcb4c659F2488D");
        let router_lb = address!("b4315e873dBcf96Ffd0acd8EA43f689D8c20fB30");
        let router_ekubo = address!("8888888888888888888888888888888888888888");
        let vault_bal2 = address!("BA12222222228d8Ba445958a75a0704d566BF2C8");
        let router_meta = address!("cF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43");
        let curve_pool = address!("36DfE783603522566C046Ba1Fa403C8c6F569220");
        let router_woofi = address!("4c4AF8DBc524681930a27b2F1Af5bcC8062E6fB7");

        // 8-leg chain alternating non-pipable and pipable consumers:
        // 0: UniV3 (root -> t1)
        // 1: BalancerV2Vault (t1 -> t2)           [NON-PIPABLE: nested SingleSwap]
        // 2: UniV2 (t2 -> t3)                     [PIPABLE from leg 1]
        // 3: AeroMetaRouter (t3 -> t4)            [NON-PIPABLE: nested bytes]
        // 4: LiquidityBook (t4 -> t5)             [PIPABLE from leg 3]
        // 5: EkuboCore (t5 -> t6)                 [NON-PIPABLE: narrow int128]
        // 6: CurveLiquidity StableNg dep (t6->t7) [NON-PIPABLE: dynamic uint256[]]
        // 7: WooFiRouter (t7 -> term)             [PIPABLE from leg 6]
        let t = |i: u32| AssetId::erc20(chain, addr_seed(i));
        let legs = [
            SwapBatchLeg {
                pool_address: addr_seed(100),
                token_in: t(1),
                token_out: t(2),
                amount_in: U256::from(10_000u64),
                min_amount_out: U256::from(9_900u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: router_v3,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(101),
                token_in: t(2),
                token_out: t(3),
                amount_in: U256::from(9_900u64),
                min_amount_out: U256::from(9_800u64),
                venue: SwapVenueEncoding::BalancerV2Vault {
                    vault: vault_bal2,
                    pool_id: B256::repeat_byte(0x11),
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(102),
                token_in: t(3),
                token_out: t(4),
                amount_in: U256::from(9_800u64),
                min_amount_out: U256::from(9_700u64),
                venue: SwapVenueEncoding::UniV2 { router: router_v2 },
            },
            SwapBatchLeg {
                pool_address: addr_seed(103),
                token_in: t(4),
                token_out: t(5),
                amount_in: U256::from(9_700u64),
                min_amount_out: U256::from(9_600u64),
                venue: SwapVenueEncoding::AeroMetaRouter {
                    router: router_meta,
                    pool: addr_seed(103),
                    is_cl: true,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(104),
                token_in: t(5),
                token_out: t(6),
                amount_in: U256::from(9_600u64),
                min_amount_out: U256::from(9_500u64),
                venue: SwapVenueEncoding::LiquidityBook {
                    router: router_lb,
                    bin_step: 20,
                    version: 2,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(105),
                token_in: t(6),
                token_out: t(7),
                amount_in: U256::from(9_500u64),
                min_amount_out: U256::from(9_400u64),
                venue: SwapVenueEncoding::EkuboCore {
                    router: router_ekubo,
                    fee: 500,
                    tick_spacing: 60,
                    extension: Address::ZERO,
                },
            },
            SwapBatchLeg {
                pool_address: curve_pool,
                token_in: t(7),
                token_out: t(8),
                amount_in: U256::from(9_400u64),
                min_amount_out: U256::from(9_300u64),
                venue: SwapVenueEncoding::CurveLiquidity {
                    pool: curve_pool,
                    abi: CurveLiquidityAbi::StableNg,
                    coin_index: 0,
                    coin_count: 2,
                    is_deposit: true,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(107),
                token_in: t(8),
                token_out: t(9),
                amount_in: U256::from(9_300u64),
                min_amount_out: U256::from(9_200u64),
                venue: SwapVenueEncoding::WooFiRouter {
                    router: router_woofi,
                },
            },
        ];

        let zero_reset = BTreeSet::new();
        let plan = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: EXECUTOR,
            token_in: t(1),
            token_out: t(9),
            total_amount_in: U256::from(10_000u64),
            deadline: DEADLINE,
            legs: &legs,
            zero_reset_tokens: &zero_reset,
        };
        let prog = prepare_vm_swap_batch(
            &plan,
            SwapVmConfig {
                guard: GUARD,
                delta_math: Some(MATH),
            },
        )
        .map_err(|e| format!("prepare_vm interleaved: {e}"))?;

        let has_runtime_amount = |target: Address| {
            prog.calls.iter().filter(|c| c.target == target).any(|c| {
                c.args.iter().any(|a| {
                    matches!(
                        a,
                        CallArg::RuntimeReturn {
                            role: CallArgRole::BoundedAmount,
                            ..
                        }
                    )
                })
            })
        };
        assert!(!has_runtime_amount(router_v3));
        assert!(!has_runtime_amount(vault_bal2));
        assert!(has_runtime_amount(router_v2));
        assert!(!has_runtime_amount(router_meta));
        assert!(has_runtime_amount(router_lb));
        assert!(!has_runtime_amount(router_ekubo));
        assert!(!has_runtime_amount(curve_pool));
        assert!(has_runtime_amount(router_woofi));

        // Without `delta_math`, Uint256 -> BurnFromCaller (Erc4626 redeem) still pipes, while
        // Uint256 -> ApproveSpender does not.
        let burn_legs = [
            SwapBatchLeg {
                pool_address: addr_seed(200),
                token_in: t(1),
                token_out: t(2),
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(950u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: router_v3,
                    fee_ppm: 500,
                    has_deadline: false,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(201),
                token_in: t(2),
                token_out: t(3),
                amount_in: U256::from(950u64),
                min_amount_out: U256::from(900u64),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: false },
            },
        ];
        let burn_plan = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: t(1),
            token_out: t(3),
            total_amount_in: U256::from(1_000u64),
            deadline: DEADLINE,
            legs: &burn_legs,
            zero_reset_tokens: &zero_reset,
        };
        let burn_prog = prepare_vm_swap_batch(
            &burn_plan,
            SwapVmConfig {
                guard: GUARD,
                delta_math: None,
            },
        )
        .map_err(|e| format!("prepare_vm burn without delta_math: {e}"))?;
        let redeem = burn_prog
            .calls
            .iter()
            .find(|c| c.target == addr_seed(201))
            .ok_or_else(|| "missing ERC-4626 redeem call".to_owned())?;
        assert!(matches!(
            redeem.args.first(),
            Some(CallArg::RuntimeReturn {
                role: CallArgRole::BoundedAmount,
                ..
            })
        ));

        // Single-buffer `assert_leg_delta` ABI byte-exact parity against `alloy_sol_types`.
        let check = SwapIntermediateCheck {
            call_index: 3,
            recipient: EXECUTOR,
            token: t(2),
            min_amount_out: U256::from(950u64),
        };
        let delta_call = assert_leg_delta(GUARD, check).map_err(|e| e.to_string())?;
        let delta_cd = encode_lowering_call_calldata(&delta_call).map_err(|e| e.to_string())?;
        let expected_cd = assertSnapshotBalanceDeltasCall {
            checks: vec![delta(addr_seed(2), EXECUTOR, U256::from(950u64))],
        }
        .abi_encode();
        assert_eq!(delta_cd, expected_cd);
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies every hoisted Makina validation error matches single-plan lowering verbatim"
    )]
    #[test]
    fn hoisted_makina_context_validation_returns_identical_errors_and_succeeds_for_valid_batch()
    -> Result<(), String> {
        let chain = Chain::EthereumMainnet;
        let router_v3 = address!("68b3465833fb72A70ecDF485E0e4C7bD8665Fc45");
        let zero_reset = BTreeSet::new();
        let config = SwapVmConfig {
            guard: GUARD,
            delta_math: Some(MATH),
        };
        let leg = SwapBatchLeg {
            pool_address: addr_seed(400),
            token_in: AssetId::erc20(chain, addr_seed(1)),
            token_out: AssetId::erc20(chain, addr_seed(2)),
            amount_in: U256::from(1_000u64),
            min_amount_out: U256::from(950u64),
            venue: SwapVenueEncoding::UniV3 {
                router: router_v3,
                fee_ppm: 500,
                has_deadline: false,
            },
        };
        let legs = [leg];
        let plan = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: HOLDER,
            token_in: leg.token_in,
            token_out: leg.token_out,
            total_amount_in: leg.amount_in,
            deadline: DEADLINE,
            legs: &legs,
            zero_reset_tokens: &zero_reset,
        };
        let plans = [plan, plan, plan, plan];
        let policy = LoweringPolicy {
            post_condition_guard_policy: PostConditionGuardPolicy::AllowUnguardedSequential,
            erc20_return_policy: SafeErc20ReturnPolicy::RecordManifestForPostVerification,
            ..LoweringPolicy::default()
        };
        let module_addr = Address::repeat_byte(0x9c);
        let base_request = |dialect: MakinaDialect, target_address: Address| {
            let mut verified_codehashes = BTreeMap::new();
            for addr in [HOLDER, GUARD, MATH, module_addr, target_address] {
                verified_codehashes.insert(addr, B256::repeat_byte(0xab));
            }
            LoweringRequest {
                bundle_id: 7,
                program_id: ProgramId(B256::repeat_byte(0xcd)),
                wave: 0,
                required_boundaries: Vec::new(),
                chain,
                target: ExecutionTarget::Makina { dialect },
                sender: HOLDER,
                executor: HOLDER,
                target_address,
                native_value: U256::ZERO,
                nonce: 1,
                max_fee_per_gas: 1,
                max_priority_fee_per_gas: 1,
                gas_limit: 1_000_000,
                block_ref: BlockRef {
                    chain,
                    number: 10,
                    hash: B256::repeat_byte(1),
                    parent_hash: B256::repeat_byte(2),
                    state_root: B256::repeat_byte(3),
                    timestamp: DEADLINE.saturating_sub(60),
                },
                verified_codehashes,
                verified_impl_codehashes: BTreeMap::new(),
                sealed_code_pins: Vec::new(),
                mandate_hash: B256::repeat_byte(0xee),
                expires_at_unix_secs: DEADLINE,
                atomicity: AtomicityRequirement::AtomicSingleTx,
                calls: Vec::new(),
                post_condition_guard: None,
                makina: None,
            }
        };

        let make_core_meta = |position_id: U256, dispatch: MakinaDispatchSpec| {
            MakinaInstructionMetadata::MakinaCoreV2 {
                position_id,
                is_debt: false,
                group_id: U256::ZERO,
                instruction_type: MakinaInstructionType::Management,
                affected_tokens: vec![addr_seed(1), addr_seed(2)],
                position_tokens: vec![addr_seed(2)],
                dispatch,
            }
        };

        // Non-StaticCall accounting command word (`CallKind::Call = 0x01` at flags byte 4)
        let mut mutating_cmd = [0u8; 32];
        if let Some(sel) = mutating_cmd.get_mut(0..4) {
            sel.copy_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
        }
        if let Some(flag) = mutating_cmd.get_mut(4) {
            *flag = 0x01;
        }
        if let Some(args) = mutating_cmd.get_mut(5..12) {
            args.fill(0xff);
        }
        if let Some(target) = mutating_cmd.get_mut(12..32) {
            target.copy_from_slice(addr_seed(900).as_slice());
        }

        let error_cases: [(MakinaDialect, Address, Option<MakinaContext>); 7] = [
            // 1. Missing Makina authorization
            (MakinaDialect::MakinaCoreV2, HOLDER, None),
            // 2. Zero position_id
            (
                MakinaDialect::MakinaCoreV2,
                HOLDER,
                Some(MakinaContext {
                    metadata: make_core_meta(
                        U256::ZERO,
                        MakinaDispatchSpec::ManagePosition {
                            paired_accounting: None,
                        },
                    ),
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
            // 3. Missing paired accounting on MakinaCoreV2 ManagePosition
            (
                MakinaDialect::MakinaCoreV2,
                HOLDER,
                Some(MakinaContext {
                    metadata: make_core_meta(
                        U256::from(1u64),
                        MakinaDispatchSpec::ManagePosition {
                            paired_accounting: None,
                        },
                    ),
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
            // 4. Non-read-only paired accounting command
            (
                MakinaDialect::MakinaCoreV2,
                HOLDER,
                Some(MakinaContext {
                    metadata: make_core_meta(
                        U256::from(1u64),
                        MakinaDispatchSpec::ManagePosition {
                            paired_accounting: Some(MakinaPairedAccounting {
                                group_id: U256::ZERO,
                                affected_tokens: vec![addr_seed(1)],
                                position_tokens: vec![addr_seed(2)],
                                commands: vec![B256::from(mutating_cmd)],
                                state: vec![Bytes::from_static(&[0u8; 32])],
                                state_bitmap: 1u128 << 127,
                                merkle_proof: Vec::new(),
                            }),
                        },
                    ),
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
            // 5. Harvest with external swap_orders
            (
                MakinaDialect::MakinaCoreV2,
                HOLDER,
                Some(MakinaContext {
                    metadata: make_core_meta(
                        U256::from(1u64),
                        MakinaDispatchSpec::Harvest {
                            swap_orders: vec![MakinaSwapOrderSpec {
                                swapper_id: 1,
                                data: Bytes::from_static(&[0x01]),
                                input_token: addr_seed(1),
                                output_token: addr_seed(2),
                                input_amount: U256::from(10u64),
                                min_output_amount: U256::from(9u64),
                            }],
                        },
                    ),
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
            // 6. MakinaX safe_account != executor
            (
                MakinaDialect::MakinaX,
                module_addr,
                Some(MakinaContext {
                    metadata: MakinaInstructionMetadata::MakinaX {
                        safe_account: EXECUTOR,
                        module_address: module_addr,
                        position_id: U256::from(1u64),
                        is_debt: false,
                        group_id: U256::ZERO,
                        instruction_type: MakinaInstructionType::Management,
                        affected_tokens: vec![addr_seed(1), addr_seed(2)],
                        position_tokens: vec![addr_seed(2)],
                        dispatch: MakinaDispatchSpec::ManagePosition {
                            paired_accounting: None,
                        },
                    },
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
            // 7. MakinaX module_address != request.target_address
            (
                MakinaDialect::MakinaX,
                addr_seed(999),
                Some(MakinaContext {
                    metadata: MakinaInstructionMetadata::MakinaX {
                        safe_account: HOLDER,
                        module_address: module_addr,
                        position_id: U256::from(1u64),
                        is_debt: false,
                        group_id: U256::ZERO,
                        instruction_type: MakinaInstructionType::Management,
                        affected_tokens: vec![addr_seed(1), addr_seed(2)],
                        position_tokens: vec![addr_seed(2)],
                        dispatch: MakinaDispatchSpec::ManagePosition {
                            paired_accounting: None,
                        },
                    },
                    merkle_proof: Vec::new(),
                    expected_root: B256::repeat_byte(0x11),
                }),
            ),
        ];

        for (case_idx, (dialect, target_address, ctx)) in error_cases.into_iter().enumerate() {
            let mut single_req = base_request(dialect, target_address);
            single_req.makina.clone_from(&ctx);
            let mut multi_req = base_request(dialect, target_address);
            multi_req.makina = ctx;

            let single_err = lower_swap_batch_to_makina(&plan, config, single_req, &policy)
                .err()
                .ok_or_else(|| format!("case {case_idx} unexpectedly succeeded on single plan"))?;
            let multi_err = lower_ordered_swap_batches(&plans, Some(config), multi_req, 0, &policy)
                .err()
                .ok_or_else(|| {
                    format!("case {case_idx} unexpectedly succeeded on ordered batch")
                })?;
            assert_eq!(
                multi_err, single_err,
                "hoisted Makina validation error drifted on case {case_idx}"
            );
        }

        // Valid multi-plan MakinaCoreV2 ordered batch with read-only paired accounting succeeds.
        let mut combined_calls = Vec::new();
        for p in &plans {
            let prog = prepare_vm_swap_batch(p, config).map_err(|e| e.to_string())?;
            combined_calls.extend(prog.calls);
        }
        let vm = compile_weiroll_program_for_dialect(
            &combined_calls,
            WeirollDialect::MakinaVerifiedVm,
            &policy,
        )
        .map_err(|e| e.to_string())?;
        let bitmap = compute_slot_index_bitmap(&vm.commitments, vm.state.len())
            .map_err(|e| e.to_string())?;
        let mut static_cmd = mutating_cmd;
        if let Some(flag) = static_cmd.get_mut(4) {
            *flag = 0x02; // StaticCall
        }
        let acct_cmds = vec![B256::from(static_cmd)];
        let acct_state = vec![Bytes::from_static(&[0u8; 32])];
        let acct_bitmap = 1u128 << 127;
        let acct_leaf = compute_makina_core_v2_leaf(
            U256::from(1u64),
            DebtPositionKind::Asset,
            U256::ZERO,
            MakinaInstructionType::Accounting,
            &[addr_seed(1)],
            &[addr_seed(2)],
            &acct_cmds,
            &acct_state,
            acct_bitmap,
        )
        .map_err(|e| e.to_string())?;
        let metadata = make_core_meta(
            U256::from(1u64),
            MakinaDispatchSpec::ManagePosition {
                paired_accounting: Some(MakinaPairedAccounting {
                    group_id: U256::ZERO,
                    affected_tokens: vec![addr_seed(1)],
                    position_tokens: vec![addr_seed(2)],
                    commands: acct_cmds,
                    state: acct_state,
                    state_bitmap: acct_bitmap,
                    merkle_proof: Vec::new(),
                }),
            },
        );
        let primary_leaf = compute_makina_leaf(&metadata, &vm.commands, &vm.state, bitmap)
            .map_err(|e| e.to_string())?;
        let mut valid_meta = metadata;
        if let MakinaInstructionMetadata::MakinaCoreV2 {
            dispatch:
                MakinaDispatchSpec::ManagePosition {
                    paired_accounting: Some(paired),
                },
            ..
        } = &mut valid_meta
        {
            paired.merkle_proof.push(primary_leaf);
        }
        let mut valid_req = base_request(MakinaDialect::MakinaCoreV2, HOLDER);
        valid_req.makina = Some(MakinaContext {
            metadata: valid_meta,
            merkle_proof: vec![acct_leaf],
            expected_root: hash_sorted_pair(primary_leaf, acct_leaf),
        });
        let sealed = lower_ordered_swap_batches(&plans, Some(config), valid_req, 0, &policy)
            .map_err(|e| format!("valid ordered Makina batch failed: {e}"))?;
        assert!(!sealed.encoded_envelope.is_empty());
        Ok(())
    }

    #[test]
    fn residual_intermediate_sweeps_preserve_ascending_address_order_across_small_and_large_ledgers()
    -> Result<(), String> {
        let chain = Chain::Base;
        let router_v2 = address!("7a250d5630B4cF539739dF2C5dAcb4c659F2488D");
        let zero_reset = BTreeSet::new();
        let config = SwapVmConfig {
            guard: GUARD,
            delta_math: Some(MATH),
        };
        let root = AssetId::erc20(chain, addr_seed(1));
        let term = AssetId::erc20(chain, addr_seed(9_999));

        // 2 unconsumed intermediates exercises IntermediateBalances::Small; 5 exercises Large.
        for residual_count in [2usize, 5usize] {
            let mut legs = Vec::with_capacity(residual_count.saturating_add(1));
            let mut total_in = U256::ZERO;
            // Produce intermediates in descending address order so we verify ascending sweep sort.
            for i in (0..residual_count).rev() {
                let seed = u32::try_from(500usize.saturating_add(i))
                    .map_err(|_| "seed overflow".to_owned())?;
                let amt = U256::from(100u64);
                total_in = total_in.saturating_add(amt);
                legs.push(SwapBatchLeg {
                    pool_address: addr_seed(seed.saturating_add(1_000)),
                    token_in: root,
                    token_out: AssetId::erc20(chain, addr_seed(seed)),
                    amount_in: amt,
                    min_amount_out: U256::from(90u64),
                    venue: SwapVenueEncoding::UniV2 { router: router_v2 },
                });
            }
            // Add one terminal leg so plan invariants pass.
            let term_in = U256::from(200u64);
            total_in = total_in.saturating_add(term_in);
            legs.push(SwapBatchLeg {
                pool_address: addr_seed(8_000),
                token_in: root,
                token_out: term,
                amount_in: term_in,
                min_amount_out: U256::from(180u64),
                venue: SwapVenueEncoding::UniV2 { router: router_v2 },
            });
            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: EXECUTOR,
                token_in: root,
                token_out: term,
                total_amount_in: total_in,
                deadline: DEADLINE,
                legs: &legs,
                zero_reset_tokens: &zero_reset,
            };
            let prog = prepare_vm_swap_batch(&plan, config)
                .map_err(|e| format!("prepare_vm residual({residual_count}): {e}"))?;
            let sweep_tokens: Vec<Address> = prog
                .calls
                .iter()
                .filter(|c| c.selector == Some(crate::ERC20_TRANSFER_SELECTOR))
                .map(|c| c.target)
                .collect();
            assert_eq!(sweep_tokens.len(), residual_count);
            assert!(
                sweep_tokens
                    .windows(2)
                    .all(|w| match (w.first(), w.get(1)) {
                        (Some(a), Some(b)) => a < b,
                        _ => true,
                    }),
                "residual intermediate sweep transfers must be strictly ascending by token address"
            );
        }
        Ok(())
    }

    fn materialized_direct_or_private_estimate(
        plan: &SwapBatchPlan<'_>,
        backend: SwapBatchBackend<'_>,
    ) -> Result<SwapBatchEnvelopeEstimate, LoweringError> {
        let (calls, is_private) = match backend {
            SwapBatchBackend::DirectHolder => (prepare_direct(plan)?, false),
            SwapBatchBackend::PrivateExecutor { guard } => {
                (prepare_private(plan, guard)?.calls, true)
            }
            _ => return Err(invalid("expected direct or private backend")),
        };
        let mut approval_call_count: usize = 0;
        let mut permit2_call_count: usize = 0;
        let mut total_calldata_bytes = if is_private {
            68usize.saturating_add(calls.len().saturating_mul(32))
        } else {
            0
        };
        let any_value = calls.iter().any(|c| !c.native_value.is_zero());
        let per_call_fixed = if any_value { 160usize } else { 128usize };
        for call in &calls {
            match call.selector {
                Some(ERC20_APPROVE_SELECTOR) => {
                    approval_call_count = approval_call_count.saturating_add(1);
                }
                Some(PERMIT2_APPROVE_SELECTOR) => {
                    permit2_call_count = permit2_call_count.saturating_add(1);
                }
                _ => {}
            }
            let raw = encode_lowering_call_calldata(call)?;
            if is_private {
                total_calldata_bytes = total_calldata_bytes
                    .saturating_add(per_call_fixed)
                    .saturating_add(abi_padded_len(raw.len()));
            } else {
                total_calldata_bytes = total_calldata_bytes.saturating_add(raw.len());
            }
        }
        let tx_count = if is_private { 1 } else { calls.len() };
        Ok(SwapBatchEnvelopeEstimate {
            tx_count,
            approval_call_count,
            permit2_call_count,
            total_calldata_bytes,
            atomic_singleton_eligible: tx_count == 1,
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively verifies closed-form envelope parity across all 31 venue encodings"
    )]
    #[test]
    fn fused_envelope_estimator_matches_materialized_across_all_31_venues() -> Result<(), String> {
        use crate::swap_batch::{CANONICAL_PERMIT2_ADDRESS, CurveSelectorKind, ShiftedWireKind};
        use hpm_pool_state::{AddressBytes, B256Bytes, PancakeInfinityPoolKey};

        let chain = Chain::Base;
        let tok_a = addr_seed(10);
        let tok_b = addr_seed(20);
        let pool = addr_seed(30);
        let router = addr_seed(40);
        let aux = addr_seed(50);
        let zero_reset = BTreeSet::new();

        let inf_key = PancakeInfinityPoolKey {
            currency0: AddressBytes(tok_a.0.0),
            currency1: AddressBytes(tok_b.0.0),
            hooks: AddressBytes(Address::ZERO.0.0),
            pool_manager: AddressBytes(aux.0.0),
            fee: 500,
            parameters: B256Bytes([0x11; 32]),
        };

        let assert_exhaustive = |v: SwapVenueEncoding| match v {
            SwapVenueEncoding::UniV2 { .. }
            | SwapVenueEncoding::AeroV2 { .. }
            | SwapVenueEncoding::UniV3 { .. }
            | SwapVenueEncoding::AeroCl { .. }
            | SwapVenueEncoding::CurveNg { .. }
            | SwapVenueEncoding::Erc4626 { .. }
            | SwapVenueEncoding::Pendle { .. }
            | SwapVenueEncoding::Balancer { .. }
            | SwapVenueEncoding::UniV4 { .. }
            | SwapVenueEncoding::PancakeInfinityCl { .. }
            | SwapVenueEncoding::PancakeInfinityBin { .. }
            | SwapVenueEncoding::AeroMetaRouter { .. }
            | SwapVenueEncoding::AlgebraV3 { .. }
            | SwapVenueEncoding::CurveExchange { .. }
            | SwapVenueEncoding::BalancerV2Vault { .. }
            | SwapVenueEncoding::LiquidityBook { .. }
            | SwapVenueEncoding::MaverickV2 { .. }
            | SwapVenueEncoding::FluidDex { .. }
            | SwapVenueEncoding::AmbientCroc { .. }
            | SwapVenueEncoding::EkuboCore { .. }
            | SwapVenueEncoding::DodoProxy { .. }
            | SwapVenueEncoding::DodoProxyWithFunding { .. }
            | SwapVenueEncoding::WooFiRouter { .. }
            | SwapVenueEncoding::ShiftedDirect { .. }
            | SwapVenueEncoding::ConvexBooster { .. }
            | SwapVenueEncoding::ConvexSidechainBooster { .. }
            | SwapVenueEncoding::ConvexCrvDepositor { .. }
            | SwapVenueEncoding::CurveLiquidity { .. }
            | SwapVenueEncoding::CamelotV2 { .. }
            | SwapVenueEncoding::MaverickV1 { .. }
            | SwapVenueEncoding::KyberElastic { .. }
            | SwapVenueEncoding::LiquidityBookV20 { .. } => {}
        };

        let cases: Vec<(SwapVenueEncoding, Address, Address)> = vec![
            (SwapVenueEncoding::UniV2 { router }, tok_a, tok_b),
            (
                SwapVenueEncoding::AeroV2 {
                    router,
                    factory: aux,
                    stable: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::UniV3 {
                    router,
                    fee_ppm: 500,
                    has_deadline: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::UniV3 {
                    router,
                    fee_ppm: 3000,
                    has_deadline: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::AeroCl {
                    router,
                    tick_spacing: 100,
                },
                tok_a,
                tok_b,
            ),
            (SwapVenueEncoding::CurveNg { i: 0, j: 1 }, tok_a, tok_b),
            (
                SwapVenueEncoding::Erc4626 { is_deposit: true },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::Erc4626 { is_deposit: false },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::Pendle {
                    router,
                    market: aux,
                    sy_to_pt: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::Pendle {
                    router,
                    market: aux,
                    sy_to_pt: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::Balancer {
                    router,
                    pool: aux,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::UniV4 {
                    universal_router: router,
                    currency0: tok_a,
                    currency1: tok_b,
                    fee_ppm: 500,
                    tick_spacing: 10,
                    hooks: Address::ZERO,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::PancakeInfinityCl {
                    universal_router: router,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                    pool_key: inf_key,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::PancakeInfinityBin {
                    universal_router: router,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                    pool_key: inf_key,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::AeroMetaRouter {
                    router,
                    pool: aux,
                    is_cl: true,
                },
                tok_a,
                tok_b,
            ),
            (SwapVenueEncoding::AlgebraV3 { router }, tok_a, tok_b),
            (
                SwapVenueEncoding::CurveExchange {
                    pool,
                    selector_kind: CurveSelectorKind::V1Int128,
                    i: 0,
                    j: 1,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveExchange {
                    pool,
                    selector_kind: CurveSelectorKind::CryptoReceiver,
                    i: 0,
                    j: 1,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::BalancerV2Vault {
                    vault: router,
                    pool_id: B256::repeat_byte(0xab),
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::LiquidityBook {
                    router,
                    bin_step: 20,
                    version: 2,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::MaverickV2 { router, pool: aux },
                tok_a,
                tok_b,
            ),
            (SwapVenueEncoding::FluidDex { pool }, tok_a, tok_b),
            (
                SwapVenueEncoding::AmbientCroc {
                    dex: router,
                    pool_idx: U256::from(420u64),
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::EkuboCore {
                    router,
                    fee: 100,
                    tick_spacing: 60,
                    extension: Address::ZERO,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::DodoProxy {
                    proxy: router,
                    pool: aux,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::DodoProxyWithFunding {
                    proxy: router,
                    pool: aux,
                    approval_spender: addr_seed(55),
                    sell_base: true,
                },
                tok_a,
                tok_b,
            ),
            (SwapVenueEncoding::WooFiRouter { router }, tok_a, tok_b),
            (
                SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::SmarDex,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::KyberDmm,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::BancorV3,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::Carbon {
                        strategy_id: U256::from(7u64),
                    },
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ShiftedDirect {
                    router,
                    wire_kind: ShiftedWireKind::CowAmm,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ConvexBooster {
                    booster: router,
                    pid: 9,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ConvexBooster {
                    booster: router,
                    pid: 9,
                    is_deposit: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ConvexSidechainBooster {
                    booster: router,
                    reward_pool: tok_b,
                    pid: 3,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ConvexSidechainBooster {
                    booster: router,
                    reward_pool: tok_a,
                    pid: 3,
                    is_deposit: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::ConvexCrvDepositor {
                    depositor: router,
                    lock: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CamelotV2 {
                    router,
                    referrer: Address::ZERO,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::MaverickV1 {
                    router,
                    pool: aux,
                    sqrt_price_limit_d18: U256::from(1u64),
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::KyberElastic {
                    router,
                    fee: 300,
                    limit_sqrt_p: U256::from(1u64),
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::LiquidityBookV20 {
                    router,
                    bin_step: 15,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::StableNg,
                    coin_index: 1,
                    coin_count: 4,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::StableNg,
                    coin_index: 1,
                    coin_count: 4,
                    is_deposit: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::StableLegacy { fixed_coins: 3 },
                    coin_index: 0,
                    coin_count: 3,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::CryptoLegacy,
                    coin_index: 1,
                    coin_count: 2,
                    is_deposit: false,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::CryptoNg,
                    coin_index: 0,
                    coin_count: 2,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::TricryptoNgWeth,
                    coin_index: 2,
                    coin_count: 3,
                    is_deposit: true,
                },
                tok_a,
                tok_b,
            ),
            (
                SwapVenueEncoding::CurveLiquidity {
                    pool,
                    abi: CurveLiquidityAbi::TricryptoNgWeth,
                    coin_index: 2,
                    coin_count: 3,
                    is_deposit: false,
                },
                tok_a,
                tok_b,
            ),
        ];

        for (venue, t_in, t_out) in cases {
            assert_exhaustive(venue);
            let leg = SwapBatchLeg {
                pool_address: pool,
                token_in: AssetId::erc20(chain, t_in),
                token_out: AssetId::erc20(chain, t_out),
                amount_in: U256::from(10_000u64),
                min_amount_out: U256::from(9_500u64),
                venue,
            };
            let direct_plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: leg.token_in,
                token_out: leg.token_out,
                total_amount_in: leg.amount_in,
                deadline: DEADLINE,
                legs: std::slice::from_ref(&leg),
                zero_reset_tokens: &zero_reset,
            };
            let fast_direct =
                estimate_swap_batch_envelope(&direct_plan, SwapBatchBackend::DirectHolder);
            let ref_direct = materialized_direct_or_private_estimate(
                &direct_plan,
                SwapBatchBackend::DirectHolder,
            );
            assert_eq!(
                fast_direct.is_ok(),
                ref_direct.is_ok(),
                "DirectHolder Ok/Err mismatch for venue {}",
                venue.venue_name()
            );
            if let (Ok(fast), Ok(expected)) = (fast_direct, ref_direct) {
                assert_eq!(
                    fast,
                    expected,
                    "DirectHolder envelope mismatch for venue {}",
                    venue.venue_name()
                );
            }

            let priv_plan = SwapBatchPlan {
                executor: EXECUTOR,
                ..direct_plan
            };
            let fast_priv = estimate_swap_batch_envelope(
                &priv_plan,
                SwapBatchBackend::PrivateExecutor { guard: GUARD },
            )
            .map_err(|e| format!("fast private failed for {}: {e}", venue.venue_name()))?;
            let ref_priv = materialized_direct_or_private_estimate(
                &priv_plan,
                SwapBatchBackend::PrivateExecutor { guard: GUARD },
            )
            .map_err(|e| format!("ref private failed for {}: {e}", venue.venue_name()))?;
            assert_eq!(
                fast_priv,
                ref_priv,
                "PrivateExecutor envelope mismatch for venue {}",
                venue.venue_name()
            );

            for (plan_ref, label) in [(&direct_plan, "holder"), (&priv_plan, "executor")] {
                for delta_math in [None, Some(MATH)] {
                    let cfg = SwapVmConfig {
                        guard: GUARD,
                        delta_math,
                    };
                    let fast_w =
                        estimate_swap_batch_envelope(plan_ref, SwapBatchBackend::Weiroll(cfg))
                            .map_err(|e| {
                                format!(
                                    "fast weiroll ({label}) failed for {}: {e}",
                                    venue.venue_name()
                                )
                            })?;
                    let ref_w = estimate_weiroll_via_program(plan_ref, cfg).map_err(|e| {
                        format!(
                            "ref weiroll ({label}) failed for {}: {e}",
                            venue.venue_name()
                        )
                    })?;
                    assert_eq!(
                        fast_w,
                        ref_w,
                        "Weiroll ({label}, math={}) envelope mismatch for venue {}",
                        delta_math.is_some(),
                        venue.venue_name()
                    );
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies spill boundaries, USDT resets, Permit2, residual sweeps, and E4005"
    )]
    #[test]
    fn fused_envelope_estimator_matches_materialized_splits_chains_usdt_permit2_and_spill()
    -> Result<(), String> {
        use crate::swap_batch::{CANONICAL_PERMIT2_ADDRESS, MAINNET_USDT_ADDRESS};

        let chain = Chain::EthereumMainnet;
        let tok_out = AssetId::erc20(chain, addr_seed(9_000));
        let usdt = AssetId::erc20(chain, MAINNET_USDT_ADDRESS);
        let extra_reset = addr_seed(7_777);
        let mut zero_reset = BTreeSet::new();
        zero_reset.insert((chain, extra_reset));

        // 1. Cross the 16-key FastApprovalTotals spill boundary on both ERC-20 and Permit2.
        for count in [1usize, 10, 16, 17, 64] {
            let mut legs = Vec::with_capacity(count);
            for i in 0..count {
                let seed = u32::try_from(100usize.saturating_add(i))
                    .map_err(|_| "seed overflow".to_owned())?;
                let venue = if i % 4 == 0 {
                    SwapVenueEncoding::Balancer {
                        router: addr_seed(seed),
                        pool: addr_seed(seed.saturating_add(500)),
                        permit2: CANONICAL_PERMIT2_ADDRESS,
                    }
                } else {
                    SwapVenueEncoding::UniV3 {
                        router: addr_seed(seed),
                        fee_ppm: 500,
                        has_deadline: i % 2 == 1,
                    }
                };
                legs.push(SwapBatchLeg {
                    pool_address: addr_seed(seed.saturating_add(1_000)),
                    token_in: usdt,
                    token_out: tok_out,
                    amount_in: U256::from(1_000u64),
                    min_amount_out: U256::from(950u64),
                    venue,
                });
            }
            let total_in = U256::from(1_000u64).saturating_mul(U256::from(
                u64::try_from(count).map_err(|_| "count overflow".to_owned())?,
            ));
            let direct_plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: usdt,
                token_out: tok_out,
                total_amount_in: total_in,
                deadline: DEADLINE,
                legs: &legs,
                zero_reset_tokens: &zero_reset,
            };
            assert_eq!(
                estimate_swap_batch_envelope(&direct_plan, SwapBatchBackend::DirectHolder)
                    .map_err(|e| e.to_string())?,
                materialized_direct_or_private_estimate(
                    &direct_plan,
                    SwapBatchBackend::DirectHolder
                )
                .map_err(|e| e.to_string())?,
                "DirectHolder spill mismatch at N={count}"
            );
            let priv_plan = SwapBatchPlan {
                executor: EXECUTOR,
                ..direct_plan
            };
            assert_eq!(
                estimate_swap_batch_envelope(
                    &priv_plan,
                    SwapBatchBackend::PrivateExecutor { guard: GUARD }
                )
                .map_err(|e| e.to_string())?,
                materialized_direct_or_private_estimate(
                    &priv_plan,
                    SwapBatchBackend::PrivateExecutor { guard: GUARD }
                )
                .map_err(|e| e.to_string())?,
                "PrivateExecutor spill mismatch at N={count}"
            );
        }

        // 2. Multi-hop chain with intermediate Erc4626 guard, explicit zero-reset, residual sweep,
        //    and terminal settle-to-holder (`Balancer` has no explicit recipient).
        let tok_mid1 = AssetId::erc20(chain, extra_reset);
        let tok_mid2 = AssetId::erc20(chain, addr_seed(7_778));
        let chain_legs = [
            SwapBatchLeg {
                pool_address: addr_seed(801),
                token_in: usdt,
                token_out: tok_mid1,
                amount_in: U256::from(5_000u64),
                min_amount_out: U256::from(4_000u64),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
            },
            SwapBatchLeg {
                pool_address: addr_seed(802),
                token_in: tok_mid1,
                token_out: tok_mid2,
                amount_in: U256::from(3_000u64), // leaves 1_000 residual in tok_mid1!
                min_amount_out: U256::from(2_500u64),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: false },
            },
            SwapBatchLeg {
                pool_address: addr_seed(803),
                token_in: tok_mid2,
                token_out: tok_out,
                amount_in: U256::from(2_000u64), // leaves 500 residual in tok_mid2!
                min_amount_out: U256::from(1_900u64),
                venue: SwapVenueEncoding::Balancer {
                    router: addr_seed(804),
                    pool: addr_seed(805),
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
            },
        ];
        let priv_chain = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: EXECUTOR,
            token_in: usdt,
            token_out: tok_out,
            total_amount_in: U256::from(5_000u64),
            deadline: DEADLINE,
            legs: &chain_legs,
            zero_reset_tokens: &zero_reset,
        };
        assert_eq!(
            estimate_swap_batch_envelope(
                &priv_chain,
                SwapBatchBackend::PrivateExecutor { guard: GUARD }
            )
            .map_err(|e| e.to_string())?,
            materialized_direct_or_private_estimate(
                &priv_chain,
                SwapBatchBackend::PrivateExecutor { guard: GUARD }
            )
            .map_err(|e| e.to_string())?,
            "PrivateExecutor multi-hop chain with residual sweeps & local boundaries mismatch"
        );
        // DirectHolder must refuse the same chain with E4005 because of Erc4626.
        let direct_chain = SwapBatchPlan {
            executor: HOLDER,
            ..priv_chain
        };
        assert!(matches!(
            estimate_swap_batch_envelope(&direct_chain, SwapBatchBackend::DirectHolder),
            Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                ..
            })
        ));
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies fail-closed error parity across invalid venue, cap, and conservation inputs"
    )]
    #[test]
    fn fused_envelope_estimator_fail_closed_error_parity() {
        use crate::swap_batch::{CANONICAL_PERMIT2_ADDRESS, MAX_PERMIT2_AMOUNT_U160};

        let chain = Chain::Base;
        let tok_in = AssetId::erc20(chain, addr_seed(1));
        let tok_out = AssetId::erc20(chain, addr_seed(2));
        let pool = addr_seed(3);
        let router = addr_seed(4);
        let zero_reset = BTreeSet::new();

        let valid_leg = SwapBatchLeg {
            pool_address: pool,
            token_in: tok_in,
            token_out: tok_out,
            amount_in: U256::from(1_000u64),
            min_amount_out: U256::from(900u64),
            venue: SwapVenueEncoding::UniV3 {
                router,
                fee_ppm: 500,
                has_deadline: false,
            },
        };

        let invalid_legs: Vec<SwapBatchLeg> = vec![
            // Zero router
            SwapBatchLeg {
                venue: SwapVenueEncoding::UniV2 {
                    router: Address::ZERO,
                },
                ..valid_leg
            },
            // Multicall3 router
            SwapBatchLeg {
                venue: SwapVenueEncoding::UniV2 {
                    router: MULTICALL3_ADDRESS,
                },
                ..valid_leg
            },
            // Zero pool_address
            SwapBatchLeg {
                pool_address: Address::ZERO,
                ..valid_leg
            },
            // Invalid UniV3 fee
            SwapBatchLeg {
                venue: SwapVenueEncoding::UniV3 {
                    router,
                    fee_ppm: 0,
                    has_deadline: false,
                },
                ..valid_leg
            },
            // Invalid Curve indices
            SwapBatchLeg {
                venue: SwapVenueEncoding::CurveNg { i: 1, j: 1 },
                ..valid_leg
            },
            // Permit2 overflow (>= uint160::MAX)
            SwapBatchLeg {
                amount_in: MAX_PERMIT2_AMOUNT_U160,
                venue: SwapVenueEncoding::Balancer {
                    router,
                    pool,
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
                ..valid_leg
            },
            // Non-canonical Permit2 on Balancer
            SwapBatchLeg {
                venue: SwapVenueEncoding::Balancer {
                    router,
                    pool,
                    permit2: addr_seed(99),
                },
                ..valid_leg
            },
            // Ekubo tick spacing overflow
            SwapBatchLeg {
                venue: SwapVenueEncoding::EkuboCore {
                    router,
                    fee: 100,
                    tick_spacing: 700_000,
                    extension: Address::ZERO,
                },
                ..valid_leg
            },
            // Multicall3 approval_spender on DodoProxyWithFunding
            SwapBatchLeg {
                venue: SwapVenueEncoding::DodoProxyWithFunding {
                    proxy: router,
                    pool,
                    approval_spender: MULTICALL3_ADDRESS,
                    sell_base: true,
                },
                ..valid_leg
            },
            // U256::MAX approval cap violation
            SwapBatchLeg {
                amount_in: U256::MAX,
                ..valid_leg
            },
        ];

        for leg in &invalid_legs {
            let direct_plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: HOLDER,
                token_in: tok_in,
                token_out: tok_out,
                total_amount_in: leg.amount_in,
                deadline: DEADLINE,
                legs: std::slice::from_ref(leg),
                zero_reset_tokens: &zero_reset,
            };
            assert!(
                estimate_swap_batch_envelope(&direct_plan, SwapBatchBackend::DirectHolder).is_err(),
                "DirectHolder must fail closed for invalid leg {:?}",
                leg.venue
            );
            assert!(
                prepare_direct(&direct_plan).is_err(),
                "prepare_direct reference must fail closed for invalid leg {:?}",
                leg.venue
            );

            let priv_plan = SwapBatchPlan {
                executor: EXECUTOR,
                ..direct_plan
            };
            assert!(
                estimate_swap_batch_envelope(
                    &priv_plan,
                    SwapBatchBackend::PrivateExecutor { guard: GUARD }
                )
                .is_err(),
                "PrivateExecutor must fail closed for invalid leg {:?}",
                leg.venue
            );
            assert!(
                prepare_private(&priv_plan, GUARD).is_err(),
                "prepare_private reference must fail closed for invalid leg {:?}",
                leg.venue
            );
        }

        // Deadline == 0 refused on PrivateExecutor.
        let zero_deadline = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: EXECUTOR,
            token_in: tok_in,
            token_out: tok_out,
            total_amount_in: valid_leg.amount_in,
            deadline: 0,
            legs: std::slice::from_ref(&valid_leg),
            zero_reset_tokens: &zero_reset,
        };
        assert!(
            estimate_swap_batch_envelope(
                &zero_deadline,
                SwapBatchBackend::PrivateExecutor { guard: GUARD }
            )
            .is_err()
        );
        assert!(prepare_private(&zero_deadline, GUARD).is_err());

        // Conservation mismatch refused on both backends.
        let mismatch = SwapBatchPlan {
            total_amount_in: U256::from(2_000u64),
            deadline: DEADLINE,
            ..zero_deadline
        };
        assert!(
            estimate_swap_batch_envelope(
                &mismatch,
                SwapBatchBackend::PrivateExecutor { guard: GUARD }
            )
            .is_err()
        );
        assert!(prepare_private(&mismatch, GUARD).is_err());
        let weiroll_cfg = SwapVmConfig {
            guard: GUARD,
            delta_math: Some(MATH),
        };
        assert!(
            estimate_swap_batch_envelope(&zero_deadline, SwapBatchBackend::Weiroll(weiroll_cfg))
                .is_err()
        );
        assert!(
            estimate_swap_batch_envelope(&mismatch, SwapBatchBackend::Weiroll(weiroll_cfg))
                .is_err()
        );
        for leg in &invalid_legs {
            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: EXECUTOR,
                token_in: tok_in,
                token_out: tok_out,
                total_amount_in: leg.amount_in,
                deadline: DEADLINE,
                legs: std::slice::from_ref(leg),
                zero_reset_tokens: &zero_reset,
            };
            assert!(
                estimate_swap_batch_envelope(&plan, SwapBatchBackend::Weiroll(weiroll_cfg))
                    .is_err(),
                "Weiroll must fail closed for invalid leg {:?}",
                leg.venue
            );
            assert!(
                estimate_weiroll_via_program(&plan, weiroll_cfg).is_err(),
                "Weiroll ref must fail closed for invalid leg {:?}",
                leg.venue
            );
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verifies Weiroll pipes, zero-reset piped consumer, BurnFromCaller, spills, sweeps, and E4008"
    )]
    #[test]
    fn weiroll_envelope_estimator_pipes_spills_usdt_residuals_and_e4008_parity()
    -> Result<(), String> {
        use crate::swap_batch::{CANONICAL_PERMIT2_ADDRESS, MAINNET_USDT_ADDRESS};

        let chain = Chain::EthereumMainnet;
        let usdt = AssetId::erc20(chain, MAINNET_USDT_ADDRESS);
        let tok_out = AssetId::erc20(chain, addr_seed(9_100));
        let reset_mid = addr_seed(7_901);
        let mid2 = addr_seed(7_902);
        let mid3 = addr_seed(7_903);
        let mut zero_reset = BTreeSet::new();
        zero_reset.insert((chain, reset_mid));

        // 1. Multi-hop piped chain mixing BalanceDelta producer, zero-reset ApproveSpender piped
        //    consumer, BurnFromCaller piped consumer, residual sweep, and forward terminal leg.
        let chain_legs = [
            SwapBatchLeg {
                pool_address: addr_seed(811),
                token_in: usdt,
                token_out: AssetId::erc20(chain, reset_mid),
                amount_in: U256::from(10_000u64),
                min_amount_out: U256::from(8_000u64),
                venue: SwapVenueEncoding::CurveNg { i: 0, j: 1 },
            },
            SwapBatchLeg {
                pool_address: addr_seed(812),
                token_in: AssetId::erc20(chain, reset_mid),
                token_out: AssetId::erc20(chain, mid2),
                amount_in: U256::from(8_000u64),
                min_amount_out: U256::from(7_000u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: addr_seed(813),
                    fee_ppm: 500,
                    has_deadline: true,
                },
            },
            SwapBatchLeg {
                pool_address: addr_seed(814),
                token_in: AssetId::erc20(chain, mid2),
                token_out: AssetId::erc20(chain, mid3),
                amount_in: U256::from(7_000u64),
                min_amount_out: U256::from(6_500u64),
                venue: SwapVenueEncoding::Erc4626 { is_deposit: false },
            },
            SwapBatchLeg {
                pool_address: addr_seed(815),
                token_in: AssetId::erc20(chain, mid3),
                token_out: tok_out,
                amount_in: U256::from(5_000u64),
                min_amount_out: U256::from(4_800u64),
                venue: SwapVenueEncoding::Balancer {
                    router: addr_seed(816),
                    pool: addr_seed(817),
                    permit2: CANONICAL_PERMIT2_ADDRESS,
                },
            },
        ];
        for executor in [HOLDER, EXECUTOR] {
            let plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor,
                token_in: usdt,
                token_out: tok_out,
                total_amount_in: U256::from(10_000u64),
                deadline: DEADLINE,
                legs: &chain_legs,
                zero_reset_tokens: &zero_reset,
            };
            for delta_math in [None, Some(MATH)] {
                let cfg = SwapVmConfig {
                    guard: GUARD,
                    delta_math,
                };
                assert_eq!(
                    estimate_swap_batch_envelope(&plan, SwapBatchBackend::Weiroll(cfg))
                        .map_err(|e| e.to_string())?,
                    estimate_weiroll_via_program(&plan, cfg).map_err(|e| e.to_string())?,
                    "Weiroll piped chain mismatch (distinct={}, math={})",
                    executor != HOLDER,
                    delta_math.is_some()
                );
            }
        }

        // 2. Cross 16-key spill boundaries in FastApprovalTotals, IntermediateBalances, and
        //    PipeSlots (N=16, 17, 19 under the 127-slot cap) and verify E4008 parity at N=20 UniV3.
        for count in [16usize, 17, 19] {
            let mut split_legs = Vec::with_capacity(count);
            let mut chain_pipe_legs = Vec::with_capacity(count);
            for i in 0..count {
                let seed = u32::try_from(2_000usize.saturating_add(i))
                    .map_err(|_| "seed overflow".to_owned())?;
                split_legs.push(SwapBatchLeg {
                    pool_address: addr_seed(seed.saturating_add(4_000)),
                    token_in: usdt,
                    token_out: tok_out,
                    amount_in: U256::from(1_000u64),
                    min_amount_out: U256::from(900u64),
                    venue: SwapVenueEncoding::Erc4626 { is_deposit: true },
                });
                let token_in = if i == 0 {
                    usdt
                } else {
                    AssetId::erc20(chain, addr_seed(seed))
                };
                let token_out = if i.saturating_add(1) == count {
                    tok_out
                } else {
                    AssetId::erc20(chain, addr_seed(seed.saturating_add(1)))
                };
                chain_pipe_legs.push(SwapBatchLeg {
                    pool_address: addr_seed(seed.saturating_add(5_000)),
                    token_in,
                    token_out,
                    amount_in: U256::from(1_000u64),
                    min_amount_out: U256::from(1_000u64),
                    venue: SwapVenueEncoding::Erc4626 { is_deposit: false },
                });
            }
            let total_split = U256::from(1_000u64).saturating_mul(U256::from(
                u64::try_from(count).map_err(|_| "count overflow".to_owned())?,
            ));
            let cfg = SwapVmConfig {
                guard: GUARD,
                delta_math: Some(MATH),
            };
            let split_plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: EXECUTOR,
                token_in: usdt,
                token_out: tok_out,
                total_amount_in: total_split,
                deadline: DEADLINE,
                legs: &split_legs,
                zero_reset_tokens: &zero_reset,
            };
            assert_eq!(
                estimate_swap_batch_envelope(&split_plan, SwapBatchBackend::Weiroll(cfg))
                    .map_err(|e| e.to_string())?,
                estimate_weiroll_via_program(&split_plan, cfg).map_err(|e| e.to_string())?,
                "Weiroll FastApprovalTotals spill mismatch at N={count}"
            );
            let pipe_plan = SwapBatchPlan {
                chain,
                holder: HOLDER,
                executor: EXECUTOR,
                token_in: usdt,
                token_out: tok_out,
                total_amount_in: U256::from(1_000u64),
                deadline: DEADLINE,
                legs: &chain_pipe_legs,
                zero_reset_tokens: &zero_reset,
            };
            assert_eq!(
                estimate_swap_batch_envelope(&pipe_plan, SwapBatchBackend::Weiroll(cfg))
                    .map_err(|e| e.to_string())?,
                estimate_weiroll_via_program(&pipe_plan, cfg).map_err(|e| e.to_string())?,
                "Weiroll PipeSlots/IntermediateBalances spill mismatch at N={count}"
            );
        }

        // 3. E4008 StateCapacityExceeded parity when state_len > WEIROLL_MAX_STATE_SLOTS (127).
        let mut overflow_legs = Vec::with_capacity(20);
        for i in 0..20usize {
            let seed = u32::try_from(6_000usize.saturating_add(i))
                .map_err(|_| "seed overflow".to_owned())?;
            overflow_legs.push(SwapBatchLeg {
                pool_address: addr_seed(seed),
                token_in: usdt,
                token_out: tok_out,
                amount_in: U256::from(1_000u64),
                min_amount_out: U256::from(900u64),
                venue: SwapVenueEncoding::UniV3 {
                    router: addr_seed(seed.saturating_add(1_000)),
                    fee_ppm: 500,
                    has_deadline: true,
                },
            });
        }
        let overflow_plan = SwapBatchPlan {
            chain,
            holder: HOLDER,
            executor: EXECUTOR,
            token_in: usdt,
            token_out: tok_out,
            total_amount_in: U256::from(20_000u64),
            deadline: DEADLINE,
            legs: &overflow_legs,
            zero_reset_tokens: &zero_reset,
        };
        let cfg = SwapVmConfig {
            guard: GUARD,
            delta_math: Some(MATH),
        };
        assert!(matches!(
            estimate_swap_batch_envelope(&overflow_plan, SwapBatchBackend::Weiroll(cfg)),
            Err(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: 128,
                max_slots: 127,
            })
        ));
        assert!(matches!(
            estimate_weiroll_via_program(&overflow_plan, cfg),
            Err(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: 128,
                max_slots: 127,
            })
        ));
        Ok(())
    }

    #[test]
    fn encode_snapshot_bundle_params_exact_abi_parity() {
        use crate::guard::BalanceFloorCheck;

        let empty = SnapshotPostConditionBundle::default();
        assert_eq!(
            encode_snapshot_bundle_params(&empty),
            Bytes::from(empty.abi_encode_params())
        );

        let populated = SnapshotPostConditionBundle {
            deadline: U256::from(DEADLINE),
            snapshotMaxSpends: vec![SnapshotMaxSpendCheck {
                token: addr_seed(1),
                account: HOLDER,
                maxSpend: U256::from(123_456u64),
            }],
            snapshotBalanceDeltas: vec![
                delta(addr_seed(2), HOLDER, U256::from(99_000u64)),
                delta(addr_seed(3), EXECUTOR, U256::ZERO),
            ],
            zeroAllowances: vec![ZeroAllowanceCheck {
                token: addr_seed(4),
                owner: EXECUTOR,
                spender: addr_seed(5),
            }],
            ..SnapshotPostConditionBundle::default()
        };
        assert_eq!(
            encode_snapshot_bundle_params(&populated),
            Bytes::from(populated.abi_encode_params())
        );

        let with_aux = SnapshotPostConditionBundle {
            balanceFloors: vec![BalanceFloorCheck {
                token: addr_seed(6),
                account: HOLDER,
                minPostBal: U256::from(1u64),
            }],
            ..populated
        };
        assert_eq!(
            encode_snapshot_bundle_params(&with_aux),
            Bytes::from(with_aux.abi_encode_params())
        );
    }
}

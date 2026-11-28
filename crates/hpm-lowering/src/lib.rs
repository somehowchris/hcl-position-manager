//! Concrete backend lowering (`Weiroll`, `Makina`, `Multicall3`, `RawCalldata`) and canonical
//! BLAKE3 `ExecutionId` sealing (`ADR-016`, `SPEC-02 §3`, `FC-01`, `FC-03`).
//!
//! Executes strictly **BEFORE** local REVM simulation (`hpm-sim`) and operator approval so that
//! the simulated bytes, operator-approved `ExecutionId`, and broadcast transaction payload are
//! cryptographically byte-identical.
//!
//! Zero first-party `dyn` trait objects (closed enum dispatch over [`ExecutionTarget`]), zero
//! `unsafe`, zero floating-point types, and zero panics/`unwrap`/`expect`/`as` casts.

pub mod error;
pub mod makina;
pub mod multicall3;
pub mod raw;
pub mod seal;
pub mod spec;
pub mod weiroll;

use alloy_primitives::U256;
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
use hpm_domain::{DiagCode, ExecutionTarget};
use hpm_execution_ir::{BackendCapFlags, LoweredBundle, LoweredPayload, backend_capabilities};

use crate::makina::lower_makina;
use crate::multicall3::lower_multicall3;
use crate::raw::lower_raw_calldata;
use crate::weiroll::compile_weiroll_program;

/// Canonical schema version for lowered execution envelopes (`"1.0.0"`).
pub const LOWERING_SCHEMA_VERSION: &str = hpm_domain::SCHEMA_VERSION;

pub use error::{LoweringError, LoweringWarning};
pub use makina::{
    CaliberInstruction, DebtPositionKind, MEDICI_V1_ODD_SENTINEL, MakinaMerkleTree,
    MerkleOddPadding, compute_commands_hash, compute_makina_core_v2_leaf, compute_makina_leaf,
    compute_makina_x_leaf, compute_masked_state_hash, compute_medici_v1_leaf,
    compute_merkle_root_from_proof, compute_slot_index_bitmap,
    encode_caliber_account_for_position_calldata, encode_caliber_manage_position_calldata,
    encode_medici_v1_calldata, hash_sorted_pair, verify_merkle_proof,
};
pub use multicall3::{
    ERC20_APPROVE_SELECTOR, ERC20_TRANSFER_FROM_SELECTOR, ERC20_TRANSFER_SELECTOR,
    MULTICALL3_ADDRESS, encode_multicall3_envelope, is_erc20_bool_return_selector,
    verify_multicall3_erc20_return_data,
};
pub use seal::{
    BroadcastReceiptStatus, SealedBundle, attach_sealed_to_atomic_bundle, compute_approval_digest,
    compute_policy_proof_hash, seal_lowered_bundle, verify_execution_id_byte_identity,
    verify_sealed_bundle_for_broadcast,
};
pub use spec::{
    ArgMutability, AtomicityRequirement, CallArg, CallArgRole, CallFailureMode, CallKind,
    CallerContextRequirement, LoweringCall, LoweringPolicy, LoweringRequest, MAINNET_USDT_ADDRESS,
    MakinaContext, MakinaInstructionMetadata, OptionalClaimPolicy, ReturnCaptureMode,
    ReturnDataShape, SafeErc20ReturnPolicy,
};
pub use weiroll::{
    DecodedWeirollCommand, SlotCommitment, WEIROLL_ALLOWED_FLAGS_MASK, WEIROLL_CALLTYPE_MASK,
    WEIROLL_DYNAMIC_SLOT_BIT, WEIROLL_END_OF_ARGS, WEIROLL_FLAG_EXTENDED_COMMAND,
    WEIROLL_FLAG_TUPLE_RETURN, WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK, WEIROLL_MAX_STATE_SLOTS,
    WEIROLL_NO_OUTPUT, WEIROLL_RESERVED_SLOT, WeirollEncodedProgram,
    abi_encode_weiroll_dynamic_bytes, compile_weiroll_program as encode_weiroll_program,
    decode_weiroll_command_word, encode_weiroll_command_word, validate_weiroll_command_word,
    validate_weiroll_program,
};

sol! {
    /// Standard Weiroll VM entrypoint `execute(bytes32[] commands, bytes[] state)`.
    function execute(bytes32[] commands, bytes[] state) external payable returns (bytes[]);
}

/// Lowers a [`LoweringRequest`] into a concrete, sealed [`SealedBundle`] via static closed-enum
/// dispatch over [`ExecutionTarget`] (zero `dyn`).
///
/// Enforces:
/// - `BackendCapFlags` capability matrix checks (`E4005`);
/// - `FC-03` selector/flag/spender/recipient/`DELEGATECALL` pinning (`E5005`);
/// - Makina slot-index MSB-first bitmap & pre-sim active Merkle root verification (`E5015`);
/// - Multicall3 `allowFailure = false`, caller-context, and ERC-20 return guards;
/// - Exact native ETH conservation;
/// - Canonical BLAKE3 [`hpm_domain::ExecutionId`] sealing (`FC-01`).
///
/// # Errors
///
/// Returns [`LoweringError`] on any capability, availability, capacity, policy, or Merkle root
/// check failure.
pub fn lower_bundle(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<SealedBundle, LoweringError> {
    let _span = tracing::debug_span!(
        "hpm_lowering.lower_bundle",
        bundle_id = request.bundle_id,
        chain = %request.chain,
        target = ?request.target,
        call_count = request.calls.len(),
    )
    .entered();

    let (payload, encoded_envelope, warnings) = match request.target {
        ExecutionTarget::Weiroll => lower_weiroll_target(request, policy)?,
        ExecutionTarget::Makina { dialect } => lower_makina(request, dialect, policy)?,
        ExecutionTarget::Multicall3 => lower_multicall3(request, policy)?,
        ExecutionTarget::RawCalldata => lower_raw_calldata(request, policy)?,
    };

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
        payload,
    };

    Ok(seal_lowered_bundle(bundle, encoded_envelope, warnings))
}

fn lower_weiroll_target(
    request: &LoweringRequest,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    let caps = backend_capabilities(ExecutionTarget::Weiroll);
    let mut sum_value = U256::ZERO;
    for (idx, call) in request.calls.iter().enumerate() {
        if call.caller_context == CallerContextRequirement::RequiresOriginMsgSender
            && !caps
                .flags
                .contains(BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER)
        {
            return Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                target: ExecutionTarget::Weiroll,
                capability: "PRESERVES_ORIGIN_MSG_SENDER",
                detail: format!(
                    "call #{idx} requires msg.sender == originating EOA, but Weiroll VM executes calls from the VM/smart-account address"
                ),
            });
        }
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

    let encoded = compile_weiroll_program(&request.calls, policy)?;
    let envelope = Bytes::from(
        executeCall {
            commands: encoded.commands.clone(),
            state: encoded
                .state
                .iter()
                .cloned()
                .map(alloy_primitives::Bytes::from)
                .collect(),
        }
        .abi_encode(),
    );
    let payload = LoweredPayload::Weiroll {
        commands: encoded.commands,
        state: encoded.state,
    };
    Ok((payload, envelope, Vec::new()))
}

/// Populates pinned contract & proxy implementation codehashes from `registry` (`FC-02`).
///
/// Binds every touched call target, executor, and primary target address onto `request` so
/// `ExecutionId` cryptographically commits deployed runtime & implementation identities.
/// Returns the number of manifest entries bound.
pub fn pin_registry_codehashes(
    request: &mut LoweringRequest,
    registry: &hpm_registry::ContractRegistry,
) -> usize {
    let chain_id = request.chain.chain_id();
    let mut bound = 0usize;
    let mut addrs = Vec::with_capacity(request.calls.len().saturating_add(2));
    addrs.push(request.executor);
    addrs.push(request.target_address);
    for call in &request.calls {
        addrs.push(call.target);
    }

    for addr in addrs {
        if let Some(verified) = registry.get_by_address(chain_id, addr) {
            if request
                .verified_codehashes
                .insert(addr, verified.codehash)
                .is_none()
            {
                bound = bound.saturating_add(1);
            }
            if let Some(impl_hash) = verified.implementation_codehash {
                let impl_key = verified.implementation.unwrap_or(addr);
                let _ = request.verified_impl_codehashes.insert(impl_key, impl_hash);
            }
        }
    }
    bound
}

//! Enso/Standard Weiroll 32-byte command encoder, 127-slot state allocator, and strict `FC-03`
//! unpinned-mode, canonical ABI role derivation, bounded-numeric, and `DELEGATECALL` validator
//! (`SPEC-02 §3.2`).
//!
//! Layout of a 32-byte Weiroll command word (MSB -> LSB):
//! - `bytes[0..4]`  : 4-byte Solidity function selector (pinned!)
//! - `bytes[4]`     : 1-byte command flags (`0x03` calltype | `0x40` extended | `0x80` tuple)
//! - `bytes[5..11]` : 6 x 1-byte input state slot descriptors (`0xFF` = `END_OF_ARGS`)
//! - `bytes[11]`    : 1-byte output state slot descriptor (`0xFF` = `NO_OUTPUT`)
//! - `bytes[12..32]`: 20-byte target contract address
//!
//! **FC-03 Security Rules:**
//! 1. Enso Weiroll's unchecked calldata override bits (`0x3C`, bits 2..=5) bypass command-word
//!    selector pinning by sourcing full calldata from a state slot and are STRICTLY FORBIDDEN (`E5005`).
//! 2. Pinned Enso VM (`EnsoBuild/enso-weiroll/contracts/VM.sol`) does NOT implement `DELEGATECALL`
//!    (`FLAG_CT_DELEGATECALL` reverts with `"Invalid calltype"`), so `WeirollDialect::EnsoPinnedVm`
//!    unconditionally rejects `DELEGATECALL` (`E4005`).
//! 3. Sensitive argument positions (`Recipient`, `Spender`, `TargetAddress`, `TokenAddress`) are
//!    derived from verified target + canonical ABI signatures (never trusting caller-supplied role
//!    labels!), must be pinned canonical 20-byte `StaticWord`s (never `RuntimeReturn`), and
//!    `MutableBounded` slots must carry an enforceable `[min, max]` interval containing the value.

pub use crate::swap_batch::lower_swap_batch_to_weiroll;

use alloy_primitives::{Address, B256, U256};
use bytes::{Bytes, BytesMut};
use hpm_domain::{DiagCode, ExecutionTarget, RawCalldataPolicy};
use serde::{Deserialize, Serialize};
use smallvec::{SmallVec, smallvec};

use crate::error::LoweringError;
use crate::makina::abi_padded_len;
use crate::spec::{
    ArgMutability, CallArg, CallArgRole, CallKind, CallList, LoweringCall, LoweringPolicy,
    ReturnCaptureMode, ReturnDataShape, UnpinnedSlotPolicy,
};

/// Maximum addressable Weiroll state slots (`0..=126`; `0x7F` and `0xFF` are reserved sentinels).
pub const WEIROLL_MAX_STATE_SLOTS: usize = 127;
/// Sentinel byte for unused input slot descriptors.
pub const WEIROLL_END_OF_ARGS: u8 = 0xFF;
/// Sentinel byte indicating a command discards its return value.
pub const WEIROLL_NO_OUTPUT: u8 = 0xFF;
/// Bit 7 of a state slot descriptor marks dynamic ABI-encoded `bytes`.
pub const WEIROLL_DYNAMIC_SLOT_BIT: u8 = 0x80;
/// Reserved non-slot descriptor value (`0x7F`).
pub const WEIROLL_RESERVED_SLOT: u8 = 0x7F;
/// Bitmask for the 2-bit calltype (`0x00`..=`0x03`).
pub const WEIROLL_CALLTYPE_MASK: u8 = 0x03;
/// Bit 6 (`0x40`): command takes `7..=32` inputs stored in the immediately following 32-byte word.
pub const WEIROLL_FLAG_EXTENDED_COMMAND: u8 = 0x40;
/// Bit 7 (`0x80`): raw tuple return capture into output slot without ABI unwrapping.
pub const WEIROLL_FLAG_TUPLE_RETURN: u8 = 0x80;
/// Permitted Weiroll flag bits (`calltype 0x03 | extended 0x40 | tuple 0x80`).
pub const WEIROLL_ALLOWED_FLAGS_MASK: u8 =
    WEIROLL_CALLTYPE_MASK | WEIROLL_FLAG_EXTENDED_COMMAND | WEIROLL_FLAG_TUPLE_RETURN;
/// Forbidden Enso unpinned-calldata / reserved flag bits (`bits 2..=5 == 0x3C`).
pub const WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK: u8 = !WEIROLL_ALLOWED_FLAGS_MASK;

/// Concrete Weiroll VM dialect controlling `DELEGATECALL` capability enforcement.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Weiroll VM dialect ontology (Enso VM forbids DELEGATECALL; Makina VM allowlists libraries)"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WeirollDialect {
    /// Pinned Enso Weiroll VM (`VM.sol` reverts on `DELEGATECALL` with `"Invalid calltype"`).
    #[default]
    EnsoPinnedVm,
    /// Makina Weiroll VM (`MediciV1`, `MakinaCoreV2`, `MakinaX`) permitting allowlisted libraries.
    MakinaVerifiedVm,
}

/// Exact per-slot provenance tracked by slot index (eliminating legacy byte-equality bitmap bugs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlotCommitment {
    /// Zero-based index into `state` (`0..=126`).
    pub slot_index: u8,
    /// Whether this slot is pinned (`Checked`) or bounded-mutable (`Unchecked`) in Makina bitmaps.
    pub mutability: ArgMutability,
    /// Authoritative semantic security role derived from ABI signature and verified against `FC-03`.
    pub role: CallArgRole,
    /// Fixed 32-byte word vs dynamic ABI-encoded `bytes`.
    pub shape: ReturnDataShape,
}

/// Decoded components of a 32-byte Weiroll command word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodedWeirollCommand {
    /// 4-byte pinned function selector.
    pub selector: [u8; 4],
    /// Raw 1-byte flags field.
    pub flags: u8,
    /// Decoded calltype (`DelegateCall`, `Call`, `StaticCall`, `CallWithValue`).
    pub call_kind: CallKind,
    /// Inline 6 input slot descriptors (`0xFF` = unused).
    pub input_slots: [u8; 6],
    /// Output slot descriptor (`0xFF` = discard).
    pub output_slot: u8,
    /// 20-byte target contract address.
    pub target: Address,
}

impl DecodedWeirollCommand {
    /// Returns `true` iff the extended-command flag (`0x40`) is set.
    #[must_use]
    pub const fn is_extended(self) -> bool {
        (self.flags & WEIROLL_FLAG_EXTENDED_COMMAND) != 0
    }

    /// Returns `true` iff the tuple-return flag (`0x80`) is set.
    #[must_use]
    pub const fn is_tuple_return(self) -> bool {
        (self.flags & WEIROLL_FLAG_TUPLE_RETURN) != 0
    }
}

/// Compiled Weiroll command sequence, state array, and exact slot-index commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WeirollEncodedProgram {
    /// 32-byte Weiroll command words (including extended descriptor words where required).
    pub commands: Vec<B256>,
    /// Initial state array (`len <= 127`).
    pub state: Vec<Bytes>,
    /// One [`SlotCommitment`] per index in `state`, preserving exact index identity.
    pub commitments: Vec<SlotCommitment>,
}

/// Derives the authoritative [`CallArgRole`] for `(target, selector, arg_index)` from verified
/// policy schemas and canonical EVM protocol ABI signatures (ERC-20, ERC-4626, Aave v3, Permit2).
///
/// Prevents callers from bypassing `FC-03` spender/recipient pinning by labeling sensitive ABI
/// positions as `GenericStaticWord` or wiring them via `RuntimeReturn`.
#[must_use]
pub fn derive_canonical_arg_role(
    target: Address,
    selector: [u8; 4],
    arg_index: usize,
    policy: &LoweringPolicy,
) -> Option<CallArgRole> {
    if let Some(schema) = policy.verified_selector_roles.get(&(target, selector))
        && let Some(&role) = schema.get(arg_index)
    {
        return Some(role);
    }

    match (selector, arg_index) {
        // ERC-20 transfer (arg 0), transferFrom & ERC-4626 deposit/mint/withdraw/redeem (arg 1),
        // Aave v3 supply/withdraw (arg 2), repay (arg 3), borrow (arg 4)
        ([0xa9, 0x05, 0x9c, 0xbb], 0)
        | (
            [0x23, 0xb8, 0x72, 0xdd]
            | [0x6e, 0x55, 0x3f, 0x65]
            | [0x94, 0xbf, 0x80, 0x4d]
            | [0xb4, 0x60, 0xaf, 0x94]
            | [0xba, 0x08, 0x76, 0x52],
            1,
        )
        | ([0x61, 0x7b, 0xa0, 0x37] | [0x69, 0x32, 0x8d, 0xec], 2)
        | ([0x57, 0x3a, 0xde, 0x81], 3)
        | ([0xa4, 0x15, 0xbc, 0xad], 4) => Some(CallArgRole::Recipient),

        // ERC-20 approve(address spender, uint256 value) -> 0x095ea7b3
        ([0x09, 0x5e, 0xa7, 0xb3], 0)
        // Permit2 approve(address token, address spender, uint160 amount, uint48 exp) -> 0x87517c45
        | ([0x87, 0x51, 0x7c, 0x45], 1) => Some(CallArgRole::Spender),

        // transferFrom `from` / ERC-4626 `owner`
        ([0x23, 0xb8, 0x72, 0xdd], 0)
        | ([0xb4, 0x60, 0xaf, 0x94] | [0xba, 0x08, 0x76, 0x52], 2) => {
            Some(CallArgRole::TargetAddress)
        }

        // Aave v3 / Permit2 `asset` / `token` arg 0
        (
            [0x61, 0x7b, 0xa0, 0x37]
            | [0x69, 0x32, 0x8d, 0xec]
            | [0x57, 0x3a, 0xde, 0x81]
            | [0xa4, 0x15, 0xbc, 0xad]
            | [0x87, 0x51, 0x7c, 0x45],
            0,
        ) => Some(CallArgRole::TokenAddress),

        // Canonical numeric amount positions
        ([0xa9, 0x05, 0x9c, 0xbb] | [0x09, 0x5e, 0xa7, 0xb3] | [0x61, 0x7b, 0xa0, 0x37] | [0x69, 0x32, 0x8d, 0xec] | [0x57, 0x3a, 0xde, 0x81] | [0xa4, 0x15, 0xbc, 0xad], 1)
        | ([0x23, 0xb8, 0x72, 0xdd] | [0x87, 0x51, 0x7c, 0x45], 2)
        | ([0x6e, 0x55, 0x3f, 0x65] | [0x94, 0xbf, 0x80, 0x4d] | [0xb4, 0x60, 0xaf, 0x94] | [0xba, 0x08, 0x76, 0x52], 0) => {
            Some(CallArgRole::BoundedAmount)
        }

        _ => None,
    }
}

/// Packs a single 32-byte Weiroll command word with strict `FC-03` flag validation.
///
/// # Errors
///
/// Returns [`LoweringError::ForbiddenUnpinnedCommand`] (`E5005`) if any bit in
/// [`WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK`] (`0x3C`) is set.
pub fn encode_weiroll_command_word(
    selector: [u8; 4],
    flags: u8,
    input_slots: [u8; 6],
    output_slot: u8,
    target: Address,
) -> Result<B256, LoweringError> {
    if (flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "forbidden Enso Weiroll unpinned/reserved flag bits 0x{:02x} in flags 0x{flags:02x}",
                flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK
            ),
        });
    }

    let mut word = [0u8; 32];
    word[0..4].copy_from_slice(&selector);
    word[4] = flags;
    word[5..11].copy_from_slice(&input_slots);
    word[11] = output_slot;
    word[12..32].copy_from_slice(target.as_slice());
    Ok(B256::from(word))
}

/// Unpacks a 32-byte Weiroll command word into its exact fields without unchecked indexing.
#[must_use]
pub fn decode_weiroll_command_word(word: B256) -> DecodedWeirollCommand {
    let b = word.0;
    let selector = [b[0], b[1], b[2], b[3]];
    let flags = b[4];
    let input_slots = [b[5], b[6], b[7], b[8], b[9], b[10]];
    let output_slot = b[11];
    let target = Address::from_slice(&b[12..32]);
    DecodedWeirollCommand {
        selector,
        flags,
        call_kind: CallKind::from_weiroll_bits(flags),
        input_slots,
        output_slot,
        target,
    }
}

/// Validates a single 32-byte Weiroll command word under the pinned Enso VM dialect (`FC-03`).
///
/// # Errors
///
/// Returns [`LoweringError::ForbiddenUnpinnedCommand`], [`LoweringError::UnsupportedCapability`],
/// [`LoweringError::PolicyViolation`], or [`LoweringError::StateCapacityExceeded`] on violation.
pub fn validate_weiroll_command_word(
    word: B256,
    state_len: usize,
    policy: &LoweringPolicy,
) -> Result<DecodedWeirollCommand, LoweringError> {
    validate_weiroll_command_word_for_dialect(word, state_len, WeirollDialect::EnsoPinnedVm, policy)
}

/// Validates a single 32-byte Weiroll command word for a specific [`WeirollDialect`].
///
/// # Errors
///
/// Returns [`LoweringError`] on `FC-03` unpinned flag bits, Enso `DELEGATECALL` rejection,
/// unallowlisted Makina `DELEGATECALL`, unallowlisted selector, or out-of-range slot indices.
pub fn validate_weiroll_command_word_for_dialect(
    word: B256,
    state_len: usize,
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<DecodedWeirollCommand, LoweringError> {
    if state_len > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state_len,
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }

    let decoded = decode_weiroll_command_word(word);

    // FC-03 Guard 1: forbid bits 2..=5 (0x3C) — includes Enso raw-data selector bypass mode!
    if (decoded.flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "command flags 0x{:02x} set forbidden unpinned/raw-data bits 0x{:02x}",
                decoded.flags,
                decoded.flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK
            ),
        });
    }

    // FC-03 Guard 2: forbid zero fallback selector unless raw calldata is explicitly permitted.
    if decoded.selector == [0u8; 4] && policy.raw_calldata == RawCalldataPolicy::Disallowed {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: "zero selector 0x00000000 is forbidden without explicit raw_calldata policy"
                .to_owned(),
        });
    }

    // FC-03 Guard 3: pin effective selector against optional policy allowlist.
    if let Some(allowed) = &policy.allowed_selectors
        && !allowed.contains(&decoded.selector)
    {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "selector 0x{} is not in policy allowed_selectors",
                hex::encode(decoded.selector)
            ),
        });
    }

    // Guard 4: pinned Enso VM does NOT implement DELEGATECALL; Makina requires allowlist.
    if decoded.call_kind == CallKind::DelegateCall {
        match dialect {
            WeirollDialect::EnsoPinnedVm => {
                return Err(LoweringError::UnsupportedCapability {
                    code: DiagCode::E4005,
                    target: ExecutionTarget::Weiroll,
                    capability: "SUPPORTS_DELEGATECALL",
                    detail: "pinned Enso Weiroll VM does not support DELEGATECALL (reverts with Invalid calltype)"
                        .to_owned(),
                });
            }
            WeirollDialect::MakinaVerifiedVm => {
                if !policy.delegatecall_allowlist.contains(&decoded.target) {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "DELEGATECALL target {} is not in delegatecall_allowlist",
                            decoded.target
                        ),
                    });
                }
            }
        }
    }

    // Guard 5: target address cannot be address(0).
    if decoded.target.is_zero() {
        return Err(LoweringError::InvalidCallSpec(
            "Weiroll command target cannot be address(0)".to_owned(),
        ));
    }

    // Guard 6: CallWithValue requires a valid fixed-word value slot at input 0 (unless extended).
    if decoded.call_kind == CallKind::CallWithValue && !decoded.is_extended() {
        let val_slot = decoded.input_slots[0];
        if val_slot == WEIROLL_END_OF_ARGS || (val_slot & WEIROLL_DYNAMIC_SLOT_BIT) != 0 {
            return Err(LoweringError::InvalidCallSpec(
                "CallWithValue requires a fixed 32-byte value descriptor in input slot 0"
                    .to_owned(),
            ));
        }
    }

    // Guard 7: validate inline input descriptors (when not extended) and output descriptor.
    if !decoded.is_extended() {
        for slot in decoded.input_slots {
            validate_slot_descriptor(slot, state_len)?;
        }
    }
    validate_slot_descriptor(decoded.output_slot, state_len)?;

    Ok(decoded)
}

/// Validates a complete Weiroll `(commands, state)` program under the pinned Enso VM dialect.
///
/// # Errors
///
/// Returns [`LoweringError`] if any command word, extended descriptor word, or state slot fails
/// `FC-03` or bounds verification.
pub fn validate_weiroll_program(
    commands: &[B256],
    state: &[Bytes],
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    validate_weiroll_program_for_dialect(commands, state, WeirollDialect::EnsoPinnedVm, policy)
}

/// Validates a complete Weiroll `(commands, state)` program for a specific [`WeirollDialect`].
///
/// # Errors
///
/// Returns [`LoweringError`] on any command, flag, dialect capability, or state slot violation.
pub fn validate_weiroll_program_for_dialect(
    commands: &[B256],
    state: &[Bytes],
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    if state.len() > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state.len(),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }

    let mut idx: usize = 0;
    while let Some(&word) = commands.get(idx) {
        let decoded =
            validate_weiroll_command_word_for_dialect(word, state.len(), dialect, policy)?;
        idx = idx.saturating_add(1);
        if decoded.is_extended() {
            let ext_word = commands.get(idx).ok_or_else(|| {
                LoweringError::InvalidCallSpec(
                    "extended Weiroll command missing trailing 32-byte argument word".to_owned(),
                )
            })?;
            if decoded.call_kind == CallKind::CallWithValue {
                let first_slot = ext_word.0[0];
                if first_slot == WEIROLL_END_OF_ARGS || (first_slot & WEIROLL_DYNAMIC_SLOT_BIT) != 0
                {
                    return Err(LoweringError::InvalidCallSpec(
                        "extended CallWithValue requires a fixed 32-byte value descriptor at byte 0"
                            .to_owned(),
                    ));
                }
            }
            for &slot in &ext_word.0 {
                validate_slot_descriptor(slot, state.len())?;
            }
            idx = idx.saturating_add(1);
        }
    }

    Ok(())
}

/// Compiles a slice of typed [`LoweringCall`]s into a selector-pinned Enso Weiroll program with
/// exact slot-index [`SlotCommitment`] tracking (`SPEC-02 §3.2`, `FC-03`).
///
/// # Errors
///
/// Returns [`LoweringError`] on `FC-03` violations, Enso `DELEGATECALL` rejection, `E4007`
/// `AfterReceipt` references, `E4008` state capacity overflow (`> 127`), or invalid call specs.
pub fn compile_weiroll_program(
    calls: &[LoweringCall],
    policy: &LoweringPolicy,
) -> Result<WeirollEncodedProgram, LoweringError> {
    compile_weiroll_program_for_dialect(calls, WeirollDialect::EnsoPinnedVm, policy)
}

/// Closed-form Weiroll ABI sizing metrics computed without materializing state slots or commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WeirollProgramShape {
    pub(crate) commands_len: usize,
    pub(crate) state_len: usize,
    pub(crate) state_tail_bytes: usize,
}

/// Validates `calls` and computes exact Weiroll ABI sizing (`commands_len`, `state_len`,
/// `state_tail_bytes`) with zero command/state materialization.
pub(crate) fn estimate_weiroll_program_shape(
    calls: &[LoweringCall],
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<WeirollProgramShape, LoweringError> {
    if calls.is_empty() {
        return Err(LoweringError::InvalidCallSpec(
            "cannot lower empty Weiroll call list".to_owned(),
        ));
    }

    let mut shape = WeirollProgramShape {
        commands_len: 0,
        state_len: 0,
        state_tail_bytes: 0,
    };
    let mut call_return_shapes: SmallVec<[Option<ReturnDataShape>; 16]> =
        smallvec![None; calls.len()];

    for (call_idx, call) in calls.iter().enumerate() {
        let selector = validate_estimated_weiroll_header(call_idx, call, dialect, policy)?;
        let arg_desc_count = count_estimated_call_args(
            call_idx,
            call,
            selector,
            policy,
            &call_return_shapes,
            &mut shape,
        )?;
        match call.return_mode {
            ReturnCaptureMode::Discard => {}
            ReturnCaptureMode::FixedWord => {
                push_estimated_slot(&mut shape, 32)?;
                if let Some(entry) = call_return_shapes.get_mut(call_idx) {
                    *entry = Some(ReturnDataShape::Fixed32);
                }
            }
            ReturnCaptureMode::DynamicBytes | ReturnCaptureMode::RawTuple => {
                push_estimated_slot(&mut shape, 32)?;
                if let Some(entry) = call_return_shapes.get_mut(call_idx) {
                    *entry = Some(ReturnDataShape::DynamicBytes);
                }
            }
        }
        shape.commands_len =
            shape
                .commands_len
                .saturating_add(if arg_desc_count > 6 { 2 } else { 1 });
    }

    Ok(shape)
}

const fn push_estimated_slot(
    shape: &mut WeirollProgramShape,
    slot_byte_len: usize,
) -> Result<(), LoweringError> {
    let next = shape.state_len.saturating_add(1);
    if next > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: next,
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    shape.state_len = next;
    shape.state_tail_bytes = shape
        .state_tail_bytes
        .saturating_add(32)
        .saturating_add(abi_padded_len(slot_byte_len));
    Ok(())
}

fn validate_estimated_weiroll_header(
    call_idx: usize,
    call: &LoweringCall,
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<[u8; 4], LoweringError> {
    let selector = validate_weiroll_call_header(call_idx, call, dialect)?;
    if let Some(allowed) = &policy.allowed_selectors
        && !allowed.contains(&selector)
    {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "selector 0x{} is not in policy allowed_selectors",
                hex::encode(selector)
            ),
        });
    }
    if call.call_kind == CallKind::DelegateCall
        && dialect == WeirollDialect::MakinaVerifiedVm
        && !policy.delegatecall_allowlist.contains(&call.target)
    {
        return Err(LoweringError::PolicyViolation {
            code: DiagCode::E5005,
            detail: format!(
                "DELEGATECALL target {} is not in delegatecall_allowlist",
                call.target
            ),
        });
    }
    if call.target.is_zero() {
        return Err(LoweringError::InvalidCallSpec(
            "Weiroll command target cannot be address(0)".to_owned(),
        ));
    }
    Ok(selector)
}

fn count_estimated_call_args(
    call_idx: usize,
    call: &LoweringCall,
    selector: [u8; 4],
    policy: &LoweringPolicy,
    call_return_shapes: &[Option<ReturnDataShape>],
    shape: &mut WeirollProgramShape,
) -> Result<usize, LoweringError> {
    let mut arg_desc_count: usize = 0;
    if call.call_kind == CallKind::CallWithValue {
        push_estimated_slot(shape, 32)?;
        arg_desc_count = arg_desc_count.saturating_add(1);
    }

    for (arg_idx, arg) in call.args.iter().enumerate() {
        let _effective_role =
            enforce_call_arg_fc03(call_idx, arg_idx, call.target, selector, arg, policy)?;
        match arg {
            CallArg::StaticWord { .. } => {
                push_estimated_slot(shape, 32)?;
                arg_desc_count = arg_desc_count.saturating_add(1);
            }
            CallArg::DynamicBytes { data, .. } => {
                let slot_len = 32usize.saturating_add(abi_padded_len(data.len()));
                push_estimated_slot(shape, slot_len)?;
                arg_desc_count = arg_desc_count.saturating_add(1);
            }
            CallArg::AbiEncodedDynamicTail { data, .. } => {
                push_estimated_slot(shape, data.len())?;
                arg_desc_count = arg_desc_count.saturating_add(1);
            }
            CallArg::RuntimeReturn {
                from_call_index,
                shape: expected_shape,
                ..
            } => {
                if *from_call_index >= call_idx {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} references RuntimeReturn from non-preceding call #{from_call_index}"
                    )));
                }
                let Some(ret_shape) = call_return_shapes.get(*from_call_index).copied().flatten()
                else {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} references RuntimeReturn from call #{from_call_index} which discards its return"
                    )));
                };
                if ret_shape != *expected_shape {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} RuntimeReturn shape mismatch: producer is {ret_shape:?}, consumer expects {expected_shape:?}"
                    )));
                }
                arg_desc_count = arg_desc_count.saturating_add(1);
            }
            CallArg::AfterReceiptRef { boundary_id } => {
                return Err(LoweringError::InvalidAvailability {
                    code: DiagCode::E4007,
                    detail: format!(
                        "call #{call_idx} attempted to consume AfterReceipt({boundary_id:?}) inside an atomic Weiroll bundle"
                    ),
                });
            }
        }
    }

    if arg_desc_count > 32 {
        return Err(LoweringError::InvalidCallSpec(format!(
            "call #{call_idx} has {arg_desc_count} arguments (Weiroll extended command maximum is 32)"
        )));
    }
    Ok(arg_desc_count)
}

/// Compiles typed [`LoweringCall`]s into a selector-pinned Weiroll program for a concrete
/// [`WeirollDialect`].
///
/// # Errors
///
/// Returns [`LoweringError`] on `FC-03` violations, dialect capability violations, `E4007`, or `E4008`.
pub fn compile_weiroll_program_for_dialect(
    calls: &[LoweringCall],
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<WeirollEncodedProgram, LoweringError> {
    compile_weiroll_program_for_dialect_list(CallList::from_slice(calls), dialect, policy)
}

pub(crate) fn compile_weiroll_program_for_dialect_list(
    calls: CallList<'_>,
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<WeirollEncodedProgram, LoweringError> {
    if calls.is_empty() {
        return Err(LoweringError::InvalidCallSpec(
            "cannot lower empty Weiroll call list".to_owned(),
        ));
    }

    let mut est_slots: usize = 0;
    let mut est_commands: usize = 0;
    let mut est_static_words: usize = 0;
    for call in calls.iter() {
        let val_slot = usize::from(call.call_kind == CallKind::CallWithValue);
        if val_slot != 0 && !call.native_value.is_zero() {
            est_static_words = est_static_words.saturating_add(1);
        }
        let mut arg_slots: usize = 0;
        for arg in &call.args {
            match arg {
                CallArg::StaticWord { word, .. } => {
                    arg_slots = arg_slots.saturating_add(1);
                    if !word.is_zero() {
                        est_static_words = est_static_words.saturating_add(1);
                    }
                }
                CallArg::DynamicBytes { .. } | CallArg::AbiEncodedDynamicTail { .. } => {
                    arg_slots = arg_slots.saturating_add(1);
                }
                CallArg::RuntimeReturn { .. } | CallArg::AfterReceiptRef { .. } => {}
            }
        }
        let ret_slot = usize::from(call.return_mode != ReturnCaptureMode::Discard);
        est_slots = est_slots
            .saturating_add(val_slot)
            .saturating_add(arg_slots)
            .saturating_add(ret_slot);
        let desc_count = val_slot.saturating_add(call.args.len());
        est_commands = est_commands.saturating_add(if desc_count > 6 { 2 } else { 1 });
    }

    let slot_cap = est_slots.min(WEIROLL_MAX_STATE_SLOTS);
    let mut state: Vec<Bytes> = Vec::with_capacity(slot_cap);
    let mut commitments: Vec<SlotCommitment> = Vec::with_capacity(slot_cap);
    let mut commands: Vec<B256> = Vec::with_capacity(est_commands);
    let mut call_return_slots: SmallVec<[Option<(u8, ReturnDataShape)>; 16]> =
        smallvec![None; calls.len()];
    let mut word_slab = BytesMut::with_capacity(
        est_static_words
            .min(WEIROLL_MAX_STATE_SLOTS)
            .saturating_mul(32),
    );

    for (call_idx, call) in calls.iter().enumerate() {
        let selector = validate_weiroll_call_header(call_idx, call, dialect)?;
        let arg_descriptors = encode_weiroll_call_args(
            call_idx,
            call,
            selector,
            policy,
            &call_return_slots,
            &mut word_slab,
            &mut state,
            &mut commitments,
        )?;
        let (flags, output_slot) = allocate_weiroll_return_slot(
            call_idx,
            call,
            &mut state,
            &mut commitments,
            &mut call_return_slots,
        )?;
        emit_weiroll_command_words(
            selector,
            flags,
            &arg_descriptors,
            output_slot,
            call.target,
            &mut commands,
        )?;
    }

    validate_weiroll_program_for_dialect(&commands, &state, dialect, policy)?;

    Ok(WeirollEncodedProgram {
        commands,
        state,
        commitments,
    })
}

#[inline]
fn alloc_word_bytes(word_slab: &mut BytesMut, word: &[u8; 32]) -> Bytes {
    if *word == [0u8; 32] {
        return Bytes::from_static(&[0u8; 32]);
    }
    word_slab.extend_from_slice(word);
    word_slab.split_to(32).freeze()
}

fn validate_weiroll_call_header(
    call_idx: usize,
    call: &LoweringCall,
    dialect: WeirollDialect,
) -> Result<[u8; 4], LoweringError> {
    if call.raw_calldata_override.is_some() {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "call #{call_idx} attempted raw calldata override on Weiroll (forbidden by FC-03)"
            ),
        });
    }
    if call.call_kind == CallKind::DelegateCall && dialect == WeirollDialect::EnsoPinnedVm {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: ExecutionTarget::Weiroll,
            capability: "SUPPORTS_DELEGATECALL",
            detail: format!(
                "call #{call_idx} requested DELEGATECALL, unsupported by pinned Enso Weiroll VM"
            ),
        });
    }
    let selector = call
        .selector
        .ok_or_else(|| LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "call #{call_idx} missing pinned 4-byte function selector for Weiroll command"
            ),
        })?;
    if selector == [0u8; 4] {
        return Err(LoweringError::ForbiddenUnpinnedCommand {
            code: DiagCode::E5005,
            detail: format!(
                "call #{call_idx} has zero selector 0x00000000 (unpinned fallback forbidden on Weiroll)"
            ),
        });
    }
    if crate::approval::has_packed_token_recipients(selector)
        && crate::approval::has_unsafe_packed_token_recipients(call, selector)
    {
        return Err(crate::approval::public_multicall3_refusal(call_idx));
    }
    if !call.native_value.is_zero() && call.call_kind != CallKind::CallWithValue {
        return Err(LoweringError::InvalidCallSpec(format!(
            "call #{call_idx} forwards native value {} but call_kind is {:?} (expected CallWithValue)",
            call.native_value, call.call_kind
        )));
    }
    Ok(selector)
}

#[expect(
    clippy::too_many_arguments,
    reason = "borrows compilation buffers directly without allocating an intermediate wrapper"
)]
fn encode_weiroll_call_args(
    call_idx: usize,
    call: &LoweringCall,
    selector: [u8; 4],
    policy: &LoweringPolicy,
    call_return_slots: &[Option<(u8, ReturnDataShape)>],
    word_slab: &mut BytesMut,
    state: &mut Vec<Bytes>,
    commitments: &mut Vec<SlotCommitment>,
) -> Result<SmallVec<[u8; 8]>, LoweringError> {
    let mut arg_descriptors: SmallVec<[u8; 8]> = SmallVec::new();

    if call.call_kind == CallKind::CallWithValue {
        let val_bytes = alloc_word_bytes(word_slab, &call.native_value.to_be_bytes::<32>());
        let slot_idx = push_state_slot(
            state,
            commitments,
            val_bytes,
            ArgMutability::Pinned,
            CallArgRole::BoundedAmount,
            ReturnDataShape::Fixed32,
        )?;
        arg_descriptors.push(slot_idx);
    }

    for (arg_idx, arg) in call.args.iter().enumerate() {
        let effective_role =
            enforce_call_arg_fc03(call_idx, arg_idx, call.target, selector, arg, policy)?;
        match arg {
            CallArg::StaticWord {
                word, mutability, ..
            } => {
                let slot_idx = push_state_slot(
                    state,
                    commitments,
                    alloc_word_bytes(word_slab, &word.0),
                    *mutability,
                    effective_role,
                    ReturnDataShape::Fixed32,
                )?;
                arg_descriptors.push(slot_idx);
            }
            CallArg::DynamicBytes {
                data, mutability, ..
            } => {
                let encoded = abi_encode_weiroll_dynamic_bytes(data);
                let slot_idx = push_state_slot(
                    state,
                    commitments,
                    encoded,
                    *mutability,
                    effective_role,
                    ReturnDataShape::DynamicBytes,
                )?;
                arg_descriptors.push(slot_idx | WEIROLL_DYNAMIC_SLOT_BIT);
            }
            CallArg::AbiEncodedDynamicTail {
                data, mutability, ..
            } => {
                let slot_idx = push_state_slot(
                    state,
                    commitments,
                    data.slice(..),
                    *mutability,
                    effective_role,
                    ReturnDataShape::DynamicBytes,
                )?;
                arg_descriptors.push(slot_idx | WEIROLL_DYNAMIC_SLOT_BIT);
            }
            CallArg::RuntimeReturn {
                from_call_index,
                shape,
                ..
            } => {
                if *from_call_index >= call_idx {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} references RuntimeReturn from non-preceding call #{from_call_index}"
                    )));
                }
                let Some((ret_slot, ret_shape)) =
                    call_return_slots.get(*from_call_index).copied().flatten()
                else {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} references RuntimeReturn from call #{from_call_index} which discards its return"
                    )));
                };
                if ret_shape != *shape {
                    return Err(LoweringError::InvalidCallSpec(format!(
                        "call #{call_idx} RuntimeReturn shape mismatch: producer is {ret_shape:?}, consumer expects {shape:?}"
                    )));
                }
                arg_descriptors.push(ret_slot);
            }
            CallArg::AfterReceiptRef { boundary_id } => {
                return Err(LoweringError::InvalidAvailability {
                    code: DiagCode::E4007,
                    detail: format!(
                        "call #{call_idx} attempted to consume AfterReceipt({boundary_id:?}) inside an atomic Weiroll bundle"
                    ),
                });
            }
        }
    }

    if arg_descriptors.len() > 32 {
        return Err(LoweringError::InvalidCallSpec(format!(
            "call #{call_idx} has {} arguments (Weiroll extended command maximum is 32)",
            arg_descriptors.len()
        )));
    }
    Ok(arg_descriptors)
}

fn allocate_weiroll_return_slot(
    call_idx: usize,
    call: &LoweringCall,
    state: &mut Vec<Bytes>,
    commitments: &mut Vec<SlotCommitment>,
    call_return_slots: &mut [Option<(u8, ReturnDataShape)>],
) -> Result<(u8, u8), LoweringError> {
    let mut flags = call.call_kind.to_weiroll_bits();
    let scratch_mutability = ArgMutability::bounded(U256::ZERO, U256::MAX);
    let output_slot = match call.return_mode {
        ReturnCaptureMode::Discard => WEIROLL_NO_OUTPUT,
        ReturnCaptureMode::FixedWord => {
            let slot_idx = push_state_slot(
                state,
                commitments,
                Bytes::from_static(&[0u8; 32]),
                scratch_mutability,
                CallArgRole::RuntimeReturnScratch,
                ReturnDataShape::Fixed32,
            )?;
            if let Some(entry) = call_return_slots.get_mut(call_idx) {
                *entry = Some((slot_idx, ReturnDataShape::Fixed32));
            }
            slot_idx
        }
        ReturnCaptureMode::DynamicBytes => {
            let slot_idx = push_state_slot(
                state,
                commitments,
                Bytes::from_static(&[0u8; 32]),
                scratch_mutability,
                CallArgRole::RuntimeReturnScratch,
                ReturnDataShape::DynamicBytes,
            )?;
            let desc = slot_idx | WEIROLL_DYNAMIC_SLOT_BIT;
            if let Some(entry) = call_return_slots.get_mut(call_idx) {
                *entry = Some((desc, ReturnDataShape::DynamicBytes));
            }
            desc
        }
        ReturnCaptureMode::RawTuple => {
            flags |= WEIROLL_FLAG_TUPLE_RETURN;
            let slot_idx = push_state_slot(
                state,
                commitments,
                Bytes::from_static(&[0u8; 32]),
                scratch_mutability,
                CallArgRole::RuntimeReturnScratch,
                ReturnDataShape::DynamicBytes,
            )?;
            let desc = slot_idx | WEIROLL_DYNAMIC_SLOT_BIT;
            if let Some(entry) = call_return_slots.get_mut(call_idx) {
                *entry = Some((desc, ReturnDataShape::DynamicBytes));
            }
            desc
        }
    };
    Ok((flags, output_slot))
}

fn emit_weiroll_command_words(
    selector: [u8; 4],
    mut flags: u8,
    arg_descriptors: &[u8],
    output_slot: u8,
    target: Address,
    commands: &mut Vec<B256>,
) -> Result<(), LoweringError> {
    if arg_descriptors.len() <= 6 {
        let mut inline_slots = [WEIROLL_END_OF_ARGS; 6];
        for (slot_pos, &desc) in arg_descriptors.iter().enumerate() {
            if let Some(target_byte) = inline_slots.get_mut(slot_pos) {
                *target_byte = desc;
            }
        }
        let word = encode_weiroll_command_word(selector, flags, inline_slots, output_slot, target)?;
        commands.push(word);
    } else {
        flags |= WEIROLL_FLAG_EXTENDED_COMMAND;
        let word = encode_weiroll_command_word(
            selector,
            flags,
            [WEIROLL_END_OF_ARGS; 6],
            output_slot,
            target,
        )?;
        let mut ext_bytes = [WEIROLL_END_OF_ARGS; 32];
        for (slot_pos, &desc) in arg_descriptors.iter().enumerate() {
            if let Some(target_byte) = ext_bytes.get_mut(slot_pos) {
                *target_byte = desc;
            }
        }
        commands.push(word);
        commands.push(B256::from(ext_bytes));
    }
    Ok(())
}

/// Returns `true` iff any call in `calls` introduces an unpinned `MutableBounded` literal or an
/// unbounded numeric `RuntimeReturn` slot requiring an on-chain reverting `HpmPostConditionGuard`
/// economic bound in the same atomic transaction (`M2` / `FC-03`).
#[must_use]
pub(crate) fn bundle_uses_unpinned_or_runtime_numeric_slots(calls: &[LoweringCall]) -> bool {
    calls.iter().any(|call| {
        call.args.iter().any(|arg| {
            matches!(
                arg,
                CallArg::StaticWord {
                    mutability: ArgMutability::MutableBounded { .. },
                    ..
                } | CallArg::RuntimeReturn { .. }
            )
        })
    })
}

/// Enforces `FC-03` canonical ABI role derivation, pinned canonical address requirements,
/// spender/recipient allowlists, and enforceable numeric `[min, max]` bounds on `MutableBounded`.
///
/// Returns the authoritative [`CallArgRole`] (never trusting weaker caller-supplied labels).
pub(crate) fn enforce_call_arg_fc03(
    call_idx: usize,
    arg_idx: usize,
    target: Address,
    selector: [u8; 4],
    arg: &CallArg,
    policy: &LoweringPolicy,
) -> Result<CallArgRole, LoweringError> {
    crate::approval::check_approval_arg(call_idx, arg_idx, target, selector, arg)?;
    let caller_role = match arg {
        CallArg::StaticWord { role, .. }
        | CallArg::DynamicBytes { role, .. }
        | CallArg::AbiEncodedDynamicTail { role, .. }
        | CallArg::RuntimeReturn { role, .. } => *role,
        CallArg::AfterReceiptRef { .. } => CallArgRole::GenericStaticWord,
    };

    let derived = derive_canonical_arg_role(target, selector, arg_idx, policy);
    let effective_role = match derived {
        Some(d) if d.must_be_pinned() => d,
        Some(_) if caller_role.must_be_pinned() => caller_role,
        Some(d) => d,
        None => caller_role,
    };

    match arg {
        CallArg::StaticWord {
            word, mutability, ..
        } => {
            validate_static_word_fc03(
                call_idx,
                arg_idx,
                *word,
                *mutability,
                effective_role,
                policy,
            )?;
        }
        CallArg::DynamicBytes { mutability, .. } => {
            if effective_role.is_address_role() {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) must be a pinned canonical address StaticWord, not DynamicBytes"
                    ),
                });
            }
            if !matches!(mutability, ArgMutability::Pinned) {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "FC-03 violation: call #{call_idx} arg #{arg_idx} DynamicBytes cannot use MutableBounded"
                    ),
                });
            }
        }
        CallArg::AbiEncodedDynamicTail {
            data, mutability, ..
        } => {
            if effective_role.is_address_role() {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) must be a pinned canonical address StaticWord, not AbiEncodedDynamicTail"
                    ),
                });
            }
            if !matches!(mutability, ArgMutability::Pinned) {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "FC-03 violation: call #{call_idx} arg #{arg_idx} AbiEncodedDynamicTail MUST be Pinned"
                    ),
                });
            }
            if data.is_empty() || !data.len().is_multiple_of(32) {
                return Err(LoweringError::InvalidCallSpec(format!(
                    "call #{call_idx} arg #{arg_idx} AbiEncodedDynamicTail must be non-empty and 32-byte aligned (len {})",
                    data.len()
                )));
            }
        }
        CallArg::RuntimeReturn { .. } => {
            if effective_role.must_be_pinned() {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: format!(
                        "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) cannot be sourced from a RuntimeReturn; sensitive address/selector positions must be pinned StaticWords"
                    ),
                });
            }
        }
        CallArg::AfterReceiptRef { .. } => {}
    }

    Ok(effective_role)
}

fn validate_static_word_fc03(
    call_idx: usize,
    arg_idx: usize,
    word: B256,
    mutability: ArgMutability,
    effective_role: CallArgRole,
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    if effective_role.is_address_role() {
        let high_zero = word.0[0..12].iter().all(|&b| b == 0);
        if !high_zero {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) has dirty upper 12 address bytes"
                ),
            });
        }
        let addr = Address::from_slice(&word.0[12..32]);
        if addr.is_zero() {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) cannot be address(0)"
                ),
            });
        }
        if matches!(
            effective_role,
            CallArgRole::Recipient | CallArgRole::Spender
        ) && addr == crate::multicall3::MULTICALL3_ADDRESS
        {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) cannot grant custody or spending authority to public Multicall3"
                ),
            });
        }
        if effective_role == CallArgRole::Recipient
            && let Some(allowed) = &policy.allowed_recipients
            && !allowed.contains(&addr)
        {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!("recipient {addr} is not in policy allowed_recipients"),
            });
        }
        if effective_role == CallArgRole::Spender
            && let Some(allowed) = &policy.allowed_spenders
            && !allowed.contains(&addr)
        {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!("spender {addr} is not in policy allowed_spenders"),
            });
        }
    }

    if let ArgMutability::MutableBounded { min, max } = mutability {
        if policy.unpinned_slot_policy == UnpinnedSlotPolicy::PinAllSlotsInBitmap {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 / M2 violation: call #{call_idx} arg #{arg_idx} requested MutableBounded under PinAllSlotsInBitmap policy; pin the slot in the Merkle bitmap"
                ),
            });
        }
        if effective_role.must_be_pinned() || !effective_role.allows_bounded_numeric_mutability() {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} with role {effective_role:?} MUST be Pinned"
                ),
            });
        }
        if min > max {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} has inverted MutableBounded interval [{min}, {max}]"
                ),
            });
        }
        let value = U256::from_be_bytes(word.0);
        if value < min || value > max {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} value {value} falls outside enforced MutableBounded interval [{min}, {max}]"
                ),
            });
        }
    }

    Ok(())
}

/// Allocates a brand-new state slot tracked strictly by slot index (never deduplicating mutable
/// slots against pinned slots).
fn push_state_slot(
    state: &mut Vec<Bytes>,
    commitments: &mut Vec<SlotCommitment>,
    value: Bytes,
    mutability: ArgMutability,
    role: CallArgRole,
    shape: ReturnDataShape,
) -> Result<u8, LoweringError> {
    let next_idx = state.len();
    if next_idx >= WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: next_idx.saturating_add(1),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    let slot_u8 = u8::try_from(next_idx).map_err(|_| LoweringError::StateCapacityExceeded {
        code: DiagCode::E4008,
        requested: next_idx.saturating_add(1),
        max_slots: WEIROLL_MAX_STATE_SLOTS,
    })?;
    state.push(value);
    commitments.push(SlotCommitment {
        slot_index: slot_u8,
        mutability,
        role,
        shape,
    });
    Ok(slot_u8)
}

/// Validates a single 1-byte Weiroll input or output slot descriptor against `state_len`.
fn validate_slot_descriptor(descriptor: u8, state_len: usize) -> Result<(), LoweringError> {
    if descriptor == WEIROLL_END_OF_ARGS {
        return Ok(());
    }
    let slot_idx = usize::from(descriptor & 0x7F);
    if slot_idx == usize::from(WEIROLL_RESERVED_SLOT) || slot_idx >= WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: slot_idx.saturating_add(1),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    if slot_idx >= state_len {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Weiroll slot descriptor 0x{descriptor:02x} references slot {slot_idx} >= state_len {state_len}"
        )));
    }
    Ok(())
}

/// Encodes dynamic `bytes` into the exact Weiroll state slot representation:
/// `abi.encode(bytes)` without outer head offset (`len (32B BE) || payload || right-zero-pad to 32B`).
#[must_use]
pub fn abi_encode_weiroll_dynamic_bytes(raw: &[u8]) -> Bytes {
    let len_word = U256::from(raw.len()).to_be_bytes::<32>();
    let rem = raw.len() % 32;
    let pad = if rem == 0 {
        0
    } else {
        32usize.saturating_sub(rem)
    };
    let mut out = Vec::with_capacity(32usize.saturating_add(raw.len()).saturating_add(pad));
    out.extend_from_slice(&len_word);
    out.extend_from_slice(raw);
    out.resize(out.len().saturating_add(pad), 0u8);
    Bytes::from(out)
}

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
    if !policy.verified_selector_roles.is_empty()
        && let Some(schema) = policy.verified_selector_roles.get(&(target, selector))
        && let Some(&role) = schema.get(arg_index)
    {
        return Some(role);
    }

    derive_builtin_canonical_arg_role(selector, arg_index)
}

#[inline]
const fn derive_builtin_canonical_arg_role(
    selector: [u8; 4],
    arg_index: usize,
) -> Option<CallArgRole> {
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

/// SWAR mask with bit 7 set in every byte lane whose Weiroll slot descriptor is invalid for
/// `state_len <= 127` (`bias_splat = splat(128 - state_len)`).
///
/// A descriptor byte `d` is valid iff `d == 0xFF` or `(d & 0x7F) < state_len`. Since
/// `low = d & 0x7F <= 127` and `bias = 128 - state_len <= 128`, `low + bias <= 255` never carries
/// across byte boundaries, and bit 7 is set iff `low >= state_len`. Likewise `(!d & 0x7F) + 0x7F`
/// never carries and `((!d & 0x7F) + 0x7F) | !d` has bit 7 clear iff `d == 0xFF`.
#[inline]
const fn invalid_slots_mask(word: u64, bias_splat: u64) -> u64 {
    const LOW7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const HIGH1: u64 = 0x8080_8080_8080_8080;
    let low = word & LOW7;
    let ge_len = low.wrapping_add(bias_splat) & HIGH1;
    let not_w = !word;
    let not_ff = ((not_w & LOW7).wrapping_add(LOW7) | not_w) & HIGH1;
    ge_len & not_ff
}

#[inline]
const fn state_len_bias_splat(state_len_u8: u8) -> u64 {
    let bias = 128u8.wrapping_sub(state_len_u8);
    u64::from_ne_bytes([bias; 8])
}

#[inline]
const fn ext_word_slots_valid(ext: &[u8; 32], bias_splat: u64) -> bool {
    let (chunks, _) = ext.as_chunks::<8>();
    let [c0, c1, c2, c3] = chunks else {
        return false;
    };
    let m0 = invalid_slots_mask(u64::from_ne_bytes(*c0), bias_splat);
    let m1 = invalid_slots_mask(u64::from_ne_bytes(*c1), bias_splat);
    let m2 = invalid_slots_mask(u64::from_ne_bytes(*c2), bias_splat);
    let m3 = invalid_slots_mask(u64::from_ne_bytes(*c3), bias_splat);
    (m0 | m1 | m2 | m3) == 0
}

#[inline]
fn unpack_addr_words(a: [u8; 20]) -> (u64, u64, u32) {
    let (chunks, rem) = a.as_chunks::<8>();
    let ([c0, c1], Ok(c2)) = (chunks, <[u8; 4]>::try_from(rem)) else {
        return (0, 0, 0);
    };
    (
        u64::from_ne_bytes(*c0),
        u64::from_ne_bytes(*c1),
        u32::from_ne_bytes(c2),
    )
}

#[inline]
fn addr_bytes_is_zero(a: [u8; 20]) -> bool {
    let (lo, mid, hi) = unpack_addr_words(a);
    (lo | mid | u64::from(hi)) == 0
}

#[inline]
fn hash_selector_bucket7(sel_u32: u32) -> usize {
    let [_, _, _, top] = sel_u32.wrapping_mul(0x9e37_79b1).to_le_bytes();
    usize::from(top & 0x7F)
}

#[inline]
fn hash_addr_bucket7(lo: u64, mid: u64, hi: u32) -> usize {
    let mixed = (lo ^ mid.rotate_left(21) ^ u64::from(hi).rotate_left(42))
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let [_, _, _, _, _, _, _, top] = mixed.to_le_bytes();
    usize::from(top & 0x7F)
}

#[derive(Clone, Copy)]
struct AddrKey {
    lo: u64,
    mid: u64,
    hi: u32,
}

impl AddrKey {
    const ZERO: Self = Self {
        lo: 0,
        mid: 0,
        hi: 0,
    };

    #[inline]
    const fn eq_key(self, other: Self) -> bool {
        self.lo == other.lo && self.mid == other.mid && self.hi == other.hi
    }

    #[inline]
    const fn is_zero(self) -> bool {
        self.lo == 0 && self.mid == 0 && self.hi == 0
    }
}

#[derive(Clone, Copy)]
struct ProgramValidationCtx {
    state_len: usize,
    state_len_u8: u8,
    disallow_raw: bool,
}

#[cold]
#[inline(never)]
fn validate_slots_slice_cold(slots: &[u8], state_len: usize) -> Result<(), LoweringError> {
    for &slot in slots {
        validate_slot_descriptor(slot, state_len)?;
    }
    Ok(())
}

/// Zero-allocation 2-way set-associative stack cache of verified non-zero policy selectors.
struct SelectorAllowCache {
    sets: [[u32; 2]; 128],
}

impl SelectorAllowCache {
    #[inline]
    fn check(
        &mut self,
        selector: [u8; 4],
        sel_u32: u32,
        allowed: &std::collections::BTreeSet<[u8; 4]>,
    ) -> Result<(), LoweringError> {
        if sel_u32 != 0
            && let Some(set) = self.sets.get_mut(hash_selector_bucket7(sel_u32))
        {
            if set[0] == sel_u32 || set[1] == sel_u32 {
                return Ok(());
            }
            return self.check_miss(selector, sel_u32, allowed);
        }
        if allowed.contains(&selector) {
            Ok(())
        } else {
            Err(selector_not_allowed_error(selector))
        }
    }

    #[cold]
    #[inline(never)]
    fn check_miss(
        &mut self,
        selector: [u8; 4],
        sel_u32: u32,
        allowed: &std::collections::BTreeSet<[u8; 4]>,
    ) -> Result<(), LoweringError> {
        if !allowed.contains(&selector) {
            return Err(selector_not_allowed_error(selector));
        }
        if let Some(set) = self.sets.get_mut(hash_selector_bucket7(sel_u32)) {
            set[1] = set[0];
            set[0] = sel_u32;
        }
        Ok(())
    }
}

/// Zero-allocation 2-way set-associative stack cache of verified non-zero `DELEGATECALL` targets.
struct DelegateAllowCache {
    sets: [[AddrKey; 2]; 128],
}

impl DelegateAllowCache {
    #[inline]
    fn check(
        &mut self,
        target_bytes: [u8; 20],
        key: AddrKey,
        allowlist: &std::collections::BTreeSet<Address>,
    ) -> Result<(), LoweringError> {
        if !key.is_zero()
            && let Some(set) = self
                .sets
                .get_mut(hash_addr_bucket7(key.lo, key.mid, key.hi))
        {
            if set[0].eq_key(key) || set[1].eq_key(key) {
                return Ok(());
            }
            return self.check_miss(target_bytes, key, allowlist);
        }
        let target = Address::new(target_bytes);
        if allowlist.contains(&target) {
            Ok(())
        } else {
            Err(delegatecall_not_allowed_error(target))
        }
    }

    #[cold]
    #[inline(never)]
    fn check_miss(
        &mut self,
        target_bytes: [u8; 20],
        key: AddrKey,
        allowlist: &std::collections::BTreeSet<Address>,
    ) -> Result<(), LoweringError> {
        let target = Address::new(target_bytes);
        if !allowlist.contains(&target) {
            return Err(delegatecall_not_allowed_error(target));
        }
        if let Some(set) = self
            .sets
            .get_mut(hash_addr_bucket7(key.lo, key.mid, key.hi))
        {
            set[1] = set[0];
            set[0] = key;
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn forbidden_flags_error(flags: u8) -> LoweringError {
    LoweringError::ForbiddenUnpinnedCommand {
        code: DiagCode::E5005,
        detail: format!(
            "command flags 0x{flags:02x} set forbidden unpinned/raw-data bits 0x{:02x}",
            flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK
        ),
    }
}

#[cold]
#[inline(never)]
fn zero_selector_error() -> LoweringError {
    LoweringError::ForbiddenUnpinnedCommand {
        code: DiagCode::E5005,
        detail: "zero selector 0x00000000 is forbidden without explicit raw_calldata policy"
            .to_owned(),
    }
}

#[cold]
#[inline(never)]
fn selector_not_allowed_error(selector: [u8; 4]) -> LoweringError {
    LoweringError::PolicyViolation {
        code: DiagCode::E5005,
        detail: format!(
            "selector 0x{} is not in policy allowed_selectors",
            hex::encode(selector)
        ),
    }
}

#[cold]
#[inline(never)]
fn enso_delegatecall_error() -> LoweringError {
    LoweringError::UnsupportedCapability {
        code: DiagCode::E4005,
        target: ExecutionTarget::Weiroll,
        capability: "SUPPORTS_DELEGATECALL",
        detail:
            "pinned Enso Weiroll VM does not support DELEGATECALL (reverts with Invalid calltype)"
                .to_owned(),
    }
}

#[cold]
#[inline(never)]
fn delegatecall_not_allowed_error(target: Address) -> LoweringError {
    LoweringError::PolicyViolation {
        code: DiagCode::E5005,
        detail: format!("DELEGATECALL target {target} is not in delegatecall_allowlist"),
    }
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
    let state_len_u8 = u8::try_from(state_len).unwrap_or(127);

    let decoded = decode_weiroll_command_word(word);

    // FC-03 Guard 1: forbid bits 2..=5 (0x3C) — includes Enso raw-data selector bypass mode!
    if (decoded.flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
        return Err(forbidden_flags_error(decoded.flags));
    }

    // FC-03 Guard 2: forbid zero fallback selector unless raw calldata is explicitly permitted.
    if decoded.selector == [0u8; 4] && policy.raw_calldata == RawCalldataPolicy::Disallowed {
        return Err(zero_selector_error());
    }

    // FC-03 Guard 3: pin effective selector against optional policy allowlist.
    if let Some(allowed) = &policy.allowed_selectors
        && !allowed.contains(&decoded.selector)
    {
        return Err(selector_not_allowed_error(decoded.selector));
    }

    // Guard 4: pinned Enso VM does NOT implement DELEGATECALL; Makina requires allowlist.
    if decoded.call_kind == CallKind::DelegateCall {
        match dialect {
            WeirollDialect::EnsoPinnedVm => return Err(enso_delegatecall_error()),
            WeirollDialect::MakinaVerifiedVm => {
                if !policy.delegatecall_allowlist.contains(&decoded.target) {
                    return Err(delegatecall_not_allowed_error(decoded.target));
                }
            }
        }
    }

    // Guard 5: target address cannot be address(0).
    if addr_bytes_is_zero(decoded.target.0.0) {
        return Err(LoweringError::InvalidCallSpec(
            "Weiroll command target cannot be address(0)".to_owned(),
        ));
    }

    // Guard 6: CallWithValue requires a valid fixed-word value slot at input 0 (unless extended).
    let is_ext = decoded.is_extended();
    if decoded.call_kind == CallKind::CallWithValue && !is_ext {
        let val_slot = decoded.input_slots[0];
        if val_slot == WEIROLL_END_OF_ARGS || (val_slot & WEIROLL_DYNAMIC_SLOT_BIT) != 0 {
            return Err(LoweringError::InvalidCallSpec(
                "CallWithValue requires a fixed 32-byte value descriptor in input slot 0"
                    .to_owned(),
            ));
        }
    }

    // Guard 7: validate inline input descriptors (when not extended) and output descriptor via SWAR.
    if !is_ext {
        let [s0, s1, s2, s3, s4, s5] = decoded.input_slots;
        let inline_word = u64::from_ne_bytes([
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            decoded.output_slot,
            WEIROLL_END_OF_ARGS,
        ]);
        if invalid_slots_mask(inline_word, state_len_bias_splat(state_len_u8)) != 0 {
            validate_slots_slice_cold(&[s0, s1, s2, s3, s4, s5, decoded.output_slot], state_len)?;
        }
    } else if decoded.output_slot != WEIROLL_END_OF_ARGS
        && (decoded.output_slot & 0x7F) >= state_len_u8
    {
        validate_slot_descriptor(decoded.output_slot, state_len)?;
    }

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
    let state_len = state.len();
    if state_len > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state_len,
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    let ctx = ProgramValidationCtx {
        state_len,
        state_len_u8: u8::try_from(state_len).unwrap_or(127),
        disallow_raw: policy.raw_calldata == RawCalldataPolicy::Disallowed,
    };
    let use_caches = commands.len() >= 8;
    let has_del_allow =
        dialect == WeirollDialect::MakinaVerifiedVm && !policy.delegatecall_allowlist.is_empty();

    if policy.allowed_selectors.is_none() && (!use_caches || !has_del_allow) {
        return match dialect {
            WeirollDialect::EnsoPinnedVm => validate_weiroll_program_loop(
                commands,
                ctx,
                |_, _| Ok(()),
                |_, _| Err(enso_delegatecall_error()),
            ),
            WeirollDialect::MakinaVerifiedVm => validate_weiroll_program_loop(
                commands,
                ctx,
                |_, _| Ok(()),
                |bytes, _| {
                    let t = Address::new(bytes);
                    if policy.delegatecall_allowlist.contains(&t) {
                        Ok(())
                    } else {
                        Err(delegatecall_not_allowed_error(t))
                    }
                },
            ),
        };
    }
    if !use_caches {
        return validate_weiroll_program_loop(
            commands,
            ctx,
            |sel, _| {
                if let Some(allowed) = &policy.allowed_selectors
                    && !allowed.contains(&sel)
                {
                    return Err(selector_not_allowed_error(sel));
                }
                Ok(())
            },
            |bytes, _| match dialect {
                WeirollDialect::EnsoPinnedVm => Err(enso_delegatecall_error()),
                WeirollDialect::MakinaVerifiedVm => {
                    let t = Address::new(bytes);
                    if policy.delegatecall_allowlist.contains(&t) {
                        Ok(())
                    } else {
                        Err(delegatecall_not_allowed_error(t))
                    }
                }
            },
        );
    }
    validate_weiroll_program_cached(commands, ctx, dialect, policy)
}

#[inline(never)]
fn validate_weiroll_program_cached(
    commands: &[B256],
    ctx: ProgramValidationCtx,
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    let has_del =
        dialect == WeirollDialect::MakinaVerifiedVm && !policy.delegatecall_allowlist.is_empty();
    match (policy.allowed_selectors.as_ref(), has_del) {
        (None, true) => {
            let mut del = DelegateAllowCache {
                sets: [[AddrKey::ZERO; 2]; 128],
            };
            validate_weiroll_program_loop(
                commands,
                ctx,
                |_, _| Ok(()),
                |b, key| del.check(b, key, &policy.delegatecall_allowlist),
            )
        }
        (Some(allowed), false) => {
            let mut sel = SelectorAllowCache {
                sets: [[0u32; 2]; 128],
            };
            validate_weiroll_program_loop(
                commands,
                ctx,
                |s, u| sel.check(s, u, allowed),
                |b, _| match dialect {
                    WeirollDialect::EnsoPinnedVm => Err(enso_delegatecall_error()),
                    WeirollDialect::MakinaVerifiedVm => {
                        let t = Address::new(b);
                        if policy.delegatecall_allowlist.contains(&t) {
                            Ok(())
                        } else {
                            Err(delegatecall_not_allowed_error(t))
                        }
                    }
                },
            )
        }
        (Some(allowed), true) => {
            let mut sel = SelectorAllowCache {
                sets: [[0u32; 2]; 128],
            };
            let mut del = DelegateAllowCache {
                sets: [[AddrKey::ZERO; 2]; 128],
            };
            validate_weiroll_program_loop(
                commands,
                ctx,
                |s, u| sel.check(s, u, allowed),
                |b, key| del.check(b, key, &policy.delegatecall_allowlist),
            )
        }
        (None, false) => Ok(()),
    }
}

fn validate_weiroll_program_loop<S, D>(
    commands: &[B256],
    ctx: ProgramValidationCtx,
    mut sel_check: S,
    mut del_check: D,
) -> Result<(), LoweringError>
where
    S: FnMut([u8; 4], u32) -> Result<(), LoweringError>,
    D: FnMut([u8; 20], AddrKey) -> Result<(), LoweringError>,
{
    let bias_splat = state_len_bias_splat(ctx.state_len_u8);
    let mut idx: usize = 0;
    while let Some(&word) = commands.get(idx) {
        let Some((&head, tail)) = word.0.split_first_chunk::<12>() else {
            return Err(LoweringError::InvalidCallSpec(
                "invalid Weiroll command word".to_owned(),
            ));
        };
        let Ok(target_bytes) = <[u8; 20]>::try_from(tail) else {
            return Err(LoweringError::InvalidCallSpec(
                "invalid Weiroll command word".to_owned(),
            ));
        };
        let [
            sel0,
            sel1,
            sel2,
            sel3,
            flags,
            in0,
            in1,
            in2,
            in3,
            in4,
            in5,
            out_slot,
        ] = head;

        if (flags & WEIROLL_FORBIDDEN_UNPINNED_BITS_MASK) != 0 {
            return Err(forbidden_flags_error(flags));
        }

        let selector = [sel0, sel1, sel2, sel3];
        let sel_u32 = u32::from_ne_bytes(selector);
        if sel_u32 == 0 && ctx.disallow_raw {
            return Err(zero_selector_error());
        }
        sel_check(selector, sel_u32)?;

        let (lo, mid, hi) = unpack_addr_words(target_bytes);
        let key = AddrKey { lo, mid, hi };
        let calltype_bits = flags & WEIROLL_CALLTYPE_MASK;
        if calltype_bits == 0x00 {
            del_check(target_bytes, key)?;
        }

        if key.is_zero() {
            return Err(LoweringError::InvalidCallSpec(
                "Weiroll command target cannot be address(0)".to_owned(),
            ));
        }

        let is_ext = (flags & WEIROLL_FLAG_EXTENDED_COMMAND) != 0;
        let is_call_with_value = calltype_bits == 0x03;

        if is_ext {
            if out_slot != WEIROLL_END_OF_ARGS && (out_slot & 0x7F) >= ctx.state_len_u8 {
                validate_slot_descriptor(out_slot, ctx.state_len)?;
            }
            idx = idx.saturating_add(1);
            let ext_word = commands.get(idx).ok_or_else(|| {
                LoweringError::InvalidCallSpec(
                    "extended Weiroll command missing trailing 32-byte argument word".to_owned(),
                )
            })?;
            if is_call_with_value {
                let first_slot = ext_word.0[0];
                if first_slot == WEIROLL_END_OF_ARGS || (first_slot & WEIROLL_DYNAMIC_SLOT_BIT) != 0
                {
                    return Err(LoweringError::InvalidCallSpec(
                        "extended CallWithValue requires a fixed 32-byte value descriptor at byte 0"
                            .to_owned(),
                    ));
                }
            }
            if !ext_word_slots_valid(&ext_word.0, bias_splat) {
                validate_slots_slice_cold(&ext_word.0, ctx.state_len)?;
            }
        } else {
            if is_call_with_value
                && (in0 == WEIROLL_END_OF_ARGS || (in0 & WEIROLL_DYNAMIC_SLOT_BIT) != 0)
            {
                return Err(LoweringError::InvalidCallSpec(
                    "CallWithValue requires a fixed 32-byte value descriptor in input slot 0"
                        .to_owned(),
                ));
            }
            let inline_word =
                u64::from_ne_bytes([in0, in1, in2, in3, in4, in5, out_slot, WEIROLL_END_OF_ARGS]);
            if invalid_slots_mask(inline_word, bias_splat) != 0 {
                validate_slots_slice_cold(
                    &[in0, in1, in2, in3, in4, in5, out_slot],
                    ctx.state_len,
                )?;
            }
        }
        idx = idx.saturating_add(1);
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

    let mut cached_selector = None;
    let mut cached_delegate = Address::ZERO;
    for (call_idx, call) in calls.iter().enumerate() {
        let selector = validate_weiroll_call_header_for_compile(
            call_idx,
            call,
            dialect,
            policy,
            &mut cached_selector,
            &mut cached_delegate,
        )?;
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

    let schema = if policy.verified_selector_roles.is_empty() {
        None
    } else {
        policy
            .verified_selector_roles
            .get(&(call.target, selector))
            .map(Vec::as_slice)
    };
    for (arg_idx, arg) in call.args.iter().enumerate() {
        let _effective_role = enforce_call_arg_fc03_with_schema(
            call_idx,
            arg_idx,
            call.target,
            selector,
            arg,
            policy,
            schema,
        )?;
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

/// Fixed-capacity stack descriptor buffer covering all valid Weiroll commands (`<= 32` args)
/// with zero heap allocation even for extended 7..=32 argument commands.
struct InlineArgDescriptors {
    slots: [u8; 32],
    len: usize,
}

impl InlineArgDescriptors {
    #[inline]
    const fn new() -> Self {
        Self {
            slots: [WEIROLL_END_OF_ARGS; 32],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, call_idx: usize, descriptor: u8) -> Result<(), LoweringError> {
        let Some(dst) = self.slots.get_mut(self.len) else {
            return Err(LoweringError::InvalidCallSpec(format!(
                "call #{call_idx} has >32 arguments (Weiroll extended command maximum is 32)"
            )));
        };
        *dst = descriptor;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.slots.get(..self.len).unwrap_or(&[])
    }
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
    let mut est_slab_bytes: usize = 0;
    for call in calls.iter() {
        let val_slot = usize::from(call.call_kind == CallKind::CallWithValue);
        if val_slot != 0 && !call.native_value.is_zero() {
            est_slab_bytes = est_slab_bytes.saturating_add(32);
        }
        let mut arg_slots: usize = 0;
        for arg in &call.args {
            match arg {
                CallArg::StaticWord { word, .. } => {
                    arg_slots = arg_slots.saturating_add(1);
                    if !word.is_zero() {
                        est_slab_bytes = est_slab_bytes.saturating_add(32);
                    }
                }
                CallArg::DynamicBytes { data, .. } => {
                    arg_slots = arg_slots.saturating_add(1);
                    est_slab_bytes = est_slab_bytes
                        .saturating_add(32)
                        .saturating_add(abi_padded_len(data.len()));
                }
                CallArg::AbiEncodedDynamicTail { .. } => {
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
    let mut word_slab = BytesMut::with_capacity(est_slab_bytes);
    let mut last_allowed_sel: Option<[u8; 4]> = None;
    let mut last_delegate_target = Address::ZERO;

    for (call_idx, call) in calls.iter().enumerate() {
        let selector = validate_weiroll_call_header_for_compile(
            call_idx,
            call,
            dialect,
            policy,
            &mut last_allowed_sel,
            &mut last_delegate_target,
        )?;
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
            arg_descriptors.as_slice(),
            output_slot,
            call.target,
            &mut commands,
        )?;
    }

    Ok(WeirollEncodedProgram {
        commands,
        state,
        commitments,
    })
}

fn validate_weiroll_call_header_for_compile(
    call_idx: usize,
    call: &LoweringCall,
    dialect: WeirollDialect,
    policy: &LoweringPolicy,
    last_allowed_sel: &mut Option<[u8; 4]>,
    last_delegate_target: &mut Address,
) -> Result<[u8; 4], LoweringError> {
    let selector = validate_weiroll_call_header(call_idx, call, dialect)?;
    if let Some(allowed) = &policy.allowed_selectors
        && *last_allowed_sel != Some(selector)
    {
        if !allowed.contains(&selector) {
            return Err(selector_not_allowed_error(selector));
        }
        *last_allowed_sel = Some(selector);
    }
    if call.call_kind == CallKind::DelegateCall
        && dialect == WeirollDialect::MakinaVerifiedVm
        && (call.target.is_zero() || call.target != *last_delegate_target)
    {
        if !policy.delegatecall_allowlist.contains(&call.target) {
            return Err(delegatecall_not_allowed_error(call.target));
        }
        if !call.target.is_zero() {
            *last_delegate_target = call.target;
        }
    }
    if addr_bytes_is_zero(call.target.0.0) {
        return Err(LoweringError::InvalidCallSpec(
            "Weiroll command target cannot be address(0)".to_owned(),
        ));
    }
    Ok(selector)
}

#[inline]
fn alloc_word_bytes(word_slab: &mut BytesMut, word: &[u8; 32]) -> Bytes {
    if *word == [0u8; 32] {
        return Bytes::from_static(&[0u8; 32]);
    }
    word_slab.extend_from_slice(word);
    word_slab.split_to(32).freeze()
}

#[inline]
fn alloc_dynamic_bytes_in_slab(word_slab: &mut BytesMut, raw: &[u8]) -> Bytes {
    const ZERO_PAD: [u8; 32] = [0u8; 32];
    let padded_len = abi_padded_len(raw.len());
    let pad = padded_len.saturating_sub(raw.len());
    let total = 32usize.saturating_add(padded_len);
    let [l0, l1, l2, l3, l4, l5, l6, l7] =
        u64::try_from(raw.len()).unwrap_or(u64::MAX).to_be_bytes();
    let len_word: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, l0, l1, l2, l3, l4,
        l5, l6, l7,
    ];
    word_slab.extend_from_slice(&len_word);
    word_slab.extend_from_slice(raw);
    if let Some(zeros) = ZERO_PAD.get(..pad) {
        word_slab.extend_from_slice(zeros);
    }
    word_slab.split_to(total).freeze()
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
#[expect(
    clippy::too_many_lines,
    reason = "single-pass call argument validator and slab allocator across all 5 CallArg variants"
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
) -> Result<InlineArgDescriptors, LoweringError> {
    let mut arg_descriptors = InlineArgDescriptors::new();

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
        arg_descriptors.push(call_idx, slot_idx)?;
    }

    let schema = if policy.verified_selector_roles.is_empty() {
        None
    } else {
        policy
            .verified_selector_roles
            .get(&(call.target, selector))
            .map(Vec::as_slice)
    };

    for (arg_idx, arg) in call.args.iter().enumerate() {
        let effective_role = enforce_call_arg_fc03_with_schema(
            call_idx,
            arg_idx,
            call.target,
            selector,
            arg,
            policy,
            schema,
        )?;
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
                arg_descriptors.push(call_idx, slot_idx)?;
            }
            CallArg::DynamicBytes {
                data, mutability, ..
            } => {
                let encoded = alloc_dynamic_bytes_in_slab(word_slab, data);
                let slot_idx = push_state_slot(
                    state,
                    commitments,
                    encoded,
                    *mutability,
                    effective_role,
                    ReturnDataShape::DynamicBytes,
                )?;
                arg_descriptors.push(call_idx, slot_idx | WEIROLL_DYNAMIC_SLOT_BIT)?;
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
                arg_descriptors.push(call_idx, slot_idx | WEIROLL_DYNAMIC_SLOT_BIT)?;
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
                arg_descriptors.push(call_idx, ret_slot)?;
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
    let schema = if policy.verified_selector_roles.is_empty() {
        None
    } else {
        policy
            .verified_selector_roles
            .get(&(target, selector))
            .map(Vec::as_slice)
    };
    enforce_call_arg_fc03_with_schema(call_idx, arg_idx, target, selector, arg, policy, schema)
}

fn enforce_call_arg_fc03_with_schema(
    call_idx: usize,
    arg_idx: usize,
    target: Address,
    selector: [u8; 4],
    arg: &CallArg,
    policy: &LoweringPolicy,
    schema: Option<&[CallArgRole]>,
) -> Result<CallArgRole, LoweringError> {
    crate::approval::check_approval_arg(call_idx, arg_idx, target, selector, arg)?;
    let caller_role = match arg {
        CallArg::StaticWord { role, .. }
        | CallArg::DynamicBytes { role, .. }
        | CallArg::AbiEncodedDynamicTail { role, .. }
        | CallArg::RuntimeReturn { role, .. } => *role,
        CallArg::AfterReceiptRef { .. } => CallArgRole::GenericStaticWord,
    };

    let derived = schema
        .and_then(|roles| roles.get(arg_idx).copied())
        .or_else(|| derive_builtin_canonical_arg_role(selector, arg_idx));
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

#[inline]
fn unpack_static_word_address(word: B256) -> Option<(bool, [u8; 20])> {
    let (&hi_bytes, tail) = word.0.split_first_chunk::<12>()?;
    let (&hi8, hi4_slice) = hi_bytes.split_first_chunk::<8>()?;
    let hi4 = <[u8; 4]>::try_from(hi4_slice).ok()?;
    let addr_bytes = <[u8; 20]>::try_from(tail).ok()?;
    let high_zero = (u64::from_ne_bytes(hi8) | u64::from(u32::from_ne_bytes(hi4))) == 0;
    Some((high_zero, addr_bytes))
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
        let Some((high_zero, addr_bytes)) = unpack_static_word_address(word) else {
            return Err(LoweringError::InvalidCallSpec(
                "invalid static word".to_owned(),
            ));
        };
        if !high_zero {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) has dirty upper 12 address bytes"
                ),
            });
        }
        if addr_bytes_is_zero(addr_bytes) {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: format!(
                    "FC-03 violation: call #{call_idx} arg #{arg_idx} ({effective_role:?}) cannot be address(0)"
                ),
            });
        }
        let addr = Address::new(addr_bytes);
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
    let padded_len = abi_padded_len(raw.len());
    let pad = padded_len.saturating_sub(raw.len());
    let [l0, l1, l2, l3, l4, l5, l6, l7] =
        u64::try_from(raw.len()).unwrap_or(u64::MAX).to_be_bytes();
    let len_word: [u8; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, l0, l1, l2, l3, l4,
        l5, l6, l7,
    ];
    let mut out = Vec::with_capacity(32usize.saturating_add(padded_len));
    out.extend_from_slice(&len_word);
    out.extend_from_slice(raw);
    out.resize(out.len().saturating_add(pad), 0u8);
    Bytes::from(out)
}

#[cfg(test)]
mod swar_parity_tests {
    use std::collections::BTreeSet;

    use alloy_primitives::{Address, B256, U256};
    use bytes::Bytes;

    use super::{
        WEIROLL_END_OF_ARGS, WEIROLL_FLAG_EXTENDED_COMMAND, WEIROLL_MAX_STATE_SLOTS,
        WeirollDialect, abi_encode_weiroll_dynamic_bytes, compile_weiroll_program_for_dialect,
        encode_weiroll_command_word, ext_word_slots_valid, invalid_slots_mask,
        state_len_bias_splat, validate_slot_descriptor, validate_weiroll_command_word_for_dialect,
        validate_weiroll_program_for_dialect,
    };
    use crate::spec::{
        ArgMutability, CallArg, CallArgRole, CallFailureMode, CallKind, CallerContextRequirement,
        LoweringCall, LoweringPolicy, ReturnCaptureMode,
    };

    #[test]
    fn swar_slot_mask_matches_scalar_validator_exhaustively() {
        for state_len in 0u8..=127u8 {
            let bias_splat = state_len_bias_splat(state_len);
            for byte in 0u8..=255u8 {
                let scalar_ok = validate_slot_descriptor(byte, usize::from(state_len)).is_ok();
                for lane in 0usize..8usize {
                    let mut arr = [WEIROLL_END_OF_ARGS; 8];
                    if let Some(cell) = arr.get_mut(lane) {
                        *cell = byte;
                    }
                    let swar_ok = invalid_slots_mask(u64::from_ne_bytes(arr), bias_splat) == 0;
                    assert_eq!(
                        swar_ok, scalar_ok,
                        "mismatch at state_len={state_len}, byte=0x{byte:02x}, lane={lane}"
                    );
                }
            }
        }
    }

    #[test]
    fn ext_word_swar_detects_invalid_slot_at_every_position() {
        let bias_splat = state_len_bias_splat(16);
        let valid_ext = [0x0Fu8; 32];
        assert!(ext_word_slots_valid(&valid_ext, bias_splat));
        for pos in 0usize..32usize {
            let mut bad = valid_ext;
            if let Some(cell) = bad.get_mut(pos) {
                *cell = 16;
            }
            assert!(
                !ext_word_slots_valid(&bad, bias_splat),
                "failed to detect out-of-range slot at pos {pos}"
            );
            if let Some(cell) = bad.get_mut(pos) {
                *cell = 0x7F;
            }
            assert!(
                !ext_word_slots_valid(&bad, bias_splat),
                "failed to detect reserved 0x7F slot at pos {pos}"
            );
        }
    }

    #[test]
    fn batch_program_validation_matches_per_word_validation_with_caches() {
        let mut policy = LoweringPolicy::default();
        let mut sels = BTreeSet::new();
        for i in 1u32..=300u32 {
            sels.insert(i.to_be_bytes());
        }
        policy.allowed_selectors = Some(sels);
        for i in 1u64..=300u64 {
            let mut raw = [0u8; 20];
            raw[12..20].copy_from_slice(&i.to_be_bytes());
            policy.delegatecall_allowlist.insert(Address::new(raw));
        }
        let state: Vec<Bytes> = (0..64).map(|_| Bytes::from_static(&[0u8; 32])).collect();
        let mut cmds = Vec::new();
        for i in 1u32..=250u32 {
            let mut raw = [0u8; 20];
            raw[12..20].copy_from_slice(&u64::from(i).to_be_bytes());
            let is_ext = i % 3 == 0;
            let flags = CallKind::DelegateCall.to_weiroll_bits()
                | if is_ext {
                    WEIROLL_FLAG_EXTENDED_COMMAND
                } else {
                    0
                };
            let word = encode_weiroll_command_word(
                i.to_be_bytes(),
                flags,
                [0, 1, 2, 3, 4, 5],
                6,
                Address::new(raw),
            )
            .expect("valid word");
            assert!(
                validate_weiroll_command_word_for_dialect(
                    word,
                    state.len(),
                    WeirollDialect::MakinaVerifiedVm,
                    &policy
                )
                .is_ok()
            );
            cmds.push(word);
            if is_ext {
                let mut ext = [WEIROLL_END_OF_ARGS; 32];
                for (k, slot) in ext.iter_mut().enumerate().take(12) {
                    *slot = u8::try_from(k).expect("fits u8");
                }
                cmds.push(B256::from(ext));
            }
        }
        assert!(
            validate_weiroll_program_for_dialect(
                &cmds,
                &state,
                WeirollDialect::MakinaVerifiedVm,
                &policy
            )
            .is_ok()
        );

        // Unallowlisted selector rejected even with warm cache
        let bad_sel_word = encode_weiroll_command_word(
            999u32.to_be_bytes(),
            CallKind::DelegateCall.to_weiroll_bits(),
            [0; 6],
            0,
            Address::repeat_byte(0x01),
        )
        .expect("word");
        let mut bad_cmds = cmds.clone();
        bad_cmds.push(bad_sel_word);
        assert!(
            validate_weiroll_program_for_dialect(
                &bad_cmds,
                &state,
                WeirollDialect::MakinaVerifiedVm,
                &policy
            )
            .is_err()
        );

        // Unallowlisted delegate target (including Address::ZERO) rejected
        let bad_target_word = encode_weiroll_command_word(
            1u32.to_be_bytes(),
            CallKind::DelegateCall.to_weiroll_bits(),
            [0; 6],
            0,
            Address::ZERO,
        )
        .expect("word");
        let mut bad_zero = cmds;
        bad_zero.push(bad_target_word);
        assert!(
            validate_weiroll_program_for_dialect(
                &bad_zero,
                &state,
                WeirollDialect::MakinaVerifiedVm,
                &policy
            )
            .is_err()
        );
    }

    #[test]
    fn compile_slab_dynamic_bytes_matches_standalone_encoder_and_validates() {
        let policy = LoweringPolicy::default();
        let dyn_payload = Bytes::from(vec![0xABu8; 77]);
        let calls = vec![LoweringCall {
            target: Address::repeat_byte(0x11),
            selector: Some([0x12, 0x34, 0x56, 0x78]),
            raw_calldata_override: None,
            call_kind: CallKind::Call,
            native_value: U256::ZERO,
            args: vec![
                CallArg::u256(
                    U256::from(42u64),
                    CallArgRole::BoundedAmount,
                    ArgMutability::Pinned,
                ),
                CallArg::DynamicBytes {
                    data: dyn_payload.clone(),
                    role: CallArgRole::GenericStaticWord,
                    mutability: ArgMutability::Pinned,
                },
            ],
            return_mode: ReturnCaptureMode::FixedWord,
            caller_context: CallerContextRequirement::ContextAgnostic,
            failure_mode: CallFailureMode::MustSucceed,
        }];
        let compiled =
            compile_weiroll_program_for_dialect(&calls, WeirollDialect::EnsoPinnedVm, &policy)
                .expect("compile ok");
        assert_eq!(compiled.state.len(), 3);
        assert_eq!(
            compiled.state.get(1),
            Some(&abi_encode_weiroll_dynamic_bytes(&dyn_payload))
        );
        assert!(
            validate_weiroll_program_for_dialect(
                &compiled.commands,
                &compiled.state,
                WeirollDialect::EnsoPinnedVm,
                &policy
            )
            .is_ok()
        );
        assert!(compiled.state.len() <= WEIROLL_MAX_STATE_SLOTS);
    }
}

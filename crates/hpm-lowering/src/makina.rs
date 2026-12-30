//! Clean-room Makina Merkle-guarded Weiroll encoder, MSB-first slot-index `uint128` bitmap
//! builder, and exact pinned onchain verifier adapters (`SPEC-02 §3.3`, `Caliber.json`).
//!
//! Matches all three deployed Makina verifier contracts byte-for-byte:
//! - [`MakinaDialect::MediciV1`]: v1 single-hashed leaf
//!   `keccak256(commandsHash || keccak256(concat_checked_raw_slots) || abi.encode(uint128(bitmap)))`.
//! - [`MakinaDialect::MakinaCoreV2`]: pinned `MakinaHQ/makina-core` `Caliber.sol` (`L878-922`):
//!   per-slot hashed `_getStateHash`, `keccak256(abi.encodePacked(address[]))` token-array hashes,
//!   exact 9-field inner `abi.encode`, `OpenZeppelin` double-hash, and ABI dispatch across
//!   `managePosition`, `accountForPosition`, `harvest`, and `manageFlashLoan`.
//! - [`MakinaDialect::MakinaX`]: pinned `MakinaHQ/makina-x` `WeirollComponent.sol` (`L260-309`)
//!   and `MakinaXModule.sol` matching the exact same `IWeirollComponent.Instruction` verifier
//!   preimage and module entrypoints.

pub use crate::swap_batch::lower_swap_batch_to_makina;

use alloy_primitives::{Address, B256, I256, Keccak256, U256, keccak256};
use alloy_sol_types::{SolCall, sol};
use bytes::Bytes;
pub use hpm_domain::merkle::{
    compute_merkle_root_from_proof, hash_sorted_pair, verify_merkle_proof,
};
use hpm_domain::{DiagCode, MakinaDialect};
use hpm_execution_ir::{
    BackendCapFlags, LoweredPayload, MakinaAccountingDispatch, MakinaCaliberDispatch,
    MakinaCaliberEntrypoint, MakinaDispatchSwapOrder, backend_capabilities,
};
use smallvec::SmallVec;

use crate::error::{LoweringError, LoweringWarning};
use crate::spec::{
    ArgMutability, CallList, LoweringPolicy, LoweringRequest, MakinaContext, MakinaDispatchSpec,
    MakinaInstructionMetadata, MakinaInstructionType, MakinaPairedAccounting, MakinaSwapOrderSpec,
    require_caller_context,
};
use crate::weiroll::{
    SlotCommitment, WEIROLL_MAX_STATE_SLOTS, WeirollDialect,
    compile_weiroll_program_for_dialect_list,
};

/// Odd-layer padding sentinel for legacy `MediciV1` Merkle trees (`0xFFFF...FFFF`).
pub const MEDICI_V1_ODD_SENTINEL: B256 = B256::repeat_byte(0xFF);

/// Policy controlling how odd-sized Merkle tree levels are handled during tree construction.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Merkle tree odd-level handling modes"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MerkleOddPadding {
    /// `OpenZeppelin` Standard Merkle Tree: odd node is promoted directly to the next level.
    PromoteOdd,
    /// `MediciV1` odd-layer padding using [`MEDICI_V1_ODD_SENTINEL`].
    PadWithSentinel(B256),
}

// ============================================================================
// Solidity ABI Encodings Matching `Caliber.json` & `MakinaXModule.sol` 1:1
// ============================================================================

sol! {
    /// `MediciV1` executor call (`executeAndReturnData11818653`).
    function executeAndReturnData11818653(
        bytes32[] commands,
        bytes[] state,
        uint128 bitmap,
        bytes32[] proof
    ) external returns (bool, bytes);

    /// Live `ICaliber.Instruction` / `IWeirollComponent.Instruction` struct verified verbatim
    /// against `contracts/abis/makina/Caliber.json` and `MakinaHQ/makina-x`.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct CaliberInstruction {
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        uint8 instructionType;
        address[] affectedTokens;
        address[] positionTokens;
        bytes32[] commands;
        bytes[] state;
        uint128 stateBitmap;
        bytes32[] merkleProof;
    }

    /// Live `ISwapModule.SwapOrder` / `ISwapComponent.SwapOrder` tuple.
    #[derive(Debug, PartialEq, Eq)]
    struct CaliberSwapOrder {
        uint16 swapperId;
        bytes data;
        address inputToken;
        address outputToken;
        uint256 inputAmount;
        uint256 minOutputAmount;
    }

    /// `Caliber.accountForPosition(ICaliber.Instruction)` (returns 2 words: `(uint256, int256)`).
    function accountForPosition(CaliberInstruction instruction) external returns (uint256, int256);

    /// `Caliber.managePosition(ICaliber.Instruction, ICaliber.Instruction)` / `MakinaXModule.managePosition`.
    function managePosition(
        CaliberInstruction mgmtInstruction,
        CaliberInstruction acctInstruction
    ) external returns (uint256, int256);

    /// `Caliber.harvest(ICaliber.Instruction, ISwapModule.SwapOrder[])` / `MakinaXModule.harvest`.
    function harvest(
        CaliberInstruction instruction,
        CaliberSwapOrder[] swapOrders
    ) external;

    /// `Caliber.manageFlashLoan(ICaliber.Instruction, address, uint256)` — callback-only entrypoint
    /// invoked inside an active flash-loan callback initiated by `managePosition` (NEVER standalone!).
    function manageFlashLoan(
        CaliberInstruction instruction,
        address token,
        uint256 amount
    ) external;

    /// Exact 9-field inner `abi.encode(...)` tuple matching BOTH `Caliber.sol:878-895` AND
    /// `MakinaX` `WeirollComponent.sol:260-285` byte-for-byte.
    #[derive(Debug, PartialEq, Eq)]
    struct CaliberLeafPreimage {
        bytes32 commandsHash;
        bytes32 stateHash;
        uint128 stateBitmap;
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        bytes32 affectedTokensHash;
        bytes32 positionTokensHash;
        uint8 instructionType;
    }
}

/// Separate ABI namespace for `MakinaXModule.accountForPosition`, which returns a single `uint256`
/// word rather than `Caliber.sol`'s `(uint256, int256)` pair (`M1`).
mod makina_x_abi {
    use alloy_sol_types::sol;

    sol! {
        /// Exact `IWeirollComponent.Instruction` tuple for `MakinaXModule`.
        struct MakinaXInstruction {
            uint256 positionId;
            bool isDebt;
            uint256 groupId;
            uint8 instructionType;
            address[] affectedTokens;
            address[] positionTokens;
            bytes32[] commands;
            bytes[] state;
            uint128 stateBitmap;
            bytes32[] merkleProof;
        }

        /// `MakinaXModule.accountForPosition(Instruction)` returns exactly 1 `uint256` word.
        function accountForPosition(MakinaXInstruction instruction) external returns (uint256);
    }
}

// ============================================================================
// Slot-Index MSB-First `uint128` Bitmap & Command/State Hashing
// ============================================================================

/// Builds the exact MSB-first `uint128` checked-slot bitmap directly from slot indices (`0..127`).
///
/// Enforces the `FC-03` checked-slot security rule that recipients, spenders, targets, tokens,
/// selectors, and raw calldata slots can NEVER be marked unchecked (`ArgMutability::MutableBounded`).
///
/// Formula: `bitmap = OR_{i : commitments[i].mutability == Pinned} (1u128 << (127 - i))`.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] (`E4008`) if `state_len > 127`,
/// [`LoweringError::InvalidCallSpec`] if `commitments` does not align 1:1 with `0..state_len`, or
/// [`LoweringError::PolicyViolation`] (`E5005`) if any security-critical role is unchecked or has
/// inverted numeric bounds.
pub fn compute_slot_index_bitmap(
    commitments: &[SlotCommitment],
    state_len: usize,
) -> Result<u128, LoweringError> {
    if state_len > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state_len,
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    if commitments.len() != state_len {
        return Err(LoweringError::InvalidCallSpec(format!(
            "slot commitment count ({}) != state length ({state_len})",
            commitments.len()
        )));
    }

    let mut bitmap: u128 = 0;
    for (expected_idx, commitment) in commitments.iter().enumerate() {
        let actual_idx = usize::from(commitment.slot_index);
        if actual_idx != expected_idx || actual_idx >= WEIROLL_MAX_STATE_SLOTS {
            return Err(LoweringError::InvalidCallSpec(format!(
                "slot commitment index mismatch at {expected_idx}: got {}",
                commitment.slot_index
            )));
        }

        match commitment.mutability {
            ArgMutability::Pinned => {
                let shift = 127u32
                    .checked_sub(u32::from(commitment.slot_index))
                    .ok_or_else(|| LoweringError::StateCapacityExceeded {
                        code: DiagCode::E4008,
                        requested: actual_idx.saturating_add(1),
                        max_slots: WEIROLL_MAX_STATE_SLOTS,
                    })?;
                bitmap |= 1u128 << shift;
            }
            ArgMutability::MutableBounded { min, max } => {
                if commitment.role.must_be_pinned()
                    || !commitment.role.allows_bounded_numeric_mutability()
                {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "FC-03 violation: state slot {} with security role {:?} MUST be pinned in Makina bitmap",
                            commitment.slot_index, commitment.role
                        ),
                    });
                }
                if min > max {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "FC-03 violation: state slot {} has inverted numeric bounds [{min}, {max}]",
                            commitment.slot_index
                        ),
                    });
                }
            }
        }
    }

    Ok(bitmap)
}

/// Computes `commands_hash = keccak256(abi.encodePacked(commands))` (32 bytes per `bytes32`).
#[must_use]
pub fn compute_commands_hash(commands: &[B256]) -> B256 {
    if commands.len() <= 8 {
        let mut buf = [0u8; 256];
        let mut offset = 0usize;
        for cmd in commands {
            let next = offset.saturating_add(32);
            if let Some(dst) = buf.get_mut(offset..next) {
                dst.copy_from_slice(cmd.as_slice());
            }
            offset = next;
        }
        return keccak256(buf.get(..offset).unwrap_or(&[]));
    }
    let mut hasher = Keccak256::new();
    for cmd in commands {
        hasher.update(cmd.as_slice());
    }
    hasher.finalize()
}

/// Computes Solidity `keccak256(abi.encodePacked(address[]))`.
///
/// Per Solidity's Non-Standard Packed Mode ABI specification, elements of an array in
/// `abi.encodePacked(address[])` are padded to 32 bytes each (12 leading zero bytes + 20-byte address).
#[must_use]
pub fn compute_packed_address_array_hash(tokens: &[Address]) -> B256 {
    if let [only] = tokens {
        let mut word = [0u8; 32];
        if let Some(dst) = word.get_mut(12..32) {
            dst.copy_from_slice(only.as_slice());
        }
        return keccak256(word);
    }
    if tokens.len() <= 8 {
        let mut buf = [0u8; 256];
        let mut offset = 0usize;
        for token in tokens {
            let addr_start = offset.saturating_add(12);
            let next = offset.saturating_add(32);
            if let Some(dst) = buf.get_mut(addr_start..next) {
                dst.copy_from_slice(token.as_slice());
            }
            offset = next;
        }
        return keccak256(buf.get(..offset).unwrap_or(&[]));
    }
    let mut hasher = Keccak256::new();
    for token in tokens {
        hasher.update([0u8; 12]);
        hasher.update(token.as_slice());
    }
    hasher.finalize()
}

/// Computes the legacy **`MediciV1`** masked state hash concatenating raw checked slot bytes:
/// `keccak256(bytes.concat(state[i] for checked i))`, returning `B256::ZERO` when `bitmap == 0`.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] (`E4008`) if `state.len() > 127`.
pub fn compute_masked_state_hash(
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    if state.len() > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state.len(),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    if checked_bitmap == 0 {
        return Ok(B256::ZERO);
    }

    let mut hasher = Keccak256::new();
    for (idx, slot) in state.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).map_err(|_| LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state.len(),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        })?;
        let shift = 127u32
            .checked_sub(idx_u32)
            .ok_or(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: state.len(),
                max_slots: WEIROLL_MAX_STATE_SLOTS,
            })?;
        if (checked_bitmap & (1u128 << shift)) != 0 {
            hasher.update(slot);
        }
    }
    Ok(hasher.finalize())
}

/// Computes the exact pinned **`MakinaCoreV2` (`Caliber.sol:906-922`)** and **`MakinaX`
/// (`WeirollComponent.sol:293-309`)** `_getStateHash(bytes[] state, uint128 bitmap)`.
///
/// Each checked slot is hashed with `keccak256(state[i])` FIRST (32 bytes per checked slot), then
/// concatenated and hashed with a final outer `keccak256`. Returns `B256::ZERO` when `bitmap == 0`.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] (`E4008`) if `state.len() > 127`.
pub fn compute_caliber_masked_state_hash(
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    if state.len() > WEIROLL_MAX_STATE_SLOTS {
        return Err(LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state.len(),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        });
    }
    if checked_bitmap == 0 {
        return Ok(B256::ZERO);
    }

    if checked_bitmap.count_ones() <= 8 {
        let mut buf = [0u8; 256];
        let mut offset = 0usize;
        for (idx, slot) in state.iter().enumerate() {
            let idx_u32 = u32::try_from(idx).map_err(|_| LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: state.len(),
                max_slots: WEIROLL_MAX_STATE_SLOTS,
            })?;
            let shift =
                127u32
                    .checked_sub(idx_u32)
                    .ok_or(LoweringError::StateCapacityExceeded {
                        code: DiagCode::E4008,
                        requested: state.len(),
                        max_slots: WEIROLL_MAX_STATE_SLOTS,
                    })?;
            if (checked_bitmap & (1u128 << shift)) != 0 {
                let slot_hash = keccak256(slot);
                let next = offset.saturating_add(32);
                if let Some(dst) = buf.get_mut(offset..next) {
                    dst.copy_from_slice(slot_hash.as_slice());
                }
                offset = next;
            }
        }
        return Ok(keccak256(buf.get(..offset).unwrap_or(&[])));
    }

    let mut hasher = Keccak256::new();
    for (idx, slot) in state.iter().enumerate() {
        let idx_u32 = u32::try_from(idx).map_err(|_| LoweringError::StateCapacityExceeded {
            code: DiagCode::E4008,
            requested: state.len(),
            max_slots: WEIROLL_MAX_STATE_SLOTS,
        })?;
        let shift = 127u32
            .checked_sub(idx_u32)
            .ok_or(LoweringError::StateCapacityExceeded {
                code: DiagCode::E4008,
                requested: state.len(),
                max_slots: WEIROLL_MAX_STATE_SLOTS,
            })?;
        if (checked_bitmap & (1u128 << shift)) != 0 {
            let slot_hash = keccak256(slot);
            hasher.update(slot_hash.as_slice());
        }
    }
    Ok(hasher.finalize())
}

// ============================================================================
// Dialect Leaf Builders (`MediciV1`, `MakinaCoreV2`, `MakinaX`)
// ============================================================================

/// Computes the exact legacy **`MediciV1`** single-hashed leaf:
/// `keccak256(commandsHash || stateHash || abi.encode(uint128(bitmap)))` (96-byte preimage).
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] if `state.len() > 127`.
pub fn compute_medici_v1_leaf(
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    let commands_hash = compute_commands_hash(commands);
    let state_hash = compute_masked_state_hash(state, checked_bitmap)?;

    let mut preimage = [0u8; 96];
    if let Some(dst) = preimage.get_mut(0..32) {
        dst.copy_from_slice(commands_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(32..64) {
        dst.copy_from_slice(state_hash.as_slice());
    }
    // abi.encode(uint128(bitmap)) is 16 leading zero bytes + 16 big-endian bytes.
    if let Some(dst) = preimage.get_mut(80..96) {
        dst.copy_from_slice(&checked_bitmap.to_be_bytes());
    }
    Ok(keccak256(preimage))
}

/// Explicit two-variant enum replacing a boolean parameter for `Caliber.Instruction.isDebt`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed Caliber asset vs debt position classification"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebtPositionKind {
    /// Positive collateral/LP/vault asset position (`isDebt = false`).
    Asset,
    /// Borrowed debt liability position (`isDebt = true`).
    Debt,
}

/// Computes the exact **`MakinaCoreV2` (`Caliber.sol:878-895`)** `OpenZeppelin` double-hashed
/// Merkle leaf matching the pinned `MakinaHQ/makina-core` deployment verbatim:
///
/// ```text
/// keccak256(abi.encode(keccak256(abi.encode(
///     keccak256(abi.encodePacked(commands)),
///     _getStateHash(state, stateBitmap),
///     stateBitmap,
///     positionId,
///     isDebt,
///     groupId,
///     keccak256(abi.encodePacked(affectedTokens)),
///     keccak256(abi.encodePacked(positionTokens)),
///     instructionType
/// ))))
/// ```
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] if `state.len() > 127`.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors all fields of ICaliber.Instruction cleanly"
)]
pub fn compute_makina_core_v2_leaf(
    position_id: U256,
    is_debt_mode: DebtPositionKind,
    group_id: U256,
    instruction_type: MakinaInstructionType,
    affected_tokens: &[Address],
    position_tokens: &[Address],
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    let commands_hash = compute_commands_hash(commands);
    let state_hash = compute_caliber_masked_state_hash(state, checked_bitmap)?;
    let affected_tokens_hash = compute_packed_address_array_hash(affected_tokens);
    let position_tokens_hash = compute_packed_address_array_hash(position_tokens);
    let is_debt_byte = u8::from(matches!(is_debt_mode, DebtPositionKind::Debt));

    // Pack the exact 9-word (288-byte) ABI encoding of `CaliberLeafPreimage` on the stack and
    // run one-shot `keccak256` (hitting `keccak_asm::digest_const` with zero heap allocation),
    // then double-hash `bytes32(inner_hash)`.
    let mut preimage = [0u8; 288];
    if let Some(dst) = preimage.get_mut(0..32) {
        dst.copy_from_slice(commands_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(32..64) {
        dst.copy_from_slice(state_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(80..96) {
        dst.copy_from_slice(&checked_bitmap.to_be_bytes());
    }
    if let Some(dst) = preimage.get_mut(96..128) {
        dst.copy_from_slice(&position_id.to_be_bytes::<32>());
    }
    if let Some(slot) = preimage.get_mut(159) {
        *slot = is_debt_byte;
    }
    if let Some(dst) = preimage.get_mut(160..192) {
        dst.copy_from_slice(&group_id.to_be_bytes::<32>());
    }
    if let Some(dst) = preimage.get_mut(192..224) {
        dst.copy_from_slice(affected_tokens_hash.as_slice());
    }
    if let Some(dst) = preimage.get_mut(224..256) {
        dst.copy_from_slice(position_tokens_hash.as_slice());
    }
    if let Some(slot) = preimage.get_mut(287) {
        *slot = instruction_type.as_u8();
    }
    let inner_hash = keccak256(preimage);
    Ok(keccak256(inner_hash.as_slice()))
}

/// Computes the exact **`MakinaX`** (`WeirollComponent.sol:260-285`) `OpenZeppelin` double-hashed
/// Merkle leaf matching the pinned `MakinaHQ/makina-x` verifier verbatim.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] if `state.len() > 127`.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors all fields of IWeirollComponent.Instruction cleanly"
)]
pub fn compute_makina_x_leaf(
    position_id: U256,
    is_debt_mode: DebtPositionKind,
    group_id: U256,
    instruction_type: MakinaInstructionType,
    affected_tokens: &[Address],
    position_tokens: &[Address],
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    // Verified byte-identical between `MakinaHQ/makina-core` `Caliber.sol:878-895` and
    // `MakinaHQ/makina-x` `WeirollComponent.sol:260-285`.
    compute_makina_core_v2_leaf(
        position_id,
        is_debt_mode,
        group_id,
        instruction_type,
        affected_tokens,
        position_tokens,
        commands,
        state,
        checked_bitmap,
    )
}

/// Dispatches leaf computation across all three [`MakinaInstructionMetadata`] dialects.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] if `state.len() > 127`.
pub fn compute_makina_leaf(
    metadata: &MakinaInstructionMetadata,
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    match metadata {
        MakinaInstructionMetadata::MediciV1 => {
            compute_medici_v1_leaf(commands, state, checked_bitmap)
        }
        MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            is_debt,
            group_id,
            instruction_type,
            affected_tokens,
            position_tokens,
            ..
        } => {
            let debt_kind = if *is_debt {
                DebtPositionKind::Debt
            } else {
                DebtPositionKind::Asset
            };
            compute_makina_core_v2_leaf(
                *position_id,
                debt_kind,
                *group_id,
                *instruction_type,
                affected_tokens,
                position_tokens,
                commands,
                state,
                checked_bitmap,
            )
        }
        MakinaInstructionMetadata::MakinaX {
            position_id,
            is_debt,
            group_id,
            instruction_type,
            affected_tokens,
            position_tokens,
            ..
        } => {
            let debt_kind = if *is_debt {
                DebtPositionKind::Debt
            } else {
                DebtPositionKind::Asset
            };
            compute_makina_x_leaf(
                *position_id,
                debt_kind,
                *group_id,
                *instruction_type,
                affected_tokens,
                position_tokens,
                commands,
                state,
                checked_bitmap,
            )
        }
    }
}

/// Clean-room binary Merkle tree builder producing OpenZeppelin-compatible proofs.
///
/// Stores all tree levels contiguously in a single flat pre-sized `Vec<B256>` allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakinaMerkleTree {
    nodes: Vec<B256>,
    leaf_count: usize,
    padding: MerkleOddPadding,
}

const fn total_merkle_nodes(leaf_count: usize) -> usize {
    let mut total = leaf_count;
    let mut level_len = leaf_count;
    while level_len > 1 {
        level_len = level_len.div_ceil(2);
        total = total.saturating_add(level_len);
    }
    total
}

const PARALLEL_MERKLE_MIN_LEAVES: usize = 4_096;
const PARALLEL_MERKLE_MIN_LEAVES_PER_WORKER: usize = 2_048;
const PARALLEL_MERKLE_MAX_WORKERS: usize = 16;

#[inline]
fn hash_level_slice(prev: &[B256], next: &mut [B256], padding: MerkleOddPadding) {
    let (pairs, remainder) = prev.as_chunks::<2>();
    let mut dst_iter = next.iter_mut();
    for (&[left, right], dst) in pairs.iter().zip(&mut dst_iter) {
        *dst = hash_sorted_pair(left, right);
    }
    if let ([left], Some(dst)) = (remainder, dst_iter.next()) {
        *dst = match padding {
            MerkleOddPadding::PromoteOdd => *left,
            MerkleOddPadding::PadWithSentinel(sentinel) => hash_sorted_pair(*left, sentinel),
        };
    }
}

fn hash_upper_levels_in_place(
    nodes: &mut [B256],
    mut level_start: usize,
    mut level_len: usize,
    padding: MerkleOddPadding,
) {
    while level_len > 1 {
        let next_start = level_start.saturating_add(level_len);
        let next_len = level_len.div_ceil(2);
        if let Some((head, tail)) = nodes.split_at_mut_checked(next_start)
            && let (Some(prev), Some(next)) =
                (head.get(level_start..next_start), tail.get_mut(..next_len))
        {
            hash_level_slice(prev, next, padding);
        }
        level_start = next_start;
        level_len = next_len;
    }
}

#[inline]
fn build_merkle_sequential(leaves: &[B256], padding: MerkleOddPadding) -> MakinaMerkleTree {
    let leaf_count = leaves.len();
    let mut nodes = Vec::with_capacity(total_merkle_nodes(leaf_count));
    nodes.extend_from_slice(leaves);
    let mut level_start = 0usize;
    let mut level_len = leaf_count;
    while level_len > 1 {
        let level_end = level_start.saturating_add(level_len);
        let mut idx = level_start;
        while idx.saturating_add(1) < level_end {
            if let (Some(&left), Some(&right)) = (nodes.get(idx), nodes.get(idx.saturating_add(1)))
            {
                nodes.push(hash_sorted_pair(left, right));
            }
            idx = idx.saturating_add(2);
        }
        if idx < level_end
            && let Some(&left) = nodes.get(idx)
        {
            match padding {
                MerkleOddPadding::PromoteOdd => nodes.push(left),
                MerkleOddPadding::PadWithSentinel(sentinel) => {
                    nodes.push(hash_sorted_pair(left, sentinel));
                }
            }
        }
        level_start = level_end;
        level_len = level_len.div_ceil(2);
    }
    MakinaMerkleTree {
        nodes,
        leaf_count,
        padding,
    }
}

fn run_subtree_worker(
    worker_leaves: &[B256],
    worker_levels: &mut [&mut [B256]],
    padding: MerkleOddPadding,
) {
    if let Some(lvl0) = worker_levels.first_mut()
        && lvl0.len() == worker_leaves.len()
    {
        lvl0.copy_from_slice(worker_leaves);
    }
    for lvl in 0..worker_levels.len().saturating_sub(1) {
        if let Some((left_part, right_part)) =
            worker_levels.split_at_mut_checked(lvl.saturating_add(1))
            && let (Some(prev), Some(next)) = (left_part.last(), right_part.first_mut())
        {
            hash_level_slice(prev, next, padding);
        }
    }
}

type SubtreeWorkerJob<'a> = (&'a [B256], SmallVec<[&'a mut [B256]; 32]>);

/// Builds a Merkle tree using a single-barrier `std::thread::scope` over `2^k`-aligned subtree
/// ranges so every non-final worker has even-aligned slices at every level `< k` and the final
/// worker handles any odd trailing node identically to [`build_merkle_sequential`].
fn build_merkle_parallel(
    leaves: &[B256],
    padding: MerkleOddPadding,
    workers: usize,
) -> MakinaMerkleTree {
    let leaf_count = leaves.len();
    let target_block = leaf_count.checked_div(workers).unwrap_or(0);
    if target_block < 2 {
        return build_merkle_sequential(leaves, padding);
    }
    let k = usize::try_from(target_block.ilog2()).unwrap_or(1).max(1);
    let Some(block_size) = u32::try_from(k)
        .ok()
        .and_then(|shift| 1usize.checked_shl(shift))
    else {
        return build_merkle_sequential(leaves, padding);
    };
    let num_blocks = leaf_count.div_ceil(block_size);
    if num_blocks < workers {
        return build_merkle_sequential(leaves, padding);
    }

    let mut nodes = vec![B256::ZERO; total_merkle_nodes(leaf_count)];
    let mut level_k_start = 0usize;
    let mut level_k_len = leaf_count;
    let mut rem_levels: SmallVec<[&mut [B256]; 32]> = SmallVec::new();
    {
        let mut tail = nodes.as_mut_slice();
        let mut cur_len = leaf_count;
        for lvl in 0..=k {
            if lvl == k {
                level_k_len = cur_len;
            } else {
                level_k_start = level_k_start.saturating_add(cur_len);
            }
            let Some((slice, rest)) = tail.split_at_mut_checked(cur_len) else {
                return build_merkle_sequential(leaves, padding);
            };
            rem_levels.push(slice);
            tail = rest;
            cur_len = cur_len.div_ceil(2);
        }
    }

    let base_blocks = num_blocks.checked_div(workers).unwrap_or(1);
    let rem_blocks = num_blocks.checked_rem(workers).unwrap_or(0);
    let mut rem_leaves = leaves;
    let mut jobs: SmallVec<[SubtreeWorkerJob<'_>; PARALLEL_MERKLE_MAX_WORKERS]> = SmallVec::new();

    for w in 0..workers {
        let b_count = base_blocks.saturating_add(usize::from(w < rem_blocks));
        let leaf_take = b_count.saturating_mul(block_size).min(rem_leaves.len());
        let Some((w_leaves, next_leaves)) = rem_leaves.split_at_checked(leaf_take) else {
            return build_merkle_sequential(leaves, padding);
        };
        rem_leaves = next_leaves;

        let mut w_levels: SmallVec<[&mut [B256]; 32]> = SmallVec::new();
        for (lvl, rem_lvl) in rem_levels.iter_mut().enumerate() {
            let shift = u32::try_from(k.saturating_sub(lvl)).unwrap_or(0);
            let stride = 1usize.checked_shl(shift).unwrap_or(1);
            let take = b_count.saturating_mul(stride).min(rem_lvl.len());
            let full = core::mem::take(rem_lvl);
            let Some((head, tail)) = full.split_at_mut_checked(take) else {
                return build_merkle_sequential(leaves, padding);
            };
            *rem_lvl = tail;
            w_levels.push(head);
        }
        jobs.push((w_leaves, w_levels));
    }
    drop(rem_levels);

    if !execute_subtree_jobs_parallel(jobs, padding) {
        return build_merkle_sequential(leaves, padding);
    }

    hash_upper_levels_in_place(&mut nodes, level_k_start, level_k_len, padding);
    MakinaMerkleTree {
        nodes,
        leaf_count,
        padding,
    }
}

fn execute_subtree_jobs_parallel(
    jobs: SmallVec<[SubtreeWorkerJob<'_>; PARALLEL_MERKLE_MAX_WORKERS]>,
    padding: MerkleOddPadding,
) -> bool {
    let mut worker_failed = false;
    std::thread::scope(|scope| {
        let mut handles: SmallVec<
            [std::thread::ScopedJoinHandle<'_, ()>; PARALLEL_MERKLE_MAX_WORKERS],
        > = SmallVec::new();
        let mut iter = jobs.into_iter();
        let first_job = iter.next();
        for (w_leaves, mut w_levels) in iter {
            if let Ok(handle) = std::thread::Builder::new().spawn_scoped(scope, move || {
                run_subtree_worker(w_leaves, &mut w_levels, padding);
            }) {
                handles.push(handle);
            } else {
                worker_failed = true;
                break;
            }
        }
        if !worker_failed && let Some((w_leaves, mut w_levels)) = first_job {
            run_subtree_worker(w_leaves, &mut w_levels, padding);
        }
        for handle in handles {
            if handle.join().is_err() {
                worker_failed = true;
            }
        }
    });
    !worker_failed
}

impl MakinaMerkleTree {
    /// Builds a Merkle tree from `leaves` (must be non-empty).
    ///
    /// # Errors
    ///
    /// Returns [`LoweringError::InvalidCallSpec`] if `leaves` is empty.
    pub fn build(leaves: &[B256], padding: MerkleOddPadding) -> Result<Self, LoweringError> {
        if leaves.is_empty() {
            return Err(LoweringError::InvalidCallSpec(
                "cannot build Makina Merkle tree from zero leaves".to_owned(),
            ));
        }

        let leaf_count = leaves.len();
        let workers = if leaf_count >= PARALLEL_MERKLE_MIN_LEAVES {
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(
                    leaf_count
                        .checked_div(PARALLEL_MERKLE_MIN_LEAVES_PER_WORKER)
                        .unwrap_or(1),
                )
                .clamp(1, PARALLEL_MERKLE_MAX_WORKERS)
        } else {
            1
        };

        if workers <= 1 {
            Ok(build_merkle_sequential(leaves, padding))
        } else {
            Ok(build_merkle_parallel(leaves, padding, workers))
        }
    }

    /// Returns the Merkle root.
    #[must_use]
    pub fn root(&self) -> B256 {
        self.nodes.last().copied().unwrap_or(B256::ZERO)
    }

    /// Generates the sibling proof for `leaf_index`.
    ///
    /// # Errors
    ///
    /// Returns [`LoweringError::InvalidCallSpec`] if `leaf_index` is out of bounds.
    pub fn proof(&self, leaf_index: usize) -> Result<Vec<B256>, LoweringError> {
        if leaf_index >= self.leaf_count {
            return Err(LoweringError::InvalidCallSpec(format!(
                "Merkle leaf index {leaf_index} out of bounds (len {})",
                self.leaf_count
            )));
        }

        let max_depth = usize::try_from(
            usize::BITS.saturating_sub(self.leaf_count.saturating_sub(1).leading_zeros()),
        )
        .unwrap_or(0);
        let mut proof = Vec::with_capacity(max_depth);
        let mut level_start = 0usize;
        let mut level_len = self.leaf_count;
        let mut idx = leaf_index;

        while level_len > 1 {
            let sibling_idx = idx ^ 1;
            if sibling_idx < level_len {
                if let Some(&sibling) = self.nodes.get(level_start.saturating_add(sibling_idx)) {
                    proof.push(sibling);
                }
            } else if let MerkleOddPadding::PadWithSentinel(sentinel) = self.padding {
                proof.push(sentinel);
            }
            level_start = level_start.saturating_add(level_len);
            level_len = level_len.div_ceil(2);
            idx /= 2;
        }

        Ok(proof)
    }
}

// ============================================================================
// Single-Allocation Solidity ABI Encoders for Makina / Weiroll Envelopes
// ============================================================================

/// Rounds `len` up to the next 32-byte ABI word boundary without overflow panics.
#[must_use]
pub(crate) const fn abi_padded_len(len: usize) -> usize {
    let rem = len % 32;
    if rem == 0 {
        len
    } else {
        len.saturating_add(32usize.saturating_sub(rem))
    }
}

/// Computes the exact ABI byte length of a `CaliberInstruction` tuple body (without outer offset).
#[must_use]
pub(crate) const fn caliber_instruction_abi_size(
    affected_tokens_len: usize,
    position_tokens_len: usize,
    commands_len: usize,
    state_len: usize,
    state_tail_bytes: usize,
    merkle_proof_len: usize,
) -> usize {
    // 10 head words (320B) + 5 dynamic array length words (160B) = 480B,
    // plus 32B per element across the 5 arrays, plus padded `bytes[] state` element tails.
    480usize
        .saturating_add(
            affected_tokens_len
                .saturating_add(position_tokens_len)
                .saturating_add(commands_len)
                .saturating_add(state_len)
                .saturating_add(merkle_proof_len)
                .saturating_mul(32),
        )
        .saturating_add(state_tail_bytes)
}

#[inline]
pub(crate) fn write_abi_usize(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&U256::from(value).to_be_bytes::<32>());
}

#[inline]
pub(crate) fn write_abi_address(out: &mut Vec<u8>, addr: Address) {
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(addr.as_slice());
}

#[inline]
pub(crate) fn write_abi_bytes_padded(out: &mut Vec<u8>, data: &[u8]) {
    write_abi_usize(out, data.len());
    out.extend_from_slice(data);
    let rem = data.len() % 32;
    if rem != 0 {
        let pad = 32usize.saturating_sub(rem);
        if let Some(zeros) = [0u8; 32].get(..pad) {
            out.extend_from_slice(zeros);
        }
    }
}

#[derive(Clone, Copy)]
enum StateSlots<'a> {
    Bytes(&'a [Bytes]),
    AlloyBytes(&'a [alloy_primitives::Bytes]),
}

impl<'a> StateSlots<'a> {
    const fn len(self) -> usize {
        match self {
            Self::Bytes(slots) => slots.len(),
            Self::AlloyBytes(slots) => slots.len(),
        }
    }

    fn get(self, idx: usize) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(slots) => slots.get(idx).map(Bytes::as_ref),
            Self::AlloyBytes(slots) => slots.get(idx).map(alloy_primitives::Bytes::as_ref),
        }
    }

    fn tail_bytes(self) -> usize {
        let mut total = 0usize;
        let len = self.len();
        let mut idx = 0usize;
        while idx < len {
            if let Some(slot) = self.get(idx) {
                total = total
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(slot.len()));
            }
            idx = idx.saturating_add(1);
        }
        total
    }

    fn write_abi_array(self, out: &mut Vec<u8>) {
        let len = self.len();
        write_abi_usize(out, len);
        let mut cursor = len.saturating_mul(32);
        let mut idx = 0usize;
        while idx < len {
            write_abi_usize(out, cursor);
            if let Some(slot) = self.get(idx) {
                cursor = cursor
                    .saturating_add(32)
                    .saturating_add(abi_padded_len(slot.len()));
            }
            idx = idx.saturating_add(1);
        }
        let mut tail_idx = 0usize;
        while tail_idx < len {
            if let Some(slot) = self.get(tail_idx) {
                write_abi_bytes_padded(out, slot);
            }
            tail_idx = tail_idx.saturating_add(1);
        }
    }
}

struct CaliberInstructionRef<'a> {
    position_id: U256,
    debt_kind: DebtPositionKind,
    group_id: U256,
    instruction_type: u8,
    affected_tokens: &'a [Address],
    position_tokens: &'a [Address],
    commands: &'a [B256],
    state: StateSlots<'a>,
    state_bitmap: u128,
    merkle_proof: &'a [B256],
}

impl<'a> CaliberInstructionRef<'a> {
    const EMPTY: Self = Self {
        position_id: U256::ZERO,
        debt_kind: DebtPositionKind::Asset,
        group_id: U256::ZERO,
        instruction_type: 0,
        affected_tokens: &[],
        position_tokens: &[],
        commands: &[],
        state: StateSlots::Bytes(&[]),
        state_bitmap: 0,
        merkle_proof: &[],
    };

    fn from_instruction(inst: &'a CaliberInstruction) -> Self {
        Self {
            position_id: inst.positionId,
            debt_kind: if inst.isDebt {
                DebtPositionKind::Debt
            } else {
                DebtPositionKind::Asset
            },
            group_id: inst.groupId,
            instruction_type: inst.instructionType,
            affected_tokens: &inst.affectedTokens,
            position_tokens: &inst.positionTokens,
            commands: &inst.commands,
            state: StateSlots::AlloyBytes(&inst.state),
            state_bitmap: inst.stateBitmap,
            merkle_proof: &inst.merkleProof,
        }
    }

    fn body_size(&self) -> (usize, usize) {
        let state_tail_bytes = self.state.tail_bytes();
        let size = caliber_instruction_abi_size(
            self.affected_tokens.len(),
            self.position_tokens.len(),
            self.commands.len(),
            self.state.len(),
            state_tail_bytes,
            self.merkle_proof.len(),
        );
        (size, state_tail_bytes)
    }

    fn encode_body(&self, out: &mut Vec<u8>, state_tail_bytes: usize) {
        let affected_size = 32usize.saturating_add(self.affected_tokens.len().saturating_mul(32));
        let position_size = 32usize.saturating_add(self.position_tokens.len().saturating_mul(32));
        let commands_size = 32usize.saturating_add(self.commands.len().saturating_mul(32));
        let state_size = 32usize
            .saturating_add(self.state.len().saturating_mul(32))
            .saturating_add(state_tail_bytes);

        let off_affected = 320usize;
        let off_position = off_affected.saturating_add(affected_size);
        let off_commands = off_position.saturating_add(position_size);
        let off_state = off_commands.saturating_add(commands_size);
        let off_proof = off_state.saturating_add(state_size);

        // 10-word tuple head
        out.extend_from_slice(&self.position_id.to_be_bytes::<32>());
        out.extend_from_slice(&[0u8; 31]);
        out.push(u8::from(matches!(self.debt_kind, DebtPositionKind::Debt)));
        out.extend_from_slice(&self.group_id.to_be_bytes::<32>());
        out.extend_from_slice(&[0u8; 31]);
        out.push(self.instruction_type);
        write_abi_usize(out, off_affected);
        write_abi_usize(out, off_position);
        write_abi_usize(out, off_commands);
        write_abi_usize(out, off_state);
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&self.state_bitmap.to_be_bytes());
        write_abi_usize(out, off_proof);

        // Tail 1: address[] affectedTokens
        write_abi_usize(out, self.affected_tokens.len());
        for &addr in self.affected_tokens {
            write_abi_address(out, addr);
        }

        // Tail 2: address[] positionTokens
        write_abi_usize(out, self.position_tokens.len());
        for &addr in self.position_tokens {
            write_abi_address(out, addr);
        }

        // Tail 3: bytes32[] commands
        write_abi_usize(out, self.commands.len());
        for cmd in self.commands {
            out.extend_from_slice(cmd.as_slice());
        }

        // Tail 4: bytes[] state
        self.state.write_abi_array(out);

        // Tail 5: bytes32[] merkleProof
        write_abi_usize(out, self.merkle_proof.len());
        for node in self.merkle_proof {
            out.extend_from_slice(node.as_slice());
        }
    }
}

fn encode_account_for_position_ref(selector: [u8; 4], inst: &CaliberInstructionRef<'_>) -> Bytes {
    let (body_size, state_tail_bytes) = inst.body_size();
    let mut out = Vec::with_capacity(36usize.saturating_add(body_size));
    out.extend_from_slice(&selector);
    write_abi_usize(&mut out, 32);
    inst.encode_body(&mut out, state_tail_bytes);
    Bytes::from(out)
}

fn encode_manage_position_ref(
    mgmt: &CaliberInstructionRef<'_>,
    acct: &CaliberInstructionRef<'_>,
) -> Bytes {
    let (mgmt_size, mgmt_state_tail) = mgmt.body_size();
    let (acct_size, acct_state_tail) = acct.body_size();
    let mut out = Vec::with_capacity(68usize.saturating_add(mgmt_size).saturating_add(acct_size));
    out.extend_from_slice(&managePositionCall::SELECTOR);
    write_abi_usize(&mut out, 64);
    write_abi_usize(&mut out, 64usize.saturating_add(mgmt_size));
    mgmt.encode_body(&mut out, mgmt_state_tail);
    acct.encode_body(&mut out, acct_state_tail);
    Bytes::from(out)
}

fn encode_harvest_ref(
    inst: &CaliberInstructionRef<'_>,
    swap_orders: &[MakinaSwapOrderSpec],
) -> Bytes {
    let (inst_size, inst_state_tail) = inst.body_size();
    let mut orders_tails_size = 0usize;
    for order in swap_orders {
        orders_tails_size = orders_tails_size
            .saturating_add(224)
            .saturating_add(abi_padded_len(order.data.len()));
    }
    let orders_section_size = 32usize
        .saturating_add(swap_orders.len().saturating_mul(32))
        .saturating_add(orders_tails_size);
    let mut out = Vec::with_capacity(
        68usize
            .saturating_add(inst_size)
            .saturating_add(orders_section_size),
    );
    out.extend_from_slice(&harvestCall::SELECTOR);
    write_abi_usize(&mut out, 64);
    write_abi_usize(&mut out, 64usize.saturating_add(inst_size));
    inst.encode_body(&mut out, inst_state_tail);

    write_abi_usize(&mut out, swap_orders.len());
    let mut cursor = swap_orders.len().saturating_mul(32);
    for order in swap_orders {
        write_abi_usize(&mut out, cursor);
        cursor = cursor
            .saturating_add(224)
            .saturating_add(abi_padded_len(order.data.len()));
    }
    for order in swap_orders {
        out.extend_from_slice(&[0u8; 30]);
        out.extend_from_slice(&order.swapper_id.to_be_bytes());
        write_abi_usize(&mut out, 192);
        write_abi_address(&mut out, order.input_token);
        write_abi_address(&mut out, order.output_token);
        out.extend_from_slice(&order.input_amount.to_be_bytes::<32>());
        out.extend_from_slice(&order.min_output_amount.to_be_bytes::<32>());
        write_abi_bytes_padded(&mut out, &order.data);
    }
    Bytes::from(out)
}

fn encode_manage_flash_loan_ref(
    inst: &CaliberInstructionRef<'_>,
    token: Address,
    amount: U256,
) -> Bytes {
    let (inst_size, inst_state_tail) = inst.body_size();
    let mut out = Vec::with_capacity(100usize.saturating_add(inst_size));
    out.extend_from_slice(&manageFlashLoanCall::SELECTOR);
    write_abi_usize(&mut out, 96);
    write_abi_address(&mut out, token);
    out.extend_from_slice(&amount.to_be_bytes::<32>());
    inst.encode_body(&mut out, inst_state_tail);
    Bytes::from(out)
}

// ============================================================================
// Calldata Envelope Encoders & Main Makina Lowering Entrypoint
// ============================================================================

/// Encodes `MediciV1` `executeAndReturnData11818653(bytes32[],bytes[],uint128,bytes32[])` calldata.
#[must_use]
pub fn encode_medici_v1_calldata(
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
) -> Bytes {
    let slots = StateSlots::Bytes(state);
    let state_tail_bytes = slots.tail_bytes();
    let commands_size = 32usize.saturating_add(commands.len().saturating_mul(32));
    let state_size = 32usize
        .saturating_add(state.len().saturating_mul(32))
        .saturating_add(state_tail_bytes);
    let proof_size = 32usize.saturating_add(merkle_proof.len().saturating_mul(32));
    let total_size = 132usize
        .saturating_add(commands_size)
        .saturating_add(state_size)
        .saturating_add(proof_size);

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(&executeAndReturnData11818653Call::SELECTOR);
    write_abi_usize(&mut out, 128);
    write_abi_usize(&mut out, 128usize.saturating_add(commands_size));
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&checked_bitmap.to_be_bytes());
    write_abi_usize(
        &mut out,
        128usize
            .saturating_add(commands_size)
            .saturating_add(state_size),
    );

    write_abi_usize(&mut out, commands.len());
    for cmd in commands {
        out.extend_from_slice(cmd.as_slice());
    }
    slots.write_abi_array(&mut out);
    write_abi_usize(&mut out, merkle_proof.len());
    for node in merkle_proof {
        out.extend_from_slice(node.as_slice());
    }
    Bytes::from(out)
}

/// Encodes `Caliber.accountForPosition(ICaliber.Instruction)` / `MakinaXModule.accountForPosition`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly from borrowed views"
)]
#[must_use]
pub fn encode_caliber_account_for_position_calldata(instruction: CaliberInstruction) -> Bytes {
    let view = CaliberInstructionRef::from_instruction(&instruction);
    encode_account_for_position_ref(accountForPositionCall::SELECTOR, &view)
}

/// Encodes `Caliber.managePosition(mgmtInstruction, acctInstruction)` / `MakinaXModule.managePosition`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly from borrowed views"
)]
#[must_use]
pub fn encode_caliber_manage_position_calldata(
    mgmt_instruction: CaliberInstruction,
    acct_instruction: CaliberInstruction,
) -> Bytes {
    let mgmt = CaliberInstructionRef::from_instruction(&mgmt_instruction);
    let acct = CaliberInstructionRef::from_instruction(&acct_instruction);
    encode_manage_position_ref(&mgmt, &acct)
}

/// Encodes `Caliber.harvest(instruction, swapOrders)` / `MakinaXModule.harvest`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly from borrowed views"
)]
#[must_use]
pub fn encode_caliber_harvest_calldata(
    instruction: CaliberInstruction,
    swap_orders: &[MakinaSwapOrderSpec],
) -> Bytes {
    let view = CaliberInstructionRef::from_instruction(&instruction);
    encode_harvest_ref(&view, swap_orders)
}

/// Encodes `Caliber.manageFlashLoan(instruction, token, amount)` / `MakinaXModule.manageFlashLoan`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly from borrowed views"
)]
#[must_use]
pub fn encode_caliber_manage_flash_loan_calldata(
    instruction: CaliberInstruction,
    token: Address,
    amount: U256,
) -> Bytes {
    let view = CaliberInstructionRef::from_instruction(&instruction);
    encode_manage_flash_loan_ref(&view, token, amount)
}

fn validate_makina_capabilities_and_value(
    request: &LoweringRequest,
    calls: CallList<'_>,
    dialect: MakinaDialect,
) -> Result<(), LoweringError> {
    let caps = backend_capabilities(request.target);
    let mut sum_value = U256::ZERO;

    for (idx, call) in calls.iter().enumerate() {
        require_caller_context(
            idx,
            call,
            request.target,
            caps.flags,
            format_args!("the {dialect:?} caliber or Safe-module executor"),
        )?;
        if !caps.flags.contains(BackendCapFlags::SUPPORTS_NATIVE_VALUE)
            && !call.native_value.is_zero()
        {
            return Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                target: request.target,
                capability: "SUPPORTS_NATIVE_VALUE",
                detail: format!(
                    "call #{idx} requests native ETH value, but Makina {dialect:?} does not support forwarding native ETH value"
                ),
            });
        }
        sum_value = sum_value.checked_add(call.native_value).ok_or_else(|| {
            LoweringError::InvalidCallSpec("Makina native ETH value sum overflow".to_owned())
        })?;
    }

    if !caps.flags.contains(BackendCapFlags::SUPPORTS_NATIVE_VALUE)
        && !request.native_value.is_zero()
    {
        return Err(LoweringError::UnsupportedCapability {
            code: DiagCode::E4005,
            target: request.target,
            capability: "SUPPORTS_NATIVE_VALUE",
            detail: format!(
                "Makina {dialect:?} dialect does not support forwarding native ETH value"
            ),
        });
    }

    if sum_value != request.native_value {
        return Err(LoweringError::NativeValueMismatch {
            expected_total: request.native_value,
            actual_sum: sum_value,
        });
    }

    Ok(())
}

/// Encodes `MakinaXModule.accountForPosition(instruction)` calldata (1-word `uint256` return).
#[expect(
    clippy::needless_pass_by_value,
    reason = "preserves public by-value API while encoding directly from borrowed views"
)]
#[must_use]
pub fn encode_makina_x_account_for_position_calldata(instruction: CaliberInstruction) -> Bytes {
    let view = CaliberInstructionRef::from_instruction(&instruction);
    encode_account_for_position_ref(makina_x_abi::accountForPositionCall::SELECTOR, &view)
}

/// Decodes the 2-word `(uint256, int256)` return data of `Caliber.accountForPosition`.
///
/// # Errors
///
/// Returns [`LoweringError::InvalidCallSpec`] if `return_data` is not a valid 2-word ABI tuple.
pub fn decode_caliber_account_for_position_return(
    return_data: &[u8],
) -> Result<(U256, I256), LoweringError> {
    let decoded = accountForPositionCall::abi_decode_returns(return_data).map_err(|err| {
        LoweringError::InvalidCallSpec(format!(
            "invalid Caliber accountForPosition 2-word return data: {err}"
        ))
    })?;
    Ok((decoded._0, decoded._1))
}

/// Decodes the 1-word `uint256` return data of `MakinaXModule.accountForPosition` (`M1`).
///
/// # Errors
///
/// Returns [`LoweringError::InvalidCallSpec`] if `return_data` is not a valid single `uint256` word.
pub fn decode_makina_x_account_for_position_return(
    return_data: &[u8],
) -> Result<U256, LoweringError> {
    if return_data.len() != 32 {
        return Err(LoweringError::InvalidCallSpec(format!(
            "MakinaX accountForPosition expects 32-byte single uint256 return, got {} bytes",
            return_data.len()
        )));
    }
    makina_x_abi::accountForPositionCall::abi_decode_returns(return_data).map_err(|err| {
        LoweringError::InvalidCallSpec(format!(
            "invalid MakinaX accountForPosition return data: {err}"
        ))
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "dispatches verified Caliber/MakinaX instruction into its exact Solidity entrypoint"
)]
fn encode_caliber_or_makinax_envelope(
    dialect: MakinaDialect,
    position_id: U256,
    debt_kind: DebtPositionKind,
    group_id: U256,
    instruction_type: MakinaInstructionType,
    affected_tokens: &[Address],
    position_tokens: &[Address],
    dispatch: &MakinaDispatchSpec,
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
    merkle_proof: &[B256],
    expected_root: B256,
    policy: &LoweringPolicy,
) -> Result<(Bytes, Option<Box<MakinaCaliberDispatch>>), LoweringError> {
    if dispatch.expected_instruction_type() != instruction_type {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Makina instruction_type {instruction_type:?} does not match dispatch {:?}",
            dispatch.expected_instruction_type()
        )));
    }

    let primary = CaliberInstructionRef {
        position_id,
        debt_kind,
        group_id,
        instruction_type: instruction_type.as_u8(),
        affected_tokens,
        position_tokens,
        commands,
        state: StateSlots::Bytes(state),
        state_bitmap: checked_bitmap,
        merkle_proof,
    };

    let (envelope, entrypoint) = match dispatch {
        MakinaDispatchSpec::AccountForPosition => (
            match dialect {
                MakinaDialect::MakinaX => encode_account_for_position_ref(
                    makina_x_abi::accountForPositionCall::SELECTOR,
                    &primary,
                ),
                MakinaDialect::MakinaCoreV2 | MakinaDialect::MediciV1 => {
                    encode_account_for_position_ref(accountForPositionCall::SELECTOR, &primary)
                }
            },
            MakinaCaliberEntrypoint::AccountForPosition,
        ),
        MakinaDispatchSpec::ManagePosition { paired_accounting } => {
            let (envelope, paired_dispatch) = if let Some(paired) = paired_accounting.as_ref() {
                verify_paired_accounting(position_id, debt_kind, paired, expected_root, policy)?;
                let acct = CaliberInstructionRef {
                    position_id,
                    debt_kind,
                    group_id: paired.group_id,
                    instruction_type: MakinaInstructionType::Accounting.as_u8(),
                    affected_tokens: &paired.affected_tokens,
                    position_tokens: &paired.position_tokens,
                    commands: &paired.commands,
                    state: StateSlots::Bytes(&paired.state),
                    state_bitmap: paired.state_bitmap,
                    merkle_proof: &paired.merkle_proof,
                };
                let envelope = encode_manage_position_ref(&primary, &acct);
                let paired_dispatch = Box::new(MakinaAccountingDispatch {
                    group_id: paired.group_id,
                    affected_tokens: paired.affected_tokens.clone(),
                    position_tokens: paired.position_tokens.clone(),
                    commands: paired.commands.clone(),
                    state: paired.state.iter().map(|slot| slot.slice(..)).collect(),
                    state_bitmap: paired.state_bitmap,
                    merkle_proof: paired.merkle_proof.clone(),
                });
                (envelope, Some(paired_dispatch))
            } else {
                (
                    encode_manage_position_ref(&primary, &CaliberInstructionRef::EMPTY),
                    None,
                )
            };
            (
                envelope,
                MakinaCaliberEntrypoint::ManagePosition {
                    paired_accounting: paired_dispatch,
                },
            )
        }
        MakinaDispatchSpec::Harvest { swap_orders } => {
            if swap_orders
                .iter()
                .any(|order| !order.input_amount.is_zero() && order.min_output_amount.is_zero())
            {
                return Err(LoweringError::PolicyViolation {
                    code: DiagCode::E5005,
                    detail: String::from(
                        "Makina Harvest swap order with nonzero input requires a positive min_output_amount floor",
                    ),
                });
            }
            (
                encode_harvest_ref(&primary, swap_orders),
                MakinaCaliberEntrypoint::Harvest {
                    swap_orders: swap_orders
                        .iter()
                        .map(|order| MakinaDispatchSwapOrder {
                            swapper_id: order.swapper_id,
                            data: order.data.slice(..),
                            input_token: order.input_token,
                            output_token: order.output_token,
                            input_amount: order.input_amount,
                            min_output_amount: order.min_output_amount,
                        })
                        .collect(),
                },
            )
        }
        MakinaDispatchSpec::ManageFlashLoan { .. } => return Err(LoweringError::InvalidCallSpec(
            "manageFlashLoan cannot be dispatched as a standalone top-level transaction; invoke it inside an active flash-loan callback initiated by managePosition (M1)"
                .to_owned(),
        )),
    };
    Ok((
        envelope,
        Some(Box::new(MakinaCaliberDispatch {
            position_id,
            is_debt: matches!(debt_kind, DebtPositionKind::Debt),
            group_id,
            affected_tokens: affected_tokens.to_vec(),
            position_tokens: position_tokens.to_vec(),
            entrypoint,
        })),
    ))
}

fn verify_paired_accounting(
    position_id: U256,
    debt_kind: DebtPositionKind,
    paired: &MakinaPairedAccounting,
    expected_root: B256,
    policy: &LoweringPolicy,
) -> Result<(), LoweringError> {
    crate::weiroll::validate_weiroll_program_for_dialect(
        &paired.commands,
        &paired.state,
        WeirollDialect::MakinaVerifiedVm,
        policy,
    )?;
    let mut cmd_iter = paired.commands.iter().copied();
    while let Some(word) = cmd_iter.next() {
        let decoded = crate::weiroll::decode_weiroll_command_word(word);
        if decoded.call_kind != crate::spec::CallKind::StaticCall {
            return Err(LoweringError::PolicyViolation {
                code: DiagCode::E5005,
                detail: String::from(
                    "FC-03 violation: Makina paired accounting commands must be read-only StaticCall",
                ),
            });
        }
        if decoded.is_extended() {
            let _ = cmd_iter.next();
        }
    }
    let acct_leaf = compute_makina_core_v2_leaf(
        position_id,
        debt_kind,
        paired.group_id,
        MakinaInstructionType::Accounting,
        &paired.affected_tokens,
        &paired.position_tokens,
        &paired.commands,
        &paired.state,
        paired.state_bitmap,
    )?;
    let computed_root = compute_merkle_root_from_proof(acct_leaf, &paired.merkle_proof);
    if computed_root != expected_root {
        return Err(LoweringError::MerkleRootMismatch {
            code: DiagCode::E5015,
            expected_root,
            computed_root,
        });
    }
    Ok(())
}

/// Lowers a [`LoweringRequest`] targeting `ExecutionTarget::Makina { dialect }`, verifying:
/// 1. `BackendCapFlags` caller-context (`HOLDER_IS_MSG_SENDER`, `HOLDER_IS_TX_ORIGIN`) & exact native ETH value
///    conservation across all dialects;
/// 2. Full Weiroll `FC-03` selector/flag/delegatecall/recipient/spender/numeric-bound pinning;
/// 3. Slot-index MSB-first `uint128` bitmap with strict checked-slot policy;
/// 4. Exact pinned verifier Merkle leaf computation (`MediciV1` vs `Caliber.sol` / `WeirollComponent.sol`);
/// 5. Pre-simulation active onchain Merkle root verification (`E5015` on mismatch!), including
///    paired accounting instruction verification for `managePosition`;
/// 6. Exact ABI dispatch by `InstructionType`.
///
/// # Errors
///
/// Returns [`LoweringError`] on missing [`MakinaContext`], dialect mismatch, capability/value
/// mismatch, `FC-03` violation, `E4008` state overflow, or `E5015` Merkle root mismatch.
pub(crate) fn lower_makina(
    request: &LoweringRequest,
    calls: CallList<'_>,
    dialect: MakinaDialect,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    let ctx = require_makina_authorization(request)?;
    validate_makina_capabilities_and_value(request, calls, dialect)?;
    encode_makina_program(calls, dialect, ctx, policy)
}

pub(crate) fn require_makina_authorization(
    request: &LoweringRequest,
) -> Result<&MakinaContext, LoweringError> {
    request
        .makina
        .as_ref()
        .filter(|context| !context.expected_root.is_zero())
        .ok_or(LoweringError::MakinaAuthorizationMissing {
            code: DiagCode::E5015,
        })
}

/// Verifies full Makina Weiroll `FC-03` constraints, slot-index bitmap, Merkle leaf & proof root
/// match (including paired accounting instruction for `managePosition`), and dispatch invariants,
/// returning the exact ABI-encoded outer envelope byte length without materializing the envelope
/// buffer.
#[expect(
    clippy::too_many_lines,
    reason = "mirrors encode_makina_program authorization checks with closed-form ABI sizing"
)]
pub(crate) fn verify_makina_program_and_estimate_len(
    calls: CallList<'_>,
    ctx: &MakinaContext,
    policy: &LoweringPolicy,
) -> Result<usize, LoweringError> {
    if ctx.expected_root.is_zero() {
        return Err(LoweringError::MakinaAuthorizationMissing {
            code: DiagCode::E5015,
        });
    }
    let encoded =
        compile_weiroll_program_for_dialect_list(calls, WeirollDialect::MakinaVerifiedVm, policy)?;
    let checked_bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len())?;
    let merkle_leaf = compute_makina_leaf(
        &ctx.metadata,
        &encoded.commands,
        &encoded.state,
        checked_bitmap,
    )?;
    let computed_root = compute_merkle_root_from_proof(merkle_leaf, &ctx.merkle_proof);
    if computed_root != ctx.expected_root {
        return Err(LoweringError::MerkleRootMismatch {
            code: DiagCode::E5015,
            expected_root: ctx.expected_root,
            computed_root,
        });
    }
    let state_tail_bytes = StateSlots::Bytes(&encoded.state).tail_bytes();
    match &ctx.metadata {
        MakinaInstructionMetadata::MediciV1 => {
            // 4B selector + 128B head + 3*32B array lens + (cmds + state + proof)*32B + state tails
            Ok(228usize
                .saturating_add(
                    encoded
                        .commands
                        .len()
                        .saturating_add(encoded.state.len())
                        .saturating_add(ctx.merkle_proof.len())
                        .saturating_mul(32),
                )
                .saturating_add(state_tail_bytes))
        }
        MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            is_debt,
            instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
            ..
        }
        | MakinaInstructionMetadata::MakinaX {
            position_id,
            is_debt,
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
                encoded.commands.len(),
                encoded.state.len(),
                state_tail_bytes,
                ctx.merkle_proof.len(),
            );
            match dispatch {
                MakinaDispatchSpec::AccountForPosition => Ok(36usize.saturating_add(primary_size)),
                MakinaDispatchSpec::ManagePosition { paired_accounting } => {
                    let acct_size = if let Some(paired) = paired_accounting.as_ref() {
                        let debt_kind = if *is_debt {
                            DebtPositionKind::Debt
                        } else {
                            DebtPositionKind::Asset
                        };
                        verify_paired_accounting(
                            *position_id,
                            debt_kind,
                            paired,
                            ctx.expected_root,
                            policy,
                        )?;
                        let paired_state_tail = StateSlots::Bytes(&paired.state).tail_bytes();
                        caliber_instruction_abi_size(
                            paired.affected_tokens.len(),
                            paired.position_tokens.len(),
                            paired.commands.len(),
                            paired.state.len(),
                            paired_state_tail,
                            paired.merkle_proof.len(),
                        )
                    } else {
                        caliber_instruction_abi_size(0, 0, 0, 0, 0, 0)
                    };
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

pub(crate) fn encode_makina_program(
    calls: CallList<'_>,
    dialect: MakinaDialect,
    ctx: &MakinaContext,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    if ctx.expected_root.is_zero() {
        return Err(LoweringError::MakinaAuthorizationMissing {
            code: DiagCode::E5015,
        });
    }
    if ctx.metadata.dialect() != dialect {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Makina dialect mismatch: target={dialect:?}, metadata={:?}",
            ctx.metadata.dialect()
        )));
    }

    let encoded =
        compile_weiroll_program_for_dialect_list(calls, WeirollDialect::MakinaVerifiedVm, policy)?;
    let checked_bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len())?;
    let merkle_leaf = compute_makina_leaf(
        &ctx.metadata,
        &encoded.commands,
        &encoded.state,
        checked_bitmap,
    )?;

    let computed_root = compute_merkle_root_from_proof(merkle_leaf, &ctx.merkle_proof);
    if computed_root != ctx.expected_root {
        return Err(LoweringError::MerkleRootMismatch {
            code: DiagCode::E5015,
            expected_root: ctx.expected_root,
            computed_root,
        });
    }

    let (envelope, dispatch) = match &ctx.metadata {
        MakinaInstructionMetadata::MediciV1 => (
            encode_medici_v1_calldata(
                &encoded.commands,
                &encoded.state,
                checked_bitmap,
                &ctx.merkle_proof,
            ),
            None,
        ),
        MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            is_debt,
            group_id,
            instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
        }
        | MakinaInstructionMetadata::MakinaX {
            position_id,
            is_debt,
            group_id,
            instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
            ..
        } => encode_caliber_or_makinax_envelope(
            dialect,
            *position_id,
            if *is_debt {
                DebtPositionKind::Debt
            } else {
                DebtPositionKind::Asset
            },
            *group_id,
            *instruction_type,
            affected_tokens,
            position_tokens,
            dispatch,
            &encoded.commands,
            &encoded.state,
            checked_bitmap,
            &ctx.merkle_proof,
            ctx.expected_root,
            policy,
        )?,
    };

    let payload = LoweredPayload::Makina {
        dialect,
        commands: encoded.commands,
        state: encoded.state,
        checked_bitmap,
        merkle_leaf,
        merkle_proof: ctx.merkle_proof.clone(),
        expected_root: ctx.expected_root,
        dispatch,
    };

    Ok((payload, envelope, Vec::new()))
}

#[cfg(test)]
mod zero_alloc_parity_tests {
    use alloy_primitives::{Address, B256, U256, keccak256};
    use alloy_sol_types::{SolCall, SolValue};
    use bytes::Bytes;

    use super::{
        CaliberInstruction, CaliberLeafPreimage, CaliberSwapOrder, DebtPositionKind,
        MEDICI_V1_ODD_SENTINEL, MakinaMerkleTree, MerkleOddPadding, accountForPositionCall,
        compute_caliber_masked_state_hash, compute_commands_hash, compute_makina_core_v2_leaf,
        compute_packed_address_array_hash, encode_caliber_account_for_position_calldata,
        encode_caliber_harvest_calldata, encode_caliber_manage_flash_loan_calldata,
        encode_caliber_manage_position_calldata, encode_makina_x_account_for_position_calldata,
        encode_medici_v1_calldata, executeAndReturnData11818653Call, harvestCall, hash_sorted_pair,
        makina_x_abi, manageFlashLoanCall, managePositionCall, verify_merkle_proof,
    };
    use crate::spec::{MakinaInstructionType, MakinaSwapOrderSpec};

    #[test]
    fn streaming_makina_v2_leaf_matches_abi_encode_params_reference() {
        let affected = [Address::repeat_byte(0x11), Address::repeat_byte(0x22)];
        let position = [Address::repeat_byte(0x33)];
        let commands = [B256::repeat_byte(0xaa), B256::repeat_byte(0xbb)];
        let state = [
            Bytes::from_static(&[1u8; 32]),
            Bytes::from_static(&[2u8; 17]),
            Bytes::from_static(&[3u8; 64]),
        ];
        let bitmap = (1u128 << 127) | (1u128 << 125);

        for debt_kind in [DebtPositionKind::Asset, DebtPositionKind::Debt] {
            let streaming = compute_makina_core_v2_leaf(
                U256::from(42u64),
                debt_kind,
                U256::from(9u64),
                MakinaInstructionType::Management,
                &affected,
                &position,
                &commands,
                &state,
                bitmap,
            );
            let state_hash = compute_caliber_masked_state_hash(&state, bitmap);
            assert!(state_hash.is_ok(), "caliber masked state hash must succeed");
            if let Ok(state_hash) = state_hash {
                let inner = CaliberLeafPreimage {
                    commandsHash: compute_commands_hash(&commands),
                    stateHash: state_hash,
                    stateBitmap: bitmap,
                    positionId: U256::from(42u64),
                    isDebt: matches!(debt_kind, DebtPositionKind::Debt),
                    groupId: U256::from(9u64),
                    affectedTokensHash: compute_packed_address_array_hash(&affected),
                    positionTokensHash: compute_packed_address_array_hash(&position),
                    instructionType: MakinaInstructionType::Management.as_u8(),
                }
                .abi_encode_params();
                let expected = keccak256(keccak256(&inner).abi_encode());
                assert_eq!(
                    streaming.ok(),
                    Some(expected),
                    "streaming MakinaCoreV2 leaf must match Solidity abi.encode reference"
                );
            }
        }
    }

    #[test]
    fn flat_merkle_tree_matches_reference_across_odd_and_even_sizes() {
        for padding in [
            MerkleOddPadding::PromoteOdd,
            MerkleOddPadding::PadWithSentinel(MEDICI_V1_ODD_SENTINEL),
        ] {
            for count in 1usize..=35 {
                let leaves: Vec<B256> = (0..count).map(|i| keccak256(i.to_be_bytes())).collect();
                let tree = MakinaMerkleTree::build(&leaves, padding);
                assert!(tree.is_ok(), "tree build must succeed for non-empty leaves");
                if let Ok(tree) = tree {
                    let mut ref_levels: Vec<Vec<B256>> = vec![leaves.clone()];
                    while let Some(cur) = ref_levels.last()
                        && cur.len() > 1
                    {
                        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
                        let mut i = 0usize;
                        while i < cur.len() {
                            let left = cur.get(i).copied().unwrap_or(B256::ZERO);
                            if let Some(&right) = cur.get(i.saturating_add(1)) {
                                next.push(hash_sorted_pair(left, right));
                            } else {
                                match padding {
                                    MerkleOddPadding::PromoteOdd => next.push(left),
                                    MerkleOddPadding::PadWithSentinel(s) => {
                                        next.push(hash_sorted_pair(left, s));
                                    }
                                }
                            }
                            i = i.saturating_add(2);
                        }
                        ref_levels.push(next);
                    }
                    let ref_root = ref_levels
                        .last()
                        .and_then(|top| top.first().copied())
                        .unwrap_or(B256::ZERO);
                    assert_eq!(
                        tree.root(),
                        ref_root,
                        "flat Merkle root mismatch for count={count}, padding={padding:?}"
                    );

                    for (idx, &leaf) in leaves.iter().enumerate() {
                        let proof = tree.proof(idx);
                        assert!(proof.is_ok(), "proof generation must succeed");
                        if let Ok(proof) = proof {
                            assert!(
                                verify_merkle_proof(leaf, &proof, tree.root()),
                                "flat Merkle proof must verify for count={count}, idx={idx}, padding={padding:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    fn sample_caliber_instruction(
        debt_kind: DebtPositionKind,
        inst_type: u8,
    ) -> CaliberInstruction {
        CaliberInstruction {
            positionId: U256::from(123u64),
            isDebt: matches!(debt_kind, DebtPositionKind::Debt),
            groupId: U256::from(456u64),
            instructionType: inst_type,
            affectedTokens: vec![Address::repeat_byte(0x01), Address::repeat_byte(0x02)],
            positionTokens: vec![Address::repeat_byte(0x03)],
            commands: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
            state: vec![
                alloy_primitives::Bytes::new(),
                alloy_primitives::Bytes::from_static(&[0xaa]),
                alloy_primitives::Bytes::from_static(&[0xbb; 31]),
                alloy_primitives::Bytes::from_static(&[0xcc; 32]),
                alloy_primitives::Bytes::from_static(&[0xdd; 33]),
                alloy_primitives::Bytes::from_static(&[0xee; 65]),
            ],
            stateBitmap: 0xdead_beef_cafe_babe_0123_4567_89ab_cdefu128,
            merkleProof: vec![B256::repeat_byte(0x77), B256::repeat_byte(0x88)],
        }
    }

    #[test]
    fn single_alloc_medici_and_account_encoders_match_sol_call() {
        let commands = vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)];
        let state_raw = vec![
            Bytes::new(),
            Bytes::from_static(&[0xaa]),
            Bytes::from_static(&[0xbb; 31]),
            Bytes::from_static(&[0xcc; 32]),
            Bytes::from_static(&[0xdd; 33]),
            Bytes::from_static(&[0xee; 65]),
        ];
        let proof = vec![B256::repeat_byte(0x77), B256::repeat_byte(0x88)];
        let bitmap = 0xdead_beef_cafe_babe_0123_4567_89ab_cdefu128;

        let medici_fast = encode_medici_v1_calldata(&commands, &state_raw, bitmap, &proof);
        let medici_sol = executeAndReturnData11818653Call {
            commands,
            state: state_raw
                .iter()
                .map(|s| alloy_primitives::Bytes::from(s.slice(..)))
                .collect(),
            bitmap,
            proof,
        }
        .abi_encode();
        assert_eq!(
            medici_fast.as_ref(),
            medici_sol.as_slice(),
            "MediciV1 ABI mismatch"
        );

        let inst = sample_caliber_instruction(DebtPositionKind::Debt, 1);
        let caliber_fast = encode_caliber_account_for_position_calldata(inst.clone());
        let caliber_sol = accountForPositionCall {
            instruction: inst.clone(),
        }
        .abi_encode();
        assert_eq!(
            caliber_fast.as_ref(),
            caliber_sol.as_slice(),
            "Caliber accountForPosition mismatch"
        );

        let makinax_fast = encode_makina_x_account_for_position_calldata(inst.clone());
        let makinax_sol = makina_x_abi::accountForPositionCall {
            instruction: makina_x_abi::MakinaXInstruction {
                positionId: inst.positionId,
                isDebt: inst.isDebt,
                groupId: inst.groupId,
                instructionType: inst.instructionType,
                affectedTokens: inst.affectedTokens,
                positionTokens: inst.positionTokens,
                commands: inst.commands,
                state: inst.state,
                stateBitmap: inst.stateBitmap,
                merkleProof: inst.merkleProof,
            },
        }
        .abi_encode();
        assert_eq!(
            makinax_fast.as_ref(),
            makinax_sol.as_slice(),
            "MakinaX accountForPosition mismatch"
        );
    }

    #[test]
    fn single_alloc_manage_harvest_and_flashloan_encoders_match_sol_call() {
        for acct_inst in [
            CaliberInstruction::default(),
            sample_caliber_instruction(DebtPositionKind::Asset, 1),
        ] {
            let mgmt_inst = sample_caliber_instruction(DebtPositionKind::Debt, 0);
            let manage_fast =
                encode_caliber_manage_position_calldata(mgmt_inst.clone(), acct_inst.clone());
            let manage_sol = managePositionCall {
                mgmtInstruction: mgmt_inst,
                acctInstruction: acct_inst,
            }
            .abi_encode();
            assert_eq!(
                manage_fast.as_ref(),
                manage_sol.as_slice(),
                "Caliber managePosition mismatch"
            );
        }

        let orders = [
            MakinaSwapOrderSpec {
                swapper_id: 1,
                data: Bytes::new(),
                input_token: Address::repeat_byte(0x11),
                output_token: Address::repeat_byte(0x22),
                input_amount: U256::from(100u64),
                min_output_amount: U256::from(99u64),
            },
            MakinaSwapOrderSpec {
                swapper_id: 512,
                data: Bytes::from_static(&[0xab; 33]),
                input_token: Address::repeat_byte(0x33),
                output_token: Address::repeat_byte(0x44),
                input_amount: U256::from(500u64),
                min_output_amount: U256::from(450u64),
            },
        ];
        for slice in [&[][..], orders.as_slice()] {
            let h_inst = sample_caliber_instruction(DebtPositionKind::Asset, 2);
            let harvest_fast = encode_caliber_harvest_calldata(h_inst.clone(), slice);
            let harvest_sol = harvestCall {
                instruction: h_inst,
                swapOrders: slice
                    .iter()
                    .map(|o| CaliberSwapOrder {
                        swapperId: o.swapper_id,
                        data: alloy_primitives::Bytes::from(o.data.slice(..)),
                        inputToken: o.input_token,
                        outputToken: o.output_token,
                        inputAmount: o.input_amount,
                        minOutputAmount: o.min_output_amount,
                    })
                    .collect(),
            }
            .abi_encode();
            assert_eq!(
                harvest_fast.as_ref(),
                harvest_sol.as_slice(),
                "Caliber harvest mismatch"
            );
        }

        let fl_inst = sample_caliber_instruction(DebtPositionKind::Asset, 0);
        let fl_token = Address::repeat_byte(0x99);
        let fl_amount = U256::from(999_999u64);
        let flash_fast =
            encode_caliber_manage_flash_loan_calldata(fl_inst.clone(), fl_token, fl_amount);
        let flash_sol = manageFlashLoanCall {
            instruction: fl_inst,
            token: fl_token,
            amount: fl_amount,
        }
        .abi_encode();
        assert_eq!(
            flash_fast.as_ref(),
            flash_sol.as_slice(),
            "Caliber manageFlashLoan mismatch"
        );
    }

    #[test]
    fn makina_merkle_subtree_parallel_matches_sequential_across_odd_prime_and_pow2_sizes() {
        let sentinel = B256::repeat_byte(0xA5);
        for leaf_count in [2_047usize, 2_048, 2_049, 3_001, 4_095, 4_096, 4_097, 5_003] {
            let leaves: Vec<B256> = (0..leaf_count)
                .map(|i| keccak256(u64::try_from(i).expect("idx").to_be_bytes()))
                .collect();
            for padding in [
                MerkleOddPadding::PromoteOdd,
                MerkleOddPadding::PadWithSentinel(sentinel),
            ] {
                let seq = super::build_merkle_sequential(&leaves, padding);
                let built = MakinaMerkleTree::build(&leaves, padding).expect("build");
                assert_eq!(
                    built, seq,
                    "MakinaMerkleTree::build must match sequential node-for-node (N={leaf_count}, {padding:?})"
                );
                // Also verify arbitrary worker counts (even, odd, non-power-of-2).
                for workers in [2usize, 3, 5, 7, 16] {
                    let par = super::build_merkle_parallel(&leaves, padding, workers);
                    assert_eq!(
                        par, seq,
                        "parallel worker count {workers} mismatch (N={leaf_count}, {padding:?})"
                    );
                }
                for probe_idx in [0usize, leaf_count / 2, leaf_count.saturating_sub(1)] {
                    let proof = built.proof(probe_idx).expect("proof");
                    let leaf = *leaves.get(probe_idx).expect("leaf");
                    assert!(
                        verify_merkle_proof(leaf, &proof, built.root()),
                        "proof failed for idx={probe_idx}, N={leaf_count}, {padding:?}"
                    );
                }
            }
        }
    }
}

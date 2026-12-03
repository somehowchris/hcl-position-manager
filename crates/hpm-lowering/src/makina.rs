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

use alloy_primitives::{Address, B256, I256, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
pub use hpm_domain::merkle::{
    compute_merkle_root_from_proof, hash_sorted_pair, verify_merkle_proof,
};
use hpm_domain::{DiagCode, MakinaDialect};
use hpm_execution_ir::{
    BackendCapFlags, LoweredPayload, MakinaAccountingDispatch, MakinaCaliberDispatch,
    MakinaCaliberEntrypoint, MakinaDispatchSwapOrder, backend_capabilities,
};

use crate::error::{LoweringError, LoweringWarning};
use crate::spec::{
    ArgMutability, LoweringPolicy, LoweringRequest, MakinaContext, MakinaDispatchSpec,
    MakinaInstructionMetadata, MakinaInstructionType, MakinaPairedAccounting, MakinaSwapOrderSpec,
    require_caller_context,
};
use crate::weiroll::{
    SlotCommitment, WEIROLL_MAX_STATE_SLOTS, WeirollDialect, compile_weiroll_program_for_dialect,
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
    let mut buf = Vec::with_capacity(commands.len().saturating_mul(32));
    for cmd in commands {
        buf.extend_from_slice(cmd.as_slice());
    }
    keccak256(&buf)
}

/// Computes Solidity `keccak256(abi.encodePacked(address[]))`.
///
/// Per Solidity's Non-Standard Packed Mode ABI specification, elements of an array in
/// `abi.encodePacked(address[])` are padded to 32 bytes each (12 leading zero bytes + 20-byte address).
#[must_use]
pub fn compute_packed_address_array_hash(tokens: &[Address]) -> B256 {
    let mut buf = Vec::with_capacity(tokens.len().saturating_mul(32));
    for token in tokens {
        buf.extend_from_slice(&[0u8; 12]);
        buf.extend_from_slice(token.as_slice());
    }
    keccak256(&buf)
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

    let mut checked_bytes = Vec::new();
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
            checked_bytes.extend_from_slice(slot);
        }
    }
    Ok(keccak256(&checked_bytes))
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

    let mut hash_input = Vec::new();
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
            hash_input.extend_from_slice(slot_hash.as_slice());
        }
    }
    Ok(keccak256(&hash_input))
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
    preimage[0..32].copy_from_slice(commands_hash.as_slice());
    preimage[32..64].copy_from_slice(state_hash.as_slice());
    // abi.encode(uint128(bitmap)) is 16 leading zero bytes + 16 big-endian bytes.
    preimage[80..96].copy_from_slice(&checked_bitmap.to_be_bytes());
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
    let is_debt_flag = matches!(is_debt_mode, DebtPositionKind::Debt);

    let inner_encoded = CaliberLeafPreimage {
        commandsHash: commands_hash,
        stateHash: state_hash,
        stateBitmap: checked_bitmap,
        positionId: position_id,
        isDebt: is_debt_flag,
        groupId: group_id,
        affectedTokensHash: affected_tokens_hash,
        positionTokensHash: position_tokens_hash,
        instructionType: instruction_type.as_u8(),
    }
    .abi_encode_params();
    let inner_hash = keccak256(&inner_encoded);
    Ok(keccak256(inner_hash.abi_encode()))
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakinaMerkleTree {
    levels: Vec<Vec<B256>>,
    padding: MerkleOddPadding,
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

        let mut levels: Vec<Vec<B256>> = vec![leaves.to_vec()];

        while let Some(current) = levels.last()
            && current.len() > 1
        {
            let mut next_level = Vec::with_capacity(current.len().div_ceil(2));
            let mut idx = 0usize;
            while idx < current.len() {
                let left = current.get(idx).copied().unwrap_or(B256::ZERO);
                if let Some(&right) = current.get(idx.saturating_add(1)) {
                    next_level.push(hash_sorted_pair(left, right));
                } else {
                    match padding {
                        MerkleOddPadding::PromoteOdd => next_level.push(left),
                        MerkleOddPadding::PadWithSentinel(sentinel) => {
                            next_level.push(hash_sorted_pair(left, sentinel));
                        }
                    }
                }
                idx = idx.saturating_add(2);
            }
            levels.push(next_level);
        }

        Ok(Self { levels, padding })
    }

    /// Returns the Merkle root.
    #[must_use]
    pub fn root(&self) -> B256 {
        self.levels
            .last()
            .and_then(|top| top.first().copied())
            .unwrap_or(B256::ZERO)
    }

    /// Generates the sibling proof for `leaf_index`.
    ///
    /// # Errors
    ///
    /// Returns [`LoweringError::InvalidCallSpec`] if `leaf_index` is out of bounds.
    pub fn proof(&self, leaf_index: usize) -> Result<Vec<B256>, LoweringError> {
        let leaf_count = self.levels.first().map_or(0, Vec::len);
        if leaf_index >= leaf_count {
            return Err(LoweringError::InvalidCallSpec(format!(
                "Merkle leaf index {leaf_index} out of bounds (len {leaf_count})"
            )));
        }

        let mut proof = Vec::new();
        let mut idx = leaf_index;
        let last_level = self.levels.len().saturating_sub(1);

        for level in self.levels.iter().take(last_level) {
            let sibling_idx = idx ^ 1;
            if let Some(&sibling) = level.get(sibling_idx) {
                proof.push(sibling);
            } else if let MerkleOddPadding::PadWithSentinel(sentinel) = self.padding {
                proof.push(sentinel);
            }
            idx /= 2;
        }

        Ok(proof)
    }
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
    let call = executeAndReturnData11818653Call {
        commands: commands.to_vec(),
        state: state
            .iter()
            .map(|s| alloy_primitives::Bytes::from(s.slice(..)))
            .collect(),
        bitmap: checked_bitmap,
        proof: merkle_proof.to_vec(),
    };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.accountForPosition(ICaliber.Instruction)` / `MakinaXModule.accountForPosition`.
#[must_use]
pub fn encode_caliber_account_for_position_calldata(instruction: CaliberInstruction) -> Bytes {
    let call = accountForPositionCall { instruction };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.managePosition(mgmtInstruction, acctInstruction)` / `MakinaXModule.managePosition`.
#[must_use]
pub fn encode_caliber_manage_position_calldata(
    mgmt_instruction: CaliberInstruction,
    acct_instruction: CaliberInstruction,
) -> Bytes {
    let call = managePositionCall {
        mgmtInstruction: mgmt_instruction,
        acctInstruction: acct_instruction,
    };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.harvest(instruction, swapOrders)` / `MakinaXModule.harvest`.
#[must_use]
pub fn encode_caliber_harvest_calldata(
    instruction: CaliberInstruction,
    swap_orders: &[MakinaSwapOrderSpec],
) -> Bytes {
    let encoded_orders: Vec<CaliberSwapOrder> = swap_orders
        .iter()
        .map(|o| CaliberSwapOrder {
            swapperId: o.swapper_id,
            data: alloy_primitives::Bytes::from(o.data.slice(..)),
            inputToken: o.input_token,
            outputToken: o.output_token,
            inputAmount: o.input_amount,
            minOutputAmount: o.min_output_amount,
        })
        .collect();
    let call = harvestCall {
        instruction,
        swapOrders: encoded_orders,
    };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.manageFlashLoan(instruction, token, amount)` / `MakinaXModule.manageFlashLoan`.
#[must_use]
pub fn encode_caliber_manage_flash_loan_calldata(
    instruction: CaliberInstruction,
    token: Address,
    amount: U256,
) -> Bytes {
    let call = manageFlashLoanCall {
        instruction,
        token,
        amount,
    };
    Bytes::from(call.abi_encode())
}

fn validate_makina_capabilities_and_value(
    request: &LoweringRequest,
    calls: &[crate::spec::LoweringCall],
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
#[must_use]
pub fn encode_makina_x_account_for_position_calldata(instruction: CaliberInstruction) -> Bytes {
    let instruction = makina_x_abi::MakinaXInstruction {
        positionId: instruction.positionId,
        isDebt: instruction.isDebt,
        groupId: instruction.groupId,
        instructionType: instruction.instructionType,
        affectedTokens: instruction.affectedTokens,
        positionTokens: instruction.positionTokens,
        commands: instruction.commands,
        state: instruction.state,
        stateBitmap: instruction.stateBitmap,
        merkleProof: instruction.merkleProof,
    };
    Bytes::from(makina_x_abi::accountForPositionCall { instruction }.abi_encode())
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

    let primary = CaliberInstruction {
        positionId: position_id,
        isDebt: matches!(debt_kind, DebtPositionKind::Debt),
        groupId: group_id,
        instructionType: instruction_type.as_u8(),
        affectedTokens: affected_tokens.to_vec(),
        positionTokens: position_tokens.to_vec(),
        commands: commands.to_vec(),
        state: state
            .iter()
            .map(|s| alloy_primitives::Bytes::from(s.slice(..)))
            .collect(),
        stateBitmap: checked_bitmap,
        merkleProof: merkle_proof.to_vec(),
    };

    let (envelope, entrypoint) = match dispatch {
        MakinaDispatchSpec::AccountForPosition => (
            match dialect {
                MakinaDialect::MakinaX => encode_makina_x_account_for_position_calldata(primary),
                MakinaDialect::MakinaCoreV2 | MakinaDialect::MediciV1 => {
                    encode_caliber_account_for_position_calldata(primary)
                }
            },
            MakinaCaliberEntrypoint::AccountForPosition,
        ),
        MakinaDispatchSpec::ManagePosition { paired_accounting } => {
            let has_pair = paired_accounting.is_some();
            let accounting = paired_accounting.as_ref().map_or_else(
                || Ok(CaliberInstruction::default()),
                |paired| {
                    build_verified_paired_accounting(
                        position_id,
                        debt_kind,
                        paired,
                        expected_root,
                        policy,
                    )
                },
            )?;
            let call = managePositionCall { mgmtInstruction: primary, acctInstruction: accounting };
            let envelope = Bytes::from(call.abi_encode());
            let paired_accounting = has_pair.then(|| {
                let paired = call.acctInstruction;
                Box::new(MakinaAccountingDispatch {
                    group_id: paired.groupId,
                    affected_tokens: paired.affectedTokens,
                    position_tokens: paired.positionTokens,
                    commands: paired.commands,
                    state: paired.state.into_iter().map(|slot| slot.0).collect(),
                    state_bitmap: paired.stateBitmap,
                    merkle_proof: paired.merkleProof,
                })
            });
            (
                envelope,
                MakinaCaliberEntrypoint::ManagePosition { paired_accounting },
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
                encode_caliber_harvest_calldata(primary, swap_orders),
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

fn build_verified_paired_accounting(
    position_id: U256,
    debt_kind: DebtPositionKind,
    paired: &MakinaPairedAccounting,
    expected_root: B256,
    policy: &LoweringPolicy,
) -> Result<CaliberInstruction, LoweringError> {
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
    Ok(CaliberInstruction {
        positionId: position_id,
        isDebt: matches!(debt_kind, DebtPositionKind::Debt),
        groupId: paired.group_id,
        instructionType: MakinaInstructionType::Accounting.as_u8(),
        affectedTokens: paired.affected_tokens.clone(),
        positionTokens: paired.position_tokens.clone(),
        commands: paired.commands.clone(),
        state: paired
            .state
            .iter()
            .map(|s| alloy_primitives::Bytes::from(s.slice(..)))
            .collect(),
        stateBitmap: paired.state_bitmap,
        merkleProof: paired.merkle_proof.clone(),
    })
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
    calls: &[crate::spec::LoweringCall],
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

pub(crate) fn encode_makina_program(
    calls: &[crate::spec::LoweringCall],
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
        compile_weiroll_program_for_dialect(calls, WeirollDialect::MakinaVerifiedVm, policy)?;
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

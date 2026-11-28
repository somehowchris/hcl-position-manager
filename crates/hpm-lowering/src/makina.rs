//! Clean-room Makina Merkle-guarded Weiroll encoder, MSB-first slot-index `uint128` bitmap
//! builder, and Merkle proof engine (`SPEC-02 §3.3`, `Caliber.json`).
//!
//! Supports all three deployed Makina verifier dialects:
//! - [`MakinaDialect::MediciV1`]: legacy Medici / scripts-registry single-hashed leaf
//!   `keccak256(commandsHash || stateHash || abi.encode(uint128(bitmap)))`.
//! - [`MakinaDialect::MakinaCoreV2`]: `Caliber.sol` `OpenZeppelin` double-hashed leaf committing
//!   `ICaliber.Instruction` metadata + `commandsHash` + masked `stateHash` + MSB-first `uint128`
//!   `stateBitmap`.
//! - [`MakinaDialect::MakinaX`]: Safe-module double-hashed leaf committing Safe account, module
//!   address, operation mode, instruction type, commands, masked state, and bitmap.
//!
//! **Critical Fix Over Legacy `scripts-registry`:** Bitmap bits are computed strictly from
//! [`SlotCommitment::slot_index`] (MSB-first `1u128 << (127 - slot_index)`), NEVER by byte-value
//! equality, preventing duplicate literals (like `0` or repeated addresses) from accidentally
//! locking or unlocking unrelated slots.

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};
use bytes::Bytes;
use hpm_domain::{DiagCode, MakinaDialect};
use hpm_execution_ir::{BackendCapFlags, LoweredPayload, backend_capabilities};

use crate::error::{LoweringError, LoweringWarning};
use crate::spec::{
    ArgMutability, CallerContextRequirement, LoweringPolicy, LoweringRequest, MakinaContext,
    MakinaInstructionMetadata,
};
use crate::weiroll::{SlotCommitment, WEIROLL_MAX_STATE_SLOTS, compile_weiroll_program};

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
    /// Legacy `MediciV1` scripts-registry: odd level padded with [`MEDICI_V1_ODD_SENTINEL`].
    PadWithSentinel(B256),
}

// ============================================================================
// Solidity ABI Encodings Matching `contracts/abis/makina/Caliber.json` 1:1
// ============================================================================

sol! {
    /// Legacy Medici v1 executor call (`scripts-registry-audit.md §1.1`).
    function executeAndReturnData11818653(
        bytes32[] commands,
        bytes[] state,
        uint128 bitmap,
        bytes32[] proof
    ) external returns (bool, bytes);

    /// Live `ICaliber.Instruction` struct verified verbatim against `contracts/abis/makina/Caliber.json`.
    #[derive(Debug, PartialEq, Eq)]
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

    /// `Caliber.accountForPosition(ICaliber.Instruction)` (`Caliber.json`).
    function accountForPosition(CaliberInstruction instruction) external returns (uint256, int256);

    /// `Caliber.managePosition(ICaliber.Instruction, ICaliber.Instruction)` (`Caliber.json`).
    function managePosition(
        CaliberInstruction mgmtInstruction,
        CaliberInstruction acctInstruction
    ) external returns (uint256, int256);

    /// `Caliber.manageFlashLoan(ICaliber.Instruction, address, uint256)` (`Caliber.json`).
    function manageFlashLoan(
        CaliberInstruction instruction,
        address token,
        uint256 amount
    ) external;

    /// Canonical ABI tuple layout for `MakinaCoreV2` (`Caliber.sol`) inner leaf hash.
    #[derive(Debug, PartialEq, Eq)]
    struct CaliberLeafPreimage {
        uint256 positionId;
        bool isDebt;
        uint256 groupId;
        uint8 instructionType;
        address[] affectedTokens;
        address[] positionTokens;
        bytes32 commandsHash;
        bytes32 stateHash;
        uint128 stateBitmap;
    }

    /// Canonical ABI tuple layout for `MakinaX` Safe-module inner leaf hash.
    #[derive(Debug, PartialEq, Eq)]
    struct MakinaXLeafPreimage {
        bytes32 domainTag;
        address safeAccount;
        address moduleAddress;
        uint8 operation;
        uint8 instructionType;
        bytes32 commandsHash;
        bytes32 stateHash;
        uint128 stateBitmap;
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
/// [`LoweringError::PolicyViolation`] (`E5005`) if any security-critical role is unchecked.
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
            ArgMutability::MutableBounded => {
                if commitment.role.must_be_pinned() {
                    return Err(LoweringError::PolicyViolation {
                        code: DiagCode::E5005,
                        detail: format!(
                            "FC-03 violation: state slot {} with security role {:?} MUST be pinned in Makina bitmap",
                            commitment.slot_index, commitment.role
                        ),
                    });
                }
            }
        }
    }

    Ok(bitmap)
}

/// Computes `commands_hash = keccak256(commands[0] || ... || commands[m-1])`.
#[must_use]
pub fn compute_commands_hash(commands: &[B256]) -> B256 {
    let mut buf = Vec::with_capacity(commands.len().saturating_mul(32));
    for cmd in commands {
        buf.extend_from_slice(cmd.as_slice());
    }
    keccak256(&buf)
}

/// Computes the masked state hash committing ONLY slots whose MSB-first bit `(127 - i)` is set in
/// `checked_bitmap`. Returns `B256::ZERO` when `checked_bitmap == 0`.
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

/// Computes the **`MakinaCoreV2`** (`Caliber.sol`) `OpenZeppelin` double-hashed Merkle leaf.
///
/// Layout: `keccak256(abi.encode(keccak256(abi.encode(positionId, isDebt, groupId, instructionType, affectedTokens, positionTokens, commandsHash, stateHash, stateBitmap))))`.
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
    instruction_type: u8,
    affected_tokens: &[Address],
    position_tokens: &[Address],
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    let commands_hash = compute_commands_hash(commands);
    let state_hash = compute_masked_state_hash(state, checked_bitmap)?;
    let is_debt_flag = matches!(is_debt_mode, DebtPositionKind::Debt);

    let inner_encoded = CaliberLeafPreimage {
        positionId: position_id,
        isDebt: is_debt_flag,
        groupId: group_id,
        instructionType: instruction_type,
        affectedTokens: affected_tokens.to_vec(),
        positionTokens: position_tokens.to_vec(),
        commandsHash: commands_hash,
        stateHash: state_hash,
        stateBitmap: checked_bitmap,
    }
    .abi_encode_params();
    let inner_hash = keccak256(&inner_encoded);
    // OpenZeppelin StandardMerkleTree double-hash preventing 64-byte leaf/node second-preimage:
    // keccak256(abi.encode(inner_hash)) == keccak256(bytes.concat(inner_hash))
    Ok(keccak256(inner_hash.abi_encode()))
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

/// Computes the **`MakinaX`** Safe-module double-hashed Merkle leaf committing Safe account,
/// module address, Safe operation mode, instruction type, commands, masked state, and bitmap.
///
/// # Errors
///
/// Returns [`LoweringError::StateCapacityExceeded`] if `state.len() > 127`.
pub fn compute_makina_x_leaf(
    safe_account: Address,
    module_address: Address,
    operation: u8,
    instruction_type: u8,
    commands: &[B256],
    state: &[Bytes],
    checked_bitmap: u128,
) -> Result<B256, LoweringError> {
    let commands_hash = compute_commands_hash(commands);
    let state_hash = compute_masked_state_hash(state, checked_bitmap)?;
    let domain_tag = keccak256(b"hpm.makina.x.safe-module.v1");

    let inner_encoded = MakinaXLeafPreimage {
        domainTag: domain_tag,
        safeAccount: safe_account,
        moduleAddress: module_address,
        operation,
        instructionType: instruction_type,
        commandsHash: commands_hash,
        stateHash: state_hash,
        stateBitmap: checked_bitmap,
    }
    .abi_encode_params();
    let inner_hash = keccak256(&inner_encoded);
    Ok(keccak256(inner_hash.abi_encode()))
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
            safe_account,
            module_address,
            operation,
            instruction_type,
        } => compute_makina_x_leaf(
            *safe_account,
            *module_address,
            *operation,
            *instruction_type,
            commands,
            state,
            checked_bitmap,
        ),
    }
}

// ============================================================================
// Clean-Room Commutative Sorted-Pair Merkle Tree & Proof Verifier (OZ Compatible)
// ============================================================================

/// `OpenZeppelin` `MerkleProof._hashPair(a, b)` commutative pair hash:
/// `keccak256(min(a, b) || max(a, b))`.
#[must_use]
pub fn hash_sorted_pair(a: B256, b: B256) -> B256 {
    let mut combined = [0u8; 64];
    if a <= b {
        combined[0..32].copy_from_slice(a.as_slice());
        combined[32..64].copy_from_slice(b.as_slice());
    } else {
        combined[0..32].copy_from_slice(b.as_slice());
        combined[32..64].copy_from_slice(a.as_slice());
    }
    keccak256(combined)
}

/// Computes the Merkle root reconstructed from `leaf` and `proof` using sorted-pair hashing.
#[must_use]
pub fn compute_merkle_root_from_proof(leaf: B256, proof: &[B256]) -> B256 {
    let mut computed = leaf;
    for &sibling in proof {
        computed = hash_sorted_pair(computed, sibling);
    }
    computed
}

/// Verifies `leaf` + `proof` against `expected_root` (`OpenZeppelin` `MerkleProof.verify`).
#[must_use]
pub fn verify_merkle_proof(leaf: B256, proof: &[B256], expected_root: B256) -> bool {
    compute_merkle_root_from_proof(leaf, proof) == expected_root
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

        let mut levels: Vec<Vec<B256>> = Vec::new();
        let mut current = leaves.to_vec();
        levels.push(current.clone());

        while current.len() > 1 {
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
            levels.push(next_level.clone());
            current = next_level;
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
            .cloned()
            .map(alloy_primitives::Bytes::from)
            .collect(),
        bitmap: checked_bitmap,
        proof: merkle_proof.to_vec(),
    };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.accountForPosition(ICaliber.Instruction)` calldata verified against
/// `contracts/abis/makina/Caliber.json`.
#[must_use]
pub fn encode_caliber_account_for_position_calldata(instruction: CaliberInstruction) -> Bytes {
    let call = accountForPositionCall { instruction };
    Bytes::from(call.abi_encode())
}

/// Encodes `Caliber.managePosition(mgmtInstruction, acctInstruction)` calldata verified against
/// `contracts/abis/makina/Caliber.json`.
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

fn validate_makina_capabilities_and_value(
    request: &LoweringRequest,
    dialect: MakinaDialect,
) -> Result<(), LoweringError> {
    let caps = backend_capabilities(request.target);
    let mut sum_value = U256::ZERO;

    for (idx, call) in request.calls.iter().enumerate() {
        if call.caller_context == CallerContextRequirement::RequiresOriginMsgSender
            && !caps
                .flags
                .contains(BackendCapFlags::PRESERVES_ORIGIN_MSG_SENDER)
        {
            return Err(LoweringError::UnsupportedCapability {
                code: DiagCode::E4005,
                target: request.target,
                capability: "PRESERVES_ORIGIN_MSG_SENDER",
                detail: format!(
                    "call #{idx} requires msg.sender == originating EOA, but Makina {dialect:?} executes via the caliber/safe-module executor"
                ),
            });
        }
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

/// Lowers a [`LoweringRequest`] targeting `ExecutionTarget::Makina { dialect }`, verifying:
/// 1. `BackendCapFlags` caller-context (`PRESERVES_ORIGIN_MSG_SENDER`) & exact native ETH value
///    conservation across all dialects;
/// 2. Full Weiroll `FC-03` selector/flag/delegatecall/recipient/spender pinning;
/// 3. Slot-index MSB-first `uint128` bitmap with strict checked-slot policy;
/// 4. Dialect-specific Merkle leaf computation;
/// 5. Pre-simulation active onchain Merkle root verification (`E5015` on mismatch!).
///
/// # Errors
///
/// Returns [`LoweringError`] on missing [`MakinaContext`], dialect mismatch, capability/value
/// mismatch, `FC-03` violation, `E4008` state overflow, or `E5015` Merkle root mismatch.
pub(crate) fn lower_makina(
    request: &LoweringRequest,
    dialect: MakinaDialect,
    policy: &LoweringPolicy,
) -> Result<(LoweredPayload, Bytes, Vec<LoweringWarning>), LoweringError> {
    let ctx: &MakinaContext = request.makina.as_ref().ok_or_else(|| {
        LoweringError::InvalidCallSpec(
            "ExecutionTarget::Makina requires LoweringRequest::makina context".to_owned(),
        )
    })?;

    if ctx.metadata.dialect() != dialect {
        return Err(LoweringError::InvalidCallSpec(format!(
            "Makina dialect mismatch: target={dialect:?}, metadata={:?}",
            ctx.metadata.dialect()
        )));
    }

    validate_makina_capabilities_and_value(request, dialect)?;

    // Compile Weiroll program enforcing FC-03 selector pinning & 127-slot bounds.
    let encoded = compile_weiroll_program(&request.calls, policy)?;

    // Build exact slot-index MSB-first bitmap enforcing checked security-critical roles.
    let checked_bitmap = compute_slot_index_bitmap(&encoded.commitments, encoded.state.len())?;

    // Compute dialect-specific leaf (single-hash MediciV1 vs double-hash MakinaCoreV2/MakinaX).
    let merkle_leaf = compute_makina_leaf(
        &ctx.metadata,
        &encoded.commands,
        &encoded.state,
        checked_bitmap,
    )?;

    // Verify leaf + proof against active onchain Merkle root BEFORE simulation (E5015!).
    let computed_root = compute_merkle_root_from_proof(merkle_leaf, &ctx.merkle_proof);
    if computed_root != ctx.expected_root {
        return Err(LoweringError::MerkleRootMismatch {
            code: DiagCode::E5015,
            expected_root: ctx.expected_root,
            computed_root,
        });
    }

    let envelope = match &ctx.metadata {
        MakinaInstructionMetadata::MediciV1 => encode_medici_v1_calldata(
            &encoded.commands,
            &encoded.state,
            checked_bitmap,
            &ctx.merkle_proof,
        ),
        MakinaInstructionMetadata::MakinaCoreV2 {
            position_id,
            is_debt,
            group_id,
            instruction_type,
            affected_tokens,
            position_tokens,
        } => {
            let instr = CaliberInstruction {
                positionId: *position_id,
                isDebt: *is_debt,
                groupId: *group_id,
                instructionType: *instruction_type,
                affectedTokens: affected_tokens.clone(),
                positionTokens: position_tokens.clone(),
                commands: encoded.commands.clone(),
                state: encoded
                    .state
                    .iter()
                    .cloned()
                    .map(alloy_primitives::Bytes::from)
                    .collect(),
                stateBitmap: checked_bitmap,
                merkleProof: ctx.merkle_proof.clone(),
            };
            encode_caliber_account_for_position_calldata(instr)
        }
        MakinaInstructionMetadata::MakinaX { .. } => {
            // MakinaX Safe-module envelope packs executeAndReturnData-equivalent Weiroll payload.
            encode_medici_v1_calldata(
                &encoded.commands,
                &encoded.state,
                checked_bitmap,
                &ctx.merkle_proof,
            )
        }
    };

    let payload = LoweredPayload::Makina {
        dialect,
        commands: encoded.commands,
        state: encoded.state,
        checked_bitmap,
        merkle_leaf,
        merkle_proof: ctx.merkle_proof.clone(),
        expected_root: ctx.expected_root,
    };

    Ok((payload, envelope, Vec::new()))
}
